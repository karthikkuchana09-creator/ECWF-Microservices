import secrets
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import status as http_status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.enums import OTPPurpose
from app.core.internal_http import bad_gateway, call_downstream, http_timeout
from app.core.otp_security import generate_otp, hash_otp, verify_otp
from app.core.cookie_store import encode_payload, decode_payload
from app.core.security import verify_password
from app.repositories.user_repository import user_repository

from jose import JWTError, jwt


class MFAError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


class MFAService:
    def is_mfa_enabled(self, db: Session, user_id: int) -> bool:
        status = user_repository.get_mfa_status(db, user_id)
        return status if status is not None else False

    def create_mfa_otp_payload(
        self, user_id: int, email: str, flow_type: str
    ) -> tuple[dict, str]:
        otp_code = generate_otp(settings.MFA_OTP_LENGTH)
        expires_at = datetime.now(timezone.utc) + timedelta(
            minutes=settings.MFA_OTP_EXPIRE_MINUTES
        )
        challenge_id = secrets.token_hex(16)
        payload = {
            "user_id": user_id,
            "email": email,
            "flow_type": flow_type,
            "purpose": OTPPurpose.MFA_VERIFICATION,
            "challenge_id": challenge_id,
            "otp_hash": hash_otp(otp_code),
            "expires_at": expires_at.isoformat(),
            "attempts": 0,
            "resends": 0,
            "last_resend_at": None,
        }
        return payload, otp_code

    def create_mfa_token(self, flow_payload: dict) -> str:
        claims = {
            "sub": str(flow_payload["user_id"]),
            "type": "mfa",
            "purpose": OTPPurpose.MFA_VERIFICATION,
            "data": encode_payload(flow_payload),
            "exp": datetime.now(timezone.utc)
            + timedelta(minutes=settings.MFA_OTP_EXPIRE_MINUTES),
        }
        return jwt.encode(claims, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

    def decode_mfa_token(self, token: str) -> dict | None:
        if not token:
            return None
        try:
            claims = jwt.decode(
                token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM]
            )
        except JWTError:
            return None
        if claims.get("type") != "mfa":
            return None
        if claims.get("purpose") != OTPPurpose.MFA_VERIFICATION:
            return None
        return decode_payload(claims.get("data", ""))

    def verify_mfa_otp(
        self, payload: dict, otp_code: str
    ) -> tuple[bool, dict, str]:
        if not payload:
            return False, {}, "invalid"

        if payload.get("attempts", 0) >= settings.MFA_OTP_MAX_ATTEMPTS:
            return False, payload, "attempts_exhausted"

        try:
            expires_at = datetime.fromisoformat(payload["expires_at"])
        except (KeyError, ValueError):
            return False, payload, "invalid"

        if expires_at < datetime.now(timezone.utc):
            return False, payload, "expired"

        if not verify_otp(otp_code, payload["otp_hash"]):
            attempts = payload.get("attempts", 0) + 1
            new_payload = {**payload, "attempts": attempts}
            if attempts >= settings.MFA_OTP_MAX_ATTEMPTS:
                return False, new_payload, "attempts_exhausted"
            return False, new_payload, "invalid"

        return True, payload, "ok"

    def can_resend(self, payload: dict) -> bool:
        resends = payload.get("resends", 0)
        if resends >= settings.MFA_OTP_MAX_RESENDS:
            return False

        last_resend_str = payload.get("last_resend_at")
        if last_resend_str:
            try:
                last_resend_at = datetime.fromisoformat(last_resend_str)
                now = datetime.now(timezone.utc)
                elapsed = (now - last_resend_at).total_seconds()
                if elapsed < settings.MFA_OTP_RESEND_COOLDOWN_SECONDS:
                    return False
            except (ValueError, TypeError):
                pass

        return True

    def increment_resend(self, payload: dict) -> dict:
        return {
            **payload,
            "resends": payload.get("resends", 0) + 1,
            "last_resend_at": datetime.now(timezone.utc).isoformat(),
            "attempts": 0,
        }

    async def _send_mfa_otp_email(
        self, recipient: str, otp_code: str, purpose: str
    ) -> None:
        notification_url = (
            f"{settings.NOTIFICATION_SERVICE_URL}/internal/v1/notifications/email"
        )

        purpose_labels = {
            OTPPurpose.MFA_SETUP: "verification",
            OTPPurpose.MFA_LOGIN: "login",
        }
        purpose_label = purpose_labels.get(purpose, "verification")
        notification_data = {
            "recipient": recipient,
            "subject": f"Your MFA {purpose_label} code",
            "body": (
                f"Your MFA {purpose_label} code is: {otp_code}\n\n"
                f"This code expires in {settings.MFA_OTP_EXPIRE_MINUTES} minutes."
            ),
            "template_name": f"mfa_{purpose}",
        }

        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            response = await call_downstream(
                client,
                "POST",
                notification_url,
                "Notification Service",
                notification_data,
            )
            if response.status_code != http_status.HTTP_201_CREATED:
                raise bad_gateway(
                    "Notification Service",
                    http_status.HTTP_201_CREATED,
                    response,
                )

    async def start_enable_mfa(self, db: Session, user_id: int) -> dict:
        user = user_repository.get_by_id(db, user_id)
        if not user:
            raise MFAError(404, "User not found")

        if user.mfa_enabled:
            raise MFAError(400, "MFA is already enabled for this account")

        payload, otp_code = self.create_mfa_otp_payload(
            user_id, user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = self.create_mfa_token(payload)

        await self._send_mfa_otp_email(user.email, otp_code, OTPPurpose.MFA_SETUP)

        return {"mfa_setup_token": mfa_token, "challenge_id": payload["challenge_id"]}

    def complete_enable_mfa(
        self,
        db: Session,
        user_id: int,
        otp_code: str,
        mfa_setup_token: str | None = None,
        mfa_token_cookie: str | None = None,
    ) -> dict:
        raw_token = mfa_setup_token or mfa_token_cookie
        if not raw_token:
            raise MFAError(400, "MFA setup token is required")

        payload = self.decode_mfa_token(raw_token)
        if not payload:
            raise MFAError(400, "Invalid or expired MFA setup token")

        if payload.get("user_id") != user_id:
            raise MFAError(403, "Token does not belong to this user")

        if payload.get("flow_type") != OTPPurpose.MFA_SETUP:
            raise MFAError(400, "Invalid token purpose")

        success, updated_payload, result = self.verify_mfa_otp(payload, otp_code)

        if not success:
            if result == "expired":
                raise MFAError(400, "MFA setup OTP has expired")
            if result == "attempts_exhausted":
                raise MFAError(429, "Maximum verification attempts exceeded")
            raise MFAError(400, "Invalid OTP code")

        user_repository.set_mfa_enabled(db, user_id, True)
        return {"message": "MFA enabled successfully", "mfa_enabled": True}

    async def start_disable_mfa(self, db: Session, user_id: int) -> dict:
        user = user_repository.get_by_id(db, user_id)
        if not user:
            raise MFAError(404, "User not found")

        if not user.mfa_enabled:
            raise MFAError(400, "MFA is not enabled for this account")

        payload, otp_code = self.create_mfa_otp_payload(
            user_id, user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = self.create_mfa_token(payload)

        await self._send_mfa_otp_email(user.email, otp_code, OTPPurpose.MFA_SETUP)

        return {"mfa_disable_token": mfa_token, "challenge_id": payload["challenge_id"]}

    def complete_disable_mfa(
        self,
        db: Session,
        user_id: int,
        otp_code: str,
        mfa_disable_token: str | None = None,
        mfa_token_cookie: str | None = None,
    ) -> dict:
        raw_token = mfa_disable_token or mfa_token_cookie
        if not raw_token:
            raise MFAError(400, "MFA disable token is required")

        payload = self.decode_mfa_token(raw_token)
        if not payload:
            raise MFAError(400, "Invalid or expired MFA disable token")

        if payload.get("user_id") != user_id:
            raise MFAError(403, "Token does not belong to this user")

        if payload.get("flow_type") != OTPPurpose.MFA_SETUP:
            raise MFAError(400, "Invalid token purpose")

        success, updated_payload, result = self.verify_mfa_otp(payload, otp_code)

        if not success:
            if result == "expired":
                raise MFAError(400, "MFA disable OTP has expired")
            if result == "attempts_exhausted":
                raise MFAError(429, "Maximum verification attempts exceeded")
            raise MFAError(400, "Invalid OTP code")

        user_repository.set_mfa_enabled(db, user_id, False)
        return {"message": "MFA disabled successfully", "mfa_enabled": False}

    # ─── MFA Login Flow ──────────────────────────────────────────────────

    async def start_mfa_login(
        self, db: Session, user_id: int, email: str
    ) -> dict:
        user = user_repository.get_by_id(db, user_id)
        if not user:
            raise MFAError(404, "User not found")

        if not user.mfa_enabled:
            raise MFAError(400, "MFA is not enabled for this account")

        payload, otp_code = self.create_mfa_otp_payload(
            user_id, email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = self.create_mfa_token(payload)

        await self._send_mfa_otp_email(email, otp_code, OTPPurpose.MFA_LOGIN)

        return {
            "mfa_token": mfa_token,
            "challenge_id": payload["challenge_id"],
        }

    def verify_mfa_login(
        self,
        db: Session,
        otp_code: str,
        mfa_token_body: str | None = None,
        mfa_token_cookie: str | None = None,
    ) -> dict:
        raw_token = mfa_token_body or mfa_token_cookie
        if not raw_token:
            raise MFAError(400, "MFA token is required")

        payload = self.decode_mfa_token(raw_token)
        if not payload:
            raise MFAError(400, "Invalid or expired MFA token")

        if payload.get("flow_type") != OTPPurpose.MFA_LOGIN:
            raise MFAError(400, "Invalid token purpose")

        success, updated_payload, result = self.verify_mfa_otp(payload, otp_code)

        if not success:
            if result == "expired":
                raise MFAError(400, "MFA OTP has expired")
            if result == "attempts_exhausted":
                raise MFAError(429, "Maximum verification attempts exceeded")
            raise MFAError(400, "Invalid OTP code")

        user = user_repository.get_by_id(db, payload["user_id"])
        if not user:
            raise MFAError(404, "User not found")

        return {
            "user_id": user.id,
            "email": user.email,
            "role": user.role,
        }

    async def resend_mfa_login(
        self,
        db: Session,
        mfa_token_body: str | None = None,
        mfa_token_cookie: str | None = None,
    ) -> dict:
        raw_token = mfa_token_body or mfa_token_cookie
        if not raw_token:
            raise MFAError(400, "MFA token is required")

        payload = self.decode_mfa_token(raw_token)
        if not payload:
            raise MFAError(400, "Invalid or expired MFA token")

        if payload.get("flow_type") != OTPPurpose.MFA_LOGIN:
            raise MFAError(400, "Invalid token purpose")

        if not self.can_resend(payload):
            if payload.get("resends", 0) >= settings.MFA_OTP_MAX_RESENDS:
                raise MFAError(429, "Maximum resend attempts exceeded")
            raise MFAError(429, "Please wait before requesting a new code")

        new_payload, otp_code = self.create_mfa_otp_payload(
            payload["user_id"], payload["email"], OTPPurpose.MFA_LOGIN
        )
        new_payload["resends"] = payload.get("resends", 0) + 1
        new_payload["last_resend_at"] = datetime.now(timezone.utc).isoformat()

        mfa_token = self.create_mfa_token(new_payload)

        await self._send_mfa_otp_email(
            payload["email"], otp_code, OTPPurpose.MFA_LOGIN
        )

        return {
            "mfa_token": mfa_token,
            "challenge_id": new_payload["challenge_id"],
        }

    # ─── Direct Toggle ───────────────────────────────────────────────────

    def enable_mfa(self, db: Session, user_id: int) -> bool:
        return user_repository.set_mfa_enabled(db, user_id, True)

    def disable_mfa(self, db: Session, user_id: int, password: str) -> tuple[bool, str]:
        user = user_repository.get_by_id(db, user_id)
        if not user:
            return False, "User not found"

        if not verify_password(password, user.password_hash):
            return False, "Invalid password"

        user_repository.set_mfa_enabled(db, user_id, False)
        return True, "MFA disabled successfully"


mfa_service = MFAService()
