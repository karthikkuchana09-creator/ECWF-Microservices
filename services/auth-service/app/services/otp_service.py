from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt

from app.core.otp_security import generate_otp, hash_otp, verify_otp
from app.core.config import settings
from app.core.cookie_store import encode_payload, decode_payload


class RetryableOTPError(ValueError):
    def __init__(self, message: str, payload: dict):
        super().__init__(message)
        self.payload = payload


class OTPService:
    def create_otp_payload(self, email: str, purpose: str) -> tuple[dict, str]:
        otp_code = generate_otp(settings.OTP_LENGTH)
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=settings.OTP_EXPIRE_MINUTES)
        payload = {
            "email": email,
            "purpose": purpose,
            "otp_hash": hash_otp(otp_code),
            "expires_at": expires_at.isoformat(),
            "attempts": 0,
        }
        return payload, otp_code

    def create_otp_token(self, flow_payload: dict) -> str:
        claims = {
            "sub": flow_payload["flow_token"],
            "type": "otp",
            "data": encode_payload(flow_payload),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=settings.OTP_EXPIRE_MINUTES),
        }
        return jwt.encode(claims, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

    def decode_otp_token(self, token: str) -> dict | None:
        if not token:
            return None
        try:
            claims = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        except JWTError:
            return None
        if claims.get("type") != "otp":
            return None
        return decode_payload(claims.get("data", ""))

    def verify(self, payload: dict, purpose: str, otp_code: str) -> tuple[bool, dict, str]:
        if not payload:
            return False, {}, "invalid"

        if payload.get("purpose") != purpose:
            return False, payload, "invalid"

        if payload.get("attempts", 0) >= settings.OTP_MAX_ATTEMPTS:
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
            if attempts >= settings.OTP_MAX_ATTEMPTS:
                return False, new_payload, "attempts_exhausted"
            return False, new_payload, "invalid"

        return True, payload, "ok"


otp_service = OTPService()
