from datetime import datetime, timedelta, timezone

import httpx
from fastapi import status
from sqlalchemy.orm import Session
from app.core.security import hash_password, validate_password_policy
from app.core.otp_security import create_otp_token
from app.core.config import settings
from app.core.internal_http import bad_gateway, call_downstream, http_timeout
from app.repositories.user_repository import user_repository
from app.repositories.otp_verification_repository import otp_verification_repository
from app.services.otp_service import otp_service, RetryableOTPError
from app.schemas.password_reset import PasswordResetResponse
from app.schemas.common import SuccessResponse


class PasswordService:
    async def start_password_reset(self, db: Session, email: str) -> tuple[PasswordResetResponse, str | None]:
        user = user_repository.get_by_email(db, email)
        if not user:
            return PasswordResetResponse(message="If the email exists, a reset code has been sent"), None

        otp_payload, otp_code = otp_service.create_otp_payload(email, "password_reset")
        payload = {
            "flow_token": create_otp_token(),
            "stage": "pending_otp",
            "user_id": user.id,
            **otp_payload,
        }

        expires_at = datetime.fromisoformat(otp_payload["expires_at"]).replace(tzinfo=None)
        otp_verification_repository.create(
            db,
            email=email,
            purpose="password_reset",
            flow_token=payload["flow_token"],
            otp_hash=otp_payload["otp_hash"],
            expires_at=expires_at,
        )

        notification_url = f"{settings.NOTIFICATION_SERVICE_URL}/internal/v1/notifications/otp"
        notification_data = {
            "recipient": email,
            "otp_code": otp_code,
            "expiry_minutes": settings.OTP_EXPIRE_MINUTES,
        }

        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            response = await call_downstream(
                client, "POST", notification_url, "Notification Service", notification_data
            )
            if response.status_code != status.HTTP_201_CREATED:
                raise bad_gateway("Notification Service", status.HTTP_201_CREATED, response)

        dev_otp = otp_code if settings.development_otp_enabled else None
        otp_token = otp_service.create_otp_token(payload)

        return (
            PasswordResetResponse(
                message="If the email exists, a reset code has been sent",
                reset_token=payload["flow_token"],
                development_otp=dev_otp,
            ),
            otp_token,
        )

    def verify_password_reset_otp(
        self, db: Session, reset_token: str, otp_code: str, flow_payload: dict
    ) -> tuple[dict, str]:
        if not flow_payload:
            raise ValueError("Reset session expired or invalid")

        if flow_payload.get("flow_token") != reset_token:
            raise ValueError("Invalid reset token")

        if flow_payload.get("stage") != "pending_otp":
            raise ValueError("Reset request already processed")

        verified, updated_payload, reason = otp_service.verify(flow_payload, "password_reset", otp_code)

        otp_record = otp_verification_repository.get_latest_by_flow_token(
            db, flow_payload["flow_token"], "password_reset"
        )
        if not verified:
            if otp_record and otp_record.status == "pending":
                otp_verification_repository.update_attempts(db, otp_record)
            if reason == "invalid" and updated_payload:
                raise RetryableOTPError("Invalid OTP code", updated_payload)
            raise ValueError("Invalid or expired OTP")

        if otp_record and otp_record.status == "pending":
            otp_verification_repository.mark_verified(db, otp_record)

        new_payload = {**flow_payload, "stage": "otp_verified"}
        otp_token = otp_service.create_otp_token(new_payload)

        return (
            {
                "message": "OTP verified successfully",
                "verified_reset_token": flow_payload["flow_token"],
                "reset_id": flow_payload["user_id"],
            },
            otp_token,
        )

    def complete_password_reset(
        self,
        db: Session,
        verified_reset_token: str,
        new_password: str,
        confirm_new_password: str,
        flow_payload: dict,
    ) -> tuple[SuccessResponse, None]:
        if not flow_payload:
            raise ValueError("Reset session expired or invalid")

        if flow_payload.get("flow_token") != verified_reset_token:
            raise ValueError("Invalid reset token")

        if flow_payload.get("stage") != "otp_verified":
            raise ValueError("OTP has not been verified")

        if new_password != confirm_new_password:
            raise ValueError("Passwords do not match")

        valid, errors = validate_password_policy(new_password)
        if not valid:
            raise ValueError("; ".join(errors))

        password_hash = hash_password(new_password)
        user_repository.update_password(db, flow_payload["user_id"], password_hash)

        otp_record = otp_verification_repository.get_latest_by_flow_token(
            db, flow_payload["flow_token"], "password_reset"
        )
        if otp_record and otp_record.status == "verified":
            otp_verification_repository.mark_used(db, otp_record)

        return SuccessResponse(message="Password reset successfully"), None


password_service = PasswordService()
