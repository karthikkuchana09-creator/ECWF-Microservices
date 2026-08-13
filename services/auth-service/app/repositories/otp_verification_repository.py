from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from app.models.otp_verification import OtpVerification


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class OtpVerificationRepository:
    def create(
        self,
        db: Session,
        *,
        email: str,
        purpose: str,
        flow_token: str,
        otp_hash: str,
        expires_at: datetime,
    ) -> OtpVerification:
        record = OtpVerification(
            email=email,
            purpose=purpose,
            flow_token=flow_token,
            otp_hash=otp_hash,
            attempts=0,
            status="pending",
            expires_at=expires_at,
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record

    def get_latest_by_flow_token(
        self, db: Session, flow_token: str, purpose: str
    ) -> Optional[OtpVerification]:
        return (
            db.query(OtpVerification)
            .filter(
                OtpVerification.flow_token == flow_token,
                OtpVerification.purpose == purpose,
            )
            .order_by(OtpVerification.id.desc())
            .first()
        )

    def get_pending_by_email(
        self, db: Session, email: str, purpose: str
    ) -> Optional[OtpVerification]:
        return (
            db.query(OtpVerification)
            .filter(
                OtpVerification.email == email,
                OtpVerification.purpose == purpose,
                OtpVerification.status == "pending",
                OtpVerification.expires_at > _utcnow_naive(),
            )
            .order_by(OtpVerification.id.desc())
            .first()
        )

    def update_attempts(self, db: Session, record: OtpVerification) -> None:
        record.attempts += 1
        db.commit()

    def mark_verified(self, db: Session, record: OtpVerification) -> None:
        record.status = "verified"
        record.verified_at = _utcnow_naive()
        db.commit()

    def mark_used(self, db: Session, record: OtpVerification) -> None:
        record.status = "used"
        record.consumed_at = _utcnow_naive()
        db.commit()


otp_verification_repository = OtpVerificationRepository()
