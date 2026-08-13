from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from app.models.refresh_token import RefreshToken


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class RefreshTokenRepository:
    def create(
        self,
        db: Session,
        *,
        user_id: int,
        jti: str,
        token_hash: str,
        expires_at: datetime,
    ) -> RefreshToken:
        record = RefreshToken(
            user_id=user_id,
            jti=jti,
            token_hash=token_hash,
            expires_at=expires_at,
            revoked=False,
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record

    def get_by_jti(self, db: Session, jti: str) -> Optional[RefreshToken]:
        return db.query(RefreshToken).filter(RefreshToken.jti == jti).first()

    def revoke_by_jti(self, db: Session, jti: str) -> bool:
        record = self.get_by_jti(db, jti)
        if not record or record.revoked:
            return False
        record.revoked = True
        record.revoked_at = _utcnow_naive()
        db.commit()
        return True

    def revoke_all_for_user(self, db: Session, user_id: int) -> int:
        now = _utcnow_naive()
        records = (
            db.query(RefreshToken)
            .filter(RefreshToken.user_id == user_id, RefreshToken.revoked == False)  # noqa: E712
            .all()
        )
        for record in records:
            record.revoked = True
            record.revoked_at = now
        if records:
            db.commit()
        return len(records)


refresh_token_repository = RefreshTokenRepository()
