import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import create_access_token, create_refresh_token, decode_token, hash_token
from app.repositories.refresh_token_repository import refresh_token_repository


class TokenService:
    def create_token_pair(self, db: Session, user_id: int, email: str, role: str) -> dict:
        access_token = create_access_token(data={"sub": str(user_id), "email": email, "role": role})
        jti = uuid.uuid4().hex
        refresh_token = create_refresh_token(data={"sub": str(user_id)}, jti=jti)

        expires_at = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(
            days=settings.REFRESH_TOKEN_EXPIRE_DAYS
        )
        refresh_token_repository.create(
            db,
            user_id=user_id,
            jti=jti,
            token_hash=hash_token(refresh_token),
            expires_at=expires_at,
        )

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
        }

    def is_token_valid(self, db: Session, refresh_token: str) -> bool:
        jti = self._extract_jti(refresh_token)
        if not jti:
            return False
        record = refresh_token_repository.get_by_jti(db, jti)
        return record is not None and not record.revoked

    def revoke_token(self, db: Session, refresh_token: str) -> bool:
        jti = self._extract_jti(refresh_token)
        if not jti:
            return False
        return refresh_token_repository.revoke_by_jti(db, jti)

    def revoke_all_user_tokens(self, db: Session, user_id: int) -> int:
        return refresh_token_repository.revoke_all_for_user(db, user_id)

    def _extract_jti(self, refresh_token: str) -> str | None:
        if not refresh_token:
            return None
        try:
            payload = decode_token(refresh_token)
        except ValueError:
            return None
        if payload.get("type") != "refresh":
            return None
        return payload.get("jti")


token_service = TokenService()
