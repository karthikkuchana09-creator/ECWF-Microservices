from datetime import datetime, timezone

from sqlalchemy.orm import Session
from app.core.security import verify_password, decode_token
from app.repositories.user_repository import user_repository
from app.repositories.refresh_token_repository import refresh_token_repository
from app.services.token_service import token_service
from app.schemas.auth import LoginResponse
from app.schemas.user import UserInfo
from app.schemas.common import SuccessResponse
from app.core.enums import UserStatus


class AuthService:
    def login(self, db: Session, email: str, password: str) -> LoginResponse:
        user = user_repository.get_by_email(db, email)
        if not user:
            raise ValueError("Invalid email or password")
        if not verify_password(password, user.password_hash):
            raise ValueError("Invalid email or password")
        if user.status == UserStatus.LOCKED:
            raise ValueError("Account is locked")
        if user.status == UserStatus.INACTIVE:
            raise ValueError("Account is inactive")

        tokens = token_service.create_token_pair(db, user.id, user.email, user.role)

        return LoginResponse(
            access_token=tokens["access_token"],
            refresh_token=tokens["refresh_token"],
            token_type="bearer",
            user=UserInfo(
                id=user.id,
                email=user.email,
                account_type=user.account_type,
                role=user.role,
                must_change_password=bool(user.must_change_password),
                mfa_enabled=bool(user.mfa_enabled),
            ),
            must_change_password=bool(user.must_change_password),
        )

    def validate_credentials(self, db: Session, email: str, password: str) -> dict:
        user = user_repository.get_by_email(db, email)
        if not user:
            raise ValueError("Invalid email or password")
        if not verify_password(password, user.password_hash):
            raise ValueError("Invalid email or password")
        if user.status == UserStatus.LOCKED:
            raise ValueError("Account is locked")
        if user.status == UserStatus.INACTIVE:
            raise ValueError("Account is inactive")

        return {
            "user_id": user.id,
            "email": user.email,
            "role": user.role,
            "account_type": user.account_type,
            "must_change_password": bool(user.must_change_password),
            "mfa_enabled": bool(user.mfa_enabled),
        }

    def refresh_token(self, db: Session, refresh_token: str) -> dict:
        try:
            payload = decode_token(refresh_token)
        except ValueError:
            raise ValueError("Invalid refresh token")

        if payload.get("type") != "refresh":
            raise ValueError("Invalid token type")

        record = refresh_token_repository.get_by_jti(db, payload.get("jti"))
        if not record or record.revoked:
            raise ValueError("Refresh token has been revoked")

        if record.expires_at < datetime.now(timezone.utc).replace(tzinfo=None):
            raise ValueError("Refresh token has expired")

        user = user_repository.get_by_id(db, int(payload.get("sub")))
        if not user:
            raise ValueError("User not found")

        if user.status != UserStatus.ACTIVE.value:
            raise ValueError("Account is inactive")

        token_service.revoke_token(db, refresh_token)

        return token_service.create_token_pair(db, user.id, user.email, user.role)

    def logout(self, db: Session, refresh_token: str = None) -> SuccessResponse:
        if refresh_token:
            token_service.revoke_token(db, refresh_token)
        return SuccessResponse(message="Logged out successfully")

    def get_current_user(self, db: Session, user_id: int) -> UserInfo:
        user = user_repository.get_by_id(db, user_id)
        if not user:
            raise ValueError("User not found")
        return UserInfo(
            id=user.id,
            email=user.email,
            account_type=user.account_type,
            role=user.role,
            must_change_password=bool(user.must_change_password),
            mfa_enabled=bool(user.mfa_enabled),
        )


auth_service = AuthService()
