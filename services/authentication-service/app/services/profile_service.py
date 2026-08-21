from sqlalchemy.orm import Session
from app.core.security import hash_password, verify_password, validate_password_policy
from app.repositories.user_repository import user_repository
from app.schemas.user import ProfileUpdateRequest, UserProfileResponse


class ProfileService:
    def _to_response(self, user) -> UserProfileResponse:
        return UserProfileResponse(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            account_type=user.account_type,
            role=user.role,
            status=user.status,
            is_email_verified=user.is_email_verified,
            created_at=user.created_at,
            updated_at=user.updated_at,
        )

    def get_profile(self, db: Session, user_id: int) -> UserProfileResponse:
        user = user_repository.get_by_id(db, user_id)
        if not user:
            raise ValueError("User not found")
        return self._to_response(user)

    def update_profile(self, db: Session, user_id: int, data: ProfileUpdateRequest) -> UserProfileResponse:
        user = user_repository.get_by_id(db, user_id)
        if not user:
            raise ValueError("User not found")

        updates = {}
        if data.full_name is not None:
            full_name = data.full_name.strip()
            if not full_name:
                raise ValueError("Full name cannot be empty")
            updates["full_name"] = full_name

        if updates:
            user_repository.update(db, user_id, **updates)

        return self._to_response(user_repository.get_by_id(db, user_id))

    def change_password(
        self, db: Session, user_id: int, current_password: str, new_password: str, confirm_password: str
    ) -> None:
        user = user_repository.get_by_id(db, user_id)
        if not user:
            raise ValueError("User not found")

        if not verify_password(current_password, user.password_hash):
            raise ValueError("Current password is incorrect")

        if new_password != confirm_password:
            raise ValueError("Passwords do not match")

        valid, errors = validate_password_policy(new_password)
        if not valid:
            raise ValueError("; ".join(errors))

        user_repository.update_password(db, user_id, hash_password(new_password))
        if getattr(user, "must_change_password", False):
            user_repository.update(db, user_id, must_change_password=False)


profile_service = ProfileService()
