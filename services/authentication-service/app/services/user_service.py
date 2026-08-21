from sqlalchemy.orm import Session
from typing import Optional
from app.core.security import hash_password
from app.repositories.user_repository import user_repository
from app.models.user import User


class UserService:
    def get_user_by_id(self, db: Session, user_id: int) -> Optional[User]:
        return user_repository.get_by_id(db, user_id)

    def get_user_by_email(self, db: Session, email: str) -> Optional[User]:
        return user_repository.get_by_email(db, email)

    def create_user(self, db: Session, email: str, full_name: str, password: str,
                    account_type: str, role: str, organization_id: Optional[int] = None,
                    tenant_id: Optional[int] = None) -> User:
        password_hash = hash_password(password)
        return user_repository.create(
            db,
            email=email,
            full_name=full_name,
            password_hash=password_hash,
            account_type=account_type,
            role=role,
            organization_id=organization_id,
            tenant_id=tenant_id,
            status="active",
            is_email_verified=True,
        )

    def update_password(self, db: Session, user_id: int, new_password: str) -> bool:
        password_hash = hash_password(new_password)
        return user_repository.update_password(db, user_id, password_hash)

    def list_users(self, db: Session, skip: int = 0, limit: int = 100):
        return user_repository.list_users(db, skip, limit)


user_service = UserService()
