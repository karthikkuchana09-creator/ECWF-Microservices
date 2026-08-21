from sqlalchemy.orm import Session
from sqlalchemy import select
from typing import Optional
from app.models.user import User


class UserRepository:
    def get_by_id(self, db: Session, user_id: int) -> Optional[User]:
        return db.query(User).filter(User.id == user_id).first()

    def get_by_email(self, db: Session, email: str) -> Optional[User]:
        return db.query(User).filter(User.email == email).first()

    def get_by_id_and_tenant(self, db: Session, user_id: int, tenant_id: int) -> Optional[User]:
        return db.query(User).filter(User.id == user_id, User.tenant_id == tenant_id).first()

    def create(self, db: Session, **kwargs) -> User:
        user = User(**kwargs)
        db.add(user)
        db.commit()
        db.refresh(user)
        return user

    def update(self, db: Session, user_id: int, **kwargs) -> Optional[User]:
        user = self.get_by_id(db, user_id)
        if user:
            for key, value in kwargs.items():
                setattr(user, key, value)
            db.commit()
            db.refresh(user)
        return user

    def delete(self, db: Session, user_id: int) -> bool:
        user = self.get_by_id(db, user_id)
        if not user:
            return False
        db.delete(user)
        db.commit()
        return True

    def update_password(self, db: Session, user_id: int, password_hash: str) -> bool:
        user = self.get_by_id(db, user_id)
        if user:
            user.password_hash = password_hash
            db.commit()
            return True
        return False

    def list_users(self, db: Session, skip: int = 0, limit: int = 100):
        return db.query(User).offset(skip).limit(limit).all()

    def list_by_tenant(self, db: Session, tenant_id: int, skip: int = 0, limit: int = 100):
        return (
            db.query(User)
            .filter(User.tenant_id == tenant_id)
            .offset(skip)
            .limit(limit)
            .all()
        )

    def count_users(self, db: Session) -> int:
        return db.query(User).count()

    def count_by_tenant(self, db: Session, tenant_id: int) -> int:
        return db.query(User).filter(User.tenant_id == tenant_id).count()

    def set_mfa_enabled(self, db: Session, user_id: int, enabled: bool) -> bool:
        user = self.get_by_id(db, user_id)
        if not user:
            return False
        user.mfa_enabled = enabled
        db.commit()
        return True

    def get_mfa_status(self, db: Session, user_id: int) -> bool | None:
        user = self.get_by_id(db, user_id)
        if not user:
            return None
        return user.mfa_enabled


user_repository = UserRepository()
