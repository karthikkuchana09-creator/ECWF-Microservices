from typing import Optional

from sqlalchemy.orm import Session

from app.models.user_oauth_account import UserOAuthAccount

PROVIDER_GOOGLE = "google"


class UserOAuthAccountRepository:
    def get_by_provider_account(
        self, db: Session, provider: str, provider_account_id: str
    ) -> Optional[UserOAuthAccount]:
        return (
            db.query(UserOAuthAccount)
            .filter(
                UserOAuthAccount.provider == provider,
                UserOAuthAccount.provider_account_id == provider_account_id,
            )
            .first()
        )

    def get_by_user_and_provider(
        self, db: Session, user_id: int, provider: str
    ) -> Optional[UserOAuthAccount]:
        return (
            db.query(UserOAuthAccount)
            .filter(
                UserOAuthAccount.user_id == user_id,
                UserOAuthAccount.provider == provider,
            )
            .first()
        )

    def create(self, db: Session, **kwargs) -> UserOAuthAccount:
        account = UserOAuthAccount(**kwargs)
        db.add(account)
        db.commit()
        db.refresh(account)
        return account

    def delete(self, db: Session, account: UserOAuthAccount) -> None:
        db.delete(account)
        db.commit()


user_oauth_account_repository = UserOAuthAccountRepository()
