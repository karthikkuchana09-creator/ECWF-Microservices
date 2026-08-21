from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.core.enums import AccountType, Role
from app.dependencies.authentication import get_current_user_id
from app.dependencies.database import get_db
from app.repositories.user_repository import user_repository


def require_account_type(account_type: AccountType):
    def _dependency(user_id: int = Depends(get_current_user_id), db: Session = Depends(get_db)) -> int:
        user = user_repository.get_by_id(db, user_id)
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
        if user.account_type != account_type:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"This resource is only available to {account_type.value} accounts",
            )
        return user_id

    return _dependency


def require_role(role: Role):
    def _dependency(user_id: int = Depends(get_current_user_id), db: Session = Depends(get_db)) -> int:
        user = user_repository.get_by_id(db, user_id)
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
        if user.role != role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"This operation requires the {role.value} role",
            )
        return user_id

    return _dependency
