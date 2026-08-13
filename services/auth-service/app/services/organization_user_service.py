from sqlalchemy.orm import Session

from app.core.enums import Role, UserStatus
from app.models.user import User
from app.repositories.user_repository import user_repository
from app.schemas.common import SuccessResponse
from app.schemas.organization_user import (
    OrganizationUserListResponse,
    OrganizationUserResponse,
    OrganizationUserStatusUpdateRequest,
    OrganizationUserUpdateRequest,
)
from app.services.token_service import token_service

USER_NOT_FOUND = "User not found"
ASSIGNABLE_ROLES = {Role.TENANT_USER.value}


class OrganizationUserService:
    def _get_admin(self, db: Session, admin_user_id: int) -> User:
        admin = user_repository.get_by_id(db, admin_user_id)
        if not admin:
            raise ValueError(USER_NOT_FOUND)
        if admin.role != Role.TENANT_ADMIN:
            raise ValueError("Only tenant admins can manage organization users")
        if not admin.tenant_id:
            raise ValueError("No organization is associated with this account")
        return admin

    def _get_scoped_target(self, db: Session, target_user_id: int, tenant_id: int) -> User:
        target = user_repository.get_by_id_and_tenant(db, target_user_id, tenant_id)
        if not target:
            raise ValueError(USER_NOT_FOUND)
        return target

    @staticmethod
    def _to_response(user: User) -> OrganizationUserResponse:
        return OrganizationUserResponse(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            account_type=user.account_type,
            role=user.role,
            status=user.status,
            is_email_verified=user.is_email_verified,
            tenant_id=user.tenant_id,
            organization_id=user.organization_id,
            created_at=user.created_at,
            updated_at=user.updated_at,
        )

    def list_users(self, db: Session, admin_user_id: int) -> OrganizationUserListResponse:
        admin = self._get_admin(db, admin_user_id)
        users = user_repository.list_by_tenant(db, admin.tenant_id)
        return OrganizationUserListResponse(
            users=[self._to_response(user) for user in users],
            total=len(users),
        )

    def get_user(self, db: Session, admin_user_id: int, target_user_id: int) -> OrganizationUserResponse:
        admin = self._get_admin(db, admin_user_id)
        target = self._get_scoped_target(db, target_user_id, admin.tenant_id)
        return self._to_response(target)

    def update_user(
        self,
        db: Session,
        admin_user_id: int,
        target_user_id: int,
        request: OrganizationUserUpdateRequest,
    ) -> OrganizationUserResponse:
        admin = self._get_admin(db, admin_user_id)
        target = self._get_scoped_target(db, target_user_id, admin.tenant_id)

        if not request.full_name and not request.role:
            raise ValueError("No fields to update")

        changes = {}

        if request.full_name is not None:
            full_name = request.full_name.strip()
            if not full_name:
                raise ValueError("full_name cannot be empty")
            changes["full_name"] = full_name

        if request.role is not None:
            role = request.role.strip().lower()
            if role not in ASSIGNABLE_ROLES:
                raise ValueError("Only the tenant_user role can be assigned")
            if target.id == admin.id:
                raise ValueError("Cannot change your own role")
            changes["role"] = role

        for key, value in changes.items():
            setattr(target, key, value)
        db.commit()
        db.refresh(target)
        return self._to_response(target)

    def update_status(
        self,
        db: Session,
        admin_user_id: int,
        target_user_id: int,
        request: OrganizationUserStatusUpdateRequest,
    ) -> OrganizationUserResponse:
        admin = self._get_admin(db, admin_user_id)
        target = self._get_scoped_target(db, target_user_id, admin.tenant_id)

        status_value = request.status.value
        if status_value not in (UserStatus.ACTIVE.value, UserStatus.INACTIVE.value):
            raise ValueError("status must be 'active' or 'inactive'")
        if target.id == admin.id and status_value == UserStatus.INACTIVE.value:
            raise ValueError("Cannot deactivate your own account")

        target.status = status_value
        db.commit()
        db.refresh(target)

        if status_value == UserStatus.INACTIVE.value:
            token_service.revoke_all_user_tokens(db, target.id)

        return self._to_response(target)

    def remove_user(self, db: Session, admin_user_id: int, target_user_id: int) -> SuccessResponse:
        admin = self._get_admin(db, admin_user_id)
        target = self._get_scoped_target(db, target_user_id, admin.tenant_id)

        if target.id == admin.id:
            raise ValueError("Cannot remove your own account")

        target.status = UserStatus.INACTIVE.value
        db.commit()
        db.refresh(target)
        token_service.revoke_all_user_tokens(db, target.id)
        return SuccessResponse(message="User removed")


organization_user_service = OrganizationUserService()
