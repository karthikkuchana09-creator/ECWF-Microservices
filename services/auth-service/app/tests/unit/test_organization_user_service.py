import pytest

from app.core.enums import UserStatus
from app.core.security import hash_password
from app.repositories.user_repository import user_repository
from app.schemas.organization_user import (
    OrganizationUserStatusUpdateRequest,
    OrganizationUserUpdateRequest,
)
from app.services.organization_user_service import organization_user_service
from app.services.token_service import token_service


def _create_user(
    db,
    email="admin@company.com",
    account_type="organization",
    role="tenant_admin",
    organization_id=10,
    tenant_id=20,
    full_name="Jane Admin",
):
    user_repository.create(
        db,
        email=email,
        full_name=full_name,
        password_hash=hash_password("Str0ng@Pass"),
        account_type=account_type,
        role=role,
        status="active",
        is_email_verified=True,
        organization_id=organization_id,
        tenant_id=tenant_id,
    )
    return user_repository.get_by_email(db, email)


def test_list_users_returns_only_own_tenant(db_session):
    admin = _create_user(db_session)
    _create_user(db_session, email="member1@company.com", role="tenant_user", full_name="Member One")
    _create_user(db_session, email="member2@company.com", role="tenant_user", full_name="Member Two")
    _create_user(
        db_session,
        email="other@other.com",
        role="tenant_admin",
        organization_id=11,
        tenant_id=21,
    )

    result = organization_user_service.list_users(db_session, admin.id)

    assert result.total == 3
    emails = {u.email for u in result.users}
    assert emails == {"admin@company.com", "member1@company.com", "member2@company.com"}


def test_get_user_returns_tenant_member(db_session):
    admin = _create_user(db_session)
    member = _create_user(db_session, email="member@company.com", role="tenant_user", full_name="Member")

    result = organization_user_service.get_user(db_session, admin.id, member.id)

    assert result.id == member.id
    assert result.email == "member@company.com"
    assert result.role == "tenant_user"
    assert result.tenant_id == 20


def test_get_user_cross_tenant_rejected(db_session):
    admin = _create_user(db_session)
    other = _create_user(
        db_session,
        email="other@other.com",
        role="tenant_admin",
        organization_id=11,
        tenant_id=21,
    )

    with pytest.raises(ValueError, match="User not found"):
        organization_user_service.get_user(db_session, admin.id, other.id)


def test_get_user_missing_rejected(db_session):
    admin = _create_user(db_session)
    with pytest.raises(ValueError, match="User not found"):
        organization_user_service.get_user(db_session, admin.id, 999999)


def test_update_user_updates_full_name(db_session):
    admin = _create_user(db_session)
    member = _create_user(db_session, email="member@company.com", role="tenant_user")

    result = organization_user_service.update_user(
        db_session, admin.id, member.id, OrganizationUserUpdateRequest(full_name="  Updated Name  ")
    )

    assert result.full_name == "Updated Name"
    assert result.role == "tenant_user"


def test_update_user_assigns_tenant_user_role(db_session):
    admin = _create_user(db_session)
    member = _create_user(db_session, email="member@company.com", role="tenant_user")

    result = organization_user_service.update_user(
        db_session, admin.id, member.id, OrganizationUserUpdateRequest(role="tenant_user")
    )

    assert result.role == "tenant_user"


def test_update_user_rejects_role_escalation(db_session):
    admin = _create_user(db_session)
    member = _create_user(db_session, email="member@company.com", role="tenant_user")

    with pytest.raises(ValueError, match="tenant_user role"):
        organization_user_service.update_user(
            db_session, admin.id, member.id, OrganizationUserUpdateRequest(role="tenant_admin")
        )


def test_update_user_rejects_self_role_change(db_session):
    admin = _create_user(db_session)
    with pytest.raises(ValueError, match="Cannot change your own role"):
        organization_user_service.update_user(
            db_session, admin.id, admin.id, OrganizationUserUpdateRequest(role="tenant_user")
        )


def test_update_user_rejects_empty_full_name(db_session):
    admin = _create_user(db_session)
    member = _create_user(db_session, email="member@company.com", role="tenant_user")

    with pytest.raises(ValueError, match="cannot be empty"):
        organization_user_service.update_user(
            db_session, admin.id, member.id, OrganizationUserUpdateRequest(full_name="   ")
        )


def test_update_user_rejects_no_fields(db_session):
    admin = _create_user(db_session)
    member = _create_user(db_session, email="member@company.com", role="tenant_user")

    with pytest.raises(ValueError, match="No fields to update"):
        organization_user_service.update_user(db_session, admin.id, member.id, OrganizationUserUpdateRequest())


def test_update_user_cross_tenant_rejected(db_session):
    admin = _create_user(db_session)
    other = _create_user(
        db_session,
        email="other@other.com",
        role="tenant_admin",
        organization_id=11,
        tenant_id=21,
    )

    with pytest.raises(ValueError, match="User not found"):
        organization_user_service.update_user(
            db_session, admin.id, other.id, OrganizationUserUpdateRequest(full_name="Hacked")
        )


def test_update_status_deactivates_user(db_session):
    admin = _create_user(db_session)
    member = _create_user(db_session, email="member@company.com", role="tenant_user")

    result = organization_user_service.update_status(
        db_session, admin.id, member.id, OrganizationUserStatusUpdateRequest(status=UserStatus.INACTIVE)
    )

    assert result.status == "inactive"


def test_update_status_reactivates_user(db_session):
    admin = _create_user(db_session)
    member = _create_user(
        db_session, email="member@company.com", role="tenant_user", full_name="Member"
    )
    user_repository.update(db_session, member.id, status="inactive")

    result = organization_user_service.update_status(
        db_session, admin.id, member.id, OrganizationUserStatusUpdateRequest(status=UserStatus.ACTIVE)
    )

    assert result.status == "active"


def test_update_status_rejects_locked_status(db_session):
    admin = _create_user(db_session)
    member = _create_user(db_session, email="member@company.com", role="tenant_user")

    with pytest.raises(ValueError, match="active.*inactive"):
        organization_user_service.update_status(
            db_session, admin.id, member.id, OrganizationUserStatusUpdateRequest(status=UserStatus.LOCKED)
        )


def test_update_status_rejects_self_deactivation(db_session):
    admin = _create_user(db_session)
    with pytest.raises(ValueError, match="Cannot deactivate your own account"):
        organization_user_service.update_status(
            db_session, admin.id, admin.id, OrganizationUserStatusUpdateRequest(status=UserStatus.INACTIVE)
        )


def test_update_status_cross_tenant_rejected(db_session):
    admin = _create_user(db_session)
    other = _create_user(
        db_session,
        email="other@other.com",
        role="tenant_admin",
        organization_id=11,
        tenant_id=21,
    )

    with pytest.raises(ValueError, match="User not found"):
        organization_user_service.update_status(
            db_session, admin.id, other.id, OrganizationUserStatusUpdateRequest(status=UserStatus.INACTIVE)
        )


def test_update_status_deactivation_revokes_sessions(db_session):
    admin = _create_user(db_session)
    member = _create_user(db_session, email="member@company.com", role="tenant_user")
    tokens = token_service.create_token_pair(db_session, member.id, member.email, member.role)
    assert token_service.is_token_valid(db_session, tokens["refresh_token"]) is True

    organization_user_service.update_status(
        db_session, admin.id, member.id, OrganizationUserStatusUpdateRequest(status=UserStatus.INACTIVE)
    )

    assert token_service.is_token_valid(db_session, tokens["refresh_token"]) is False


def test_remove_user_soft_deletes_and_revokes_sessions(db_session):
    admin = _create_user(db_session)
    member = _create_user(db_session, email="member@company.com", role="tenant_user")
    tokens = token_service.create_token_pair(db_session, member.id, member.email, member.role)

    result = organization_user_service.remove_user(db_session, admin.id, member.id)

    assert result.message == "User removed"
    refreshed = user_repository.get_by_id(db_session, member.id)
    assert refreshed.status == "inactive"
    assert token_service.is_token_valid(db_session, tokens["refresh_token"]) is False


def test_remove_user_rejects_self_removal(db_session):
    admin = _create_user(db_session)
    with pytest.raises(ValueError, match="Cannot remove your own account"):
        organization_user_service.remove_user(db_session, admin.id, admin.id)


def test_remove_user_cross_tenant_rejected(db_session):
    admin = _create_user(db_session)
    other = _create_user(
        db_session,
        email="other@other.com",
        role="tenant_admin",
        organization_id=11,
        tenant_id=21,
    )

    with pytest.raises(ValueError, match="User not found"):
        organization_user_service.remove_user(db_session, admin.id, other.id)
