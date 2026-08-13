import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException

from app.core.security import hash_password, hash_token
from app.repositories.invitation_repository import invitation_repository
from app.repositories.user_repository import user_repository
from app.schemas.invitation import AcceptInvitationRequest, OrganizationUserInviteRequest
from app.services.invitation_service import (
    InvitationCancelError,
    InvitationRedeemError,
    invitation_service,
)


def run(coro):
    return asyncio.run(coro)


class FakeResponse:
    def __init__(self, status_code, data=None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data


def _create_user(
    db,
    email="admin@company.com",
    account_type="organization",
    role="tenant_admin",
    organization_id=10,
    tenant_id=20,
):
    user_repository.create(
        db,
        email=email,
        full_name="Jane Admin",
        password_hash=hash_password("Str0ng@Pass"),
        account_type=account_type,
        role=role,
        status="active",
        is_email_verified=True,
        organization_id=organization_id,
        tenant_id=tenant_id,
    )
    return user_repository.get_by_email(db, email)


@pytest.fixture()
def fake_notification(monkeypatch):
    calls = []

    async def fake_call(client, method, url, service_label, data=None):
        calls.append((method, url, data))
        return FakeResponse(201, {"status": "queued"})

    monkeypatch.setattr("app.services.invitation_service.call_downstream", fake_call)
    return calls


def test_invite_success_creates_pending_invitation(db_session, fake_notification):
    admin = _create_user(db_session)
    result = run(
        invitation_service.invite_organization_user(
            db_session, admin.id, OrganizationUserInviteRequest(email=" member@company.com ")
        )
    )

    assert result.email == "member@company.com"
    assert result.role == "tenant_user"
    assert result.status == "pending"
    assert result.tenant_id == 20
    assert result.organization_id == 10
    assert result.invitation_token
    assert result.expires_at is not None

    stored = invitation_repository.get_pending_by_email(db_session, "member@company.com")
    assert stored is not None
    assert stored.status == "pending"
    assert stored.role == "tenant_user"
    assert stored.tenant_id == 20
    assert stored.organization_id == 10
    assert stored.invited_by_user_id == admin.id
    assert stored.token_hash == hash_token(result.invitation_token)
    assert stored.token_hash != result.invitation_token


def test_invite_sends_notification_email(db_session, fake_notification):
    admin = _create_user(db_session)
    run(
        invitation_service.invite_organization_user(
            db_session, admin.id, OrganizationUserInviteRequest(email="member@company.com")
        )
    )

    method, url, data = fake_notification[0]
    assert method == "POST"
    assert url.endswith("/internal/v1/notifications/email")
    assert data["recipient"] == "member@company.com"
    assert data["template_name"] == "invitation"
    assert "http://localhost:3000/invitations/" in data["body"]
    assert data["template_variables"]["tenant_id"] == 20
    assert data["template_variables"]["organization_id"] == 10


def test_invite_rejects_non_admin_caller(db_session, fake_notification):
    user = _create_user(db_session, role="tenant_user", email="user@company.com")
    with pytest.raises(ValueError, match="Only tenant admins"):
        run(
            invitation_service.invite_organization_user(
                db_session, user.id, OrganizationUserInviteRequest(email="member@company.com")
            )
        )
    assert fake_notification == []


def test_invite_rejects_tenant_admin_role_assignment(db_session, fake_notification):
    admin = _create_user(db_session)
    with pytest.raises(ValueError, match="tenant_user role"):
        run(
            invitation_service.invite_organization_user(
                db_session,
                admin.id,
                OrganizationUserInviteRequest(email="member@company.com", role="tenant_admin"),
            )
        )
    assert fake_notification == []


def test_invite_rejects_personal_email(db_session, fake_notification):
    admin = _create_user(db_session)
    with pytest.raises(ValueError, match="business email"):
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, OrganizationUserInviteRequest(email="member@gmail.com")
            )
        )
    assert fake_notification == []


def test_invite_rejects_existing_member(db_session, fake_notification):
    admin = _create_user(db_session)
    user_repository.create(
        db_session,
        email="member@company.com",
        full_name="Member",
        password_hash=hash_password("Str0ng@Pass"),
        account_type="organization",
        role="tenant_user",
        status="active",
        is_email_verified=True,
        organization_id=10,
        tenant_id=20,
    )
    with pytest.raises(ValueError, match="already a member"):
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, OrganizationUserInviteRequest(email="member@company.com")
            )
        )
    assert fake_notification == []


def test_invite_rejects_already_registered_user(db_session, fake_notification):
    admin = _create_user(db_session)
    user_repository.create(
        db_session,
        email="member@company.com",
        full_name="Member",
        password_hash=hash_password("Str0ng@Pass"),
        account_type="individual",
        role="individual_user",
        status="active",
        is_email_verified=True,
        organization_id=None,
        tenant_id=None,
    )
    with pytest.raises(ValueError, match="already registered"):
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, OrganizationUserInviteRequest(email="member@company.com")
            )
        )
    assert fake_notification == []


def test_invite_rejects_pending_invitation_duplicate(db_session, fake_notification):
    admin = _create_user(db_session)
    run(
        invitation_service.invite_organization_user(
            db_session, admin.id, OrganizationUserInviteRequest(email="member@company.com")
        )
    )
    with pytest.raises(ValueError, match="already pending"):
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, OrganizationUserInviteRequest(email="member@company.com")
            )
        )


def test_invite_user_not_found(db_session, fake_notification):
    with pytest.raises(ValueError, match="User not found"):
        run(
            invitation_service.invite_organization_user(
                db_session, 999999, OrganizationUserInviteRequest(email="member@company.com")
            )
        )
    assert fake_notification == []


def test_invite_rejects_admin_without_org_context(db_session, fake_notification):
    admin = _create_user(db_session, email="admin2@company.com", organization_id=None, tenant_id=None)
    with pytest.raises(ValueError, match="No organization is associated"):
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, OrganizationUserInviteRequest(email="member@company.com")
            )
        )
    assert fake_notification == []


def test_invite_propagates_notification_failure(db_session, monkeypatch):
    admin = _create_user(db_session)

    async def fake_call(client, method, url, service_label, data=None):
        return FakeResponse(500, {"detail": "smtp down"})

    monkeypatch.setattr("app.services.invitation_service.call_downstream", fake_call)
    with pytest.raises(HTTPException) as exc_info:
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, OrganizationUserInviteRequest(email="member@company.com")
            )
        )
    assert exc_info.value.status_code == 502


# ---------------------------------------------------------------------------
# accept_invitation
# ---------------------------------------------------------------------------

def _create_invitation(db, token="invite-secret-token", **overrides):
    invitation = invitation_repository.create(
        db,
        email=overrides.pop("email", "member@company.com"),
        tenant_id=overrides.pop("tenant_id", 20),
        organization_id=overrides.pop("organization_id", 10),
        invited_by_user_id=overrides.pop("invited_by_user_id", 1),
        role=overrides.pop("role", "tenant_user"),
        token_hash=hash_token(token),
        status=overrides.pop("status", "pending"),
        expires_at=overrides.pop(
            "expires_at",
            datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=7),
        ),
        **overrides,
    )
    return invitation, token


def test_accept_new_user_creates_tenant_user(db_session):
    invitation, token = _create_invitation(db_session)
    result = invitation_service.accept_invitation(
        db_session,
        token,
        AcceptInvitationRequest(
            full_name="New Member", password="Str0ng@Pass", confirm_password="Str0ng@Pass"
        ),
    )

    assert result.message == "Invitation accepted"
    assert result.email == "member@company.com"
    assert result.tenant_id == 20
    assert result.organization_id == 10
    assert result.role == "tenant_user"
    assert result.status == "accepted"

    user = user_repository.get_by_email(db_session, "member@company.com")
    assert user is not None
    assert user.full_name == "New Member"
    assert user.tenant_id == 20
    assert user.organization_id == 10
    assert user.role == "tenant_user"
    assert user.account_type == "organization"
    assert user.is_email_verified is True
    assert user.status == "active"
    assert user.password_hash != "Str0ng@Pass"

    stored = invitation_repository.get_by_token_hash(db_session, hash_token(token))
    assert stored.status == "accepted"
    assert stored.accepted_at is not None


def test_accept_is_idempotent_for_existing_member(db_session):
    invitation, token = _create_invitation(db_session)
    member = _create_user(db_session, email="member@company.com", role="tenant_user")
    db_session.flush()

    first = invitation_service.accept_invitation(
        db_session, token, AcceptInvitationRequest()
    )
    second = invitation_service.accept_invitation(
        db_session, token, AcceptInvitationRequest()
    )

    assert first.user_id == member.id
    assert second.user_id == member.id

    stored = invitation_repository.get_by_token_hash(db_session, hash_token(token))
    assert stored.status == "accepted"


def test_accept_attaches_individual_user_to_tenant(db_session):
    invitation, token = _create_invitation(db_session)
    individual = _create_user(
        db_session,
        email="member@company.com",
        account_type="individual",
        role="individual_user",
        organization_id=None,
        tenant_id=None,
    )
    db_session.flush()

    result = invitation_service.accept_invitation(
        db_session,
        token,
        AcceptInvitationRequest(
            full_name="Member", password="Str0ng@Pass", confirm_password="Str0ng@Pass"
        ),
    )

    assert result.user_id == individual.id
    stored = user_repository.get_by_email(db_session, "member@company.com")
    assert stored.tenant_id == 20
    assert stored.organization_id == 10
    assert stored.role == "tenant_user"
    assert stored.account_type == "organization"


def test_accept_rejects_user_in_other_tenant(db_session):
    _create_invitation(db_session)
    _create_user(
        db_session,
        email="member@company.com",
        role="tenant_user",
        organization_id=99,
        tenant_id=99,
    )
    db_session.flush()

    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.accept_invitation(
            db_session,
            "invite-secret-token",
            AcceptInvitationRequest(
                full_name="Member", password="Str0ng@Pass", confirm_password="Str0ng@Pass"
            ),
        )
    assert exc_info.value.status_code == 409
    assert "another organization" in str(exc_info.value)


def test_accept_unknown_token_returns_404(db_session):
    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.accept_invitation(
            db_session, "does-not-exist", AcceptInvitationRequest()
        )
    assert exc_info.value.status_code == 404
    assert "not found" in str(exc_info.value)


def test_accept_replay_is_idempotent_after_success(db_session):
    _, token = _create_invitation(db_session)
    first = invitation_service.accept_invitation(
        db_session,
        token,
        AcceptInvitationRequest(
            full_name="Member", password="Str0ng@Pass", confirm_password="Str0ng@Pass"
        ),
    )

    replay = invitation_service.accept_invitation(
        db_session,
        token,
        AcceptInvitationRequest(
            full_name="Member", password="Str0ng@Pass", confirm_password="Str0ng@Pass"
        ),
    )

    assert first.user_id == replay.user_id
    assert replay.status == "accepted"
    stored = invitation_repository.get_by_token_hash(db_session, hash_token(token))
    assert stored.status == "accepted"
    assert user_repository.count_users(db_session) == 1


def test_accept_marks_expired_invitation(db_session):
    _create_invitation(
        db_session,
        expires_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1),
    )

    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.accept_invitation(
            db_session, "invite-secret-token", AcceptInvitationRequest()
        )
    assert exc_info.value.status_code == 400
    assert "expired" in str(exc_info.value)

    stored = invitation_repository.get_by_token_hash(
        db_session, hash_token("invite-secret-token")
    )
    assert stored.status == "expired"


def test_accept_rejects_cancelled_invitation(db_session):
    _create_invitation(db_session, status="cancelled")
    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.accept_invitation(
            db_session, "invite-secret-token", AcceptInvitationRequest()
        )
    assert exc_info.value.status_code == 400
    assert "cancelled" in str(exc_info.value)


def test_accept_rejects_non_tenant_user_role(db_session):
    _create_invitation(db_session, role="tenant_admin")
    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.accept_invitation(
            db_session, "invite-secret-token", AcceptInvitationRequest()
        )
    assert exc_info.value.status_code == 400
    assert "role is not permitted" in str(exc_info.value)


def test_accept_requires_full_name_for_new_user(db_session):
    _create_invitation(db_session)
    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.accept_invitation(
            db_session,
            "invite-secret-token",
            AcceptInvitationRequest(password="Str0ng@Pass", confirm_password="Str0ng@Pass"),
        )
    assert exc_info.value.status_code == 400
    assert "Full name is required" in str(exc_info.value)


def test_accept_requires_password_for_new_user(db_session):
    _create_invitation(db_session)
    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.accept_invitation(
            db_session, "invite-secret-token", AcceptInvitationRequest(full_name="Member")
        )
    assert exc_info.value.status_code == 400
    assert "password is required" in str(exc_info.value)


def test_accept_rejects_password_mismatch(db_session):
    _create_invitation(db_session)
    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.accept_invitation(
            db_session,
            "invite-secret-token",
            AcceptInvitationRequest(
                full_name="Member", password="Str0ng@Pass", confirm_password="Different1"
            ),
        )
    assert exc_info.value.status_code == 400
    assert "do not match" in str(exc_info.value)


def test_accept_rejects_weak_password(db_session):
    _create_invitation(db_session)
    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.accept_invitation(
            db_session,
            "invite-secret-token",
            AcceptInvitationRequest(
                full_name="Member", password="weak", confirm_password="weak"
            ),
        )
    assert exc_info.value.status_code == 400


def test_accept_response_does_not_expose_sensitive_data(db_session):
    _create_invitation(db_session)
    result = invitation_service.accept_invitation(
        db_session,
        "invite-secret-token",
        AcceptInvitationRequest(
            full_name="Member", password="Str0ng@Pass", confirm_password="Str0ng@Pass"
        ),
    )
    raw = result.model_dump_json()
    assert "password" not in raw.lower()
    assert "token_hash" not in raw
    assert "invitation_token" not in raw


# ---------------------------------------------------------------------------
# cancel_invitation
# ---------------------------------------------------------------------------

def test_cancel_pending_invitation(db_session):
    invitation, _ = _create_invitation(db_session)
    admin = _create_user(db_session)

    result = invitation_service.cancel_invitation(db_session, admin.id, invitation.id)

    assert result.message == "Invitation cancelled"
    assert result.invitation_id == invitation.id
    assert result.email == "member@company.com"
    assert result.status == "cancelled"

    stored = invitation_repository.get_by_id(db_session, invitation.id)
    assert stored.status == "cancelled"


def test_cancel_is_idempotent(db_session):
    invitation, _ = _create_invitation(db_session)
    admin = _create_user(db_session)

    first = invitation_service.cancel_invitation(db_session, admin.id, invitation.id)
    second = invitation_service.cancel_invitation(db_session, admin.id, invitation.id)

    assert first.status == "cancelled"
    assert second.status == "cancelled"


def test_cancel_frees_email_for_reinvite(db_session, fake_notification):
    invitation, _ = _create_invitation(db_session)
    admin = _create_user(db_session)
    invitation_service.cancel_invitation(db_session, admin.id, invitation.id)

    assert invitation_repository.get_pending_by_email(db_session, "member@company.com") is None

    result = run(
        invitation_service.invite_organization_user(
            db_session, admin.id, OrganizationUserInviteRequest(email="member@company.com")
        )
    )
    assert result.status == "pending"


def test_cancel_rejects_non_admin(db_session):
    invitation, _ = _create_invitation(db_session)
    user = _create_user(db_session, role="tenant_user", email="user@company.com")

    with pytest.raises(InvitationCancelError) as exc_info:
        invitation_service.cancel_invitation(db_session, user.id, invitation.id)
    assert exc_info.value.status_code == 403


def test_cancel_rejects_accepted_invitation(db_session):
    invitation, token = _create_invitation(db_session)
    admin = _create_user(db_session)
    invitation_service.accept_invitation(
        db_session,
        token,
        AcceptInvitationRequest(
            full_name="Member", password="Str0ng@Pass", confirm_password="Str0ng@Pass"
        ),
    )

    with pytest.raises(InvitationCancelError) as exc_info:
        invitation_service.cancel_invitation(db_session, admin.id, invitation.id)
    assert exc_info.value.status_code == 400
    assert "Only pending" in str(exc_info.value)


def test_cancel_unknown_invitation_returns_404(db_session):
    admin = _create_user(db_session)
    with pytest.raises(InvitationCancelError) as exc_info:
        invitation_service.cancel_invitation(db_session, admin.id, 999999)
    assert exc_info.value.status_code == 404


def test_cancel_scoped_to_own_tenant(db_session):
    invitation, _ = _create_invitation(db_session)
    other_admin = _create_user(db_session, email="other@company.com", tenant_id=99)

    with pytest.raises(InvitationCancelError) as exc_info:
        invitation_service.cancel_invitation(db_session, other_admin.id, invitation.id)
    assert exc_info.value.status_code == 404


def test_cancelled_invitation_cannot_be_redeemed(db_session):
    invitation, token = _create_invitation(db_session)
    admin = _create_user(db_session)
    invitation_service.cancel_invitation(db_session, admin.id, invitation.id)

    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.accept_invitation(
            db_session,
            token,
            AcceptInvitationRequest(
                full_name="Member", password="Str0ng@Pass", confirm_password="Str0ng@Pass"
            ),
        )
    assert exc_info.value.status_code == 400
    assert "cancelled" in str(exc_info.value)
