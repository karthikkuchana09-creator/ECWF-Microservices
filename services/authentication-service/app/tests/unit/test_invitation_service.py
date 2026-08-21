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


def _invite_request(**overrides):
    data = {"full_name": "George Miller", "personal_email": "george.miller@gmail.com"}
    data.update(overrides)
    return OrganizationUserInviteRequest(**data)


@pytest.fixture()
def fake_downstream(monkeypatch):
    calls = []

    async def fake_call(client, method, url, service_label, data=None):
        calls.append((method, url, data))
        if "/organizations/" in url:
            return FakeResponse(
                200,
                {"id": 10, "name": "Acme Org", "primary_domain": "acme.com"},
            )
        return FakeResponse(201, {"status": "queued"})

    monkeypatch.setattr("app.services.invitation_service.call_downstream", fake_call)
    return calls


# ---------------------------------------------------------------------------
# invite_organization_user
# ---------------------------------------------------------------------------

def test_invite_success_creates_pending_invitation(db_session, fake_downstream):
    admin = _create_user(db_session)
    result = run(
        invitation_service.invite_organization_user(
            db_session, admin.id, _invite_request()
        )
    )

    assert result.full_name == "George Miller"
    assert result.personal_email == "george.miller@gmail.com"
    assert result.role_code == "tenant_user"
    assert result.status == "pending"
    assert result.tenant_id == 20
    assert result.organization_id == 10
    assert result.expires_at is not None

    stored = invitation_repository.get_pending_by_email(db_session, "george.miller@gmail.com")
    assert stored is not None
    assert stored.status == "pending"
    assert stored.full_name == "George Miller"
    assert stored.role_code == "tenant_user"
    assert stored.tenant_id == 20
    assert stored.organization_id == 10
    assert stored.invited_by_user_id == admin.id
    assert stored.token_hash != ""


def test_invite_response_does_not_expose_token(db_session, fake_downstream):
    admin = _create_user(db_session)
    result = run(
        invitation_service.invite_organization_user(
            db_session, admin.id, _invite_request()
        )
    )
    raw = result.model_dump_json()
    assert "invitation_token" not in raw
    assert "token_hash" not in raw


def test_invite_sends_notification_to_personal_email(db_session, fake_downstream):
    admin = _create_user(db_session)
    run(
        invitation_service.invite_organization_user(
            db_session, admin.id, _invite_request()
        )
    )

    email_calls = [
        (m, u, d) for m, u, d in fake_downstream if u.endswith("/internal/v1/notifications/email")
    ]
    assert len(email_calls) == 1
    method, url, data = email_calls[0]
    assert method == "POST"
    assert data["recipient"] == "george.miller@gmail.com"
    assert data["template_name"] == "invitation"
    assert "http://localhost:3000/invitations/" in data["body"]
    assert "Acme Org" in data["body"]


def test_invite_allows_personal_email_domain(db_session, fake_downstream):
    admin = _create_user(db_session)
    result = run(
        invitation_service.invite_organization_user(
            db_session, admin.id, _invite_request(personal_email="george@outlook.com")
        )
    )
    assert result.personal_email == "george@outlook.com"


def test_invite_requires_full_name(db_session, fake_downstream):
    admin = _create_user(db_session)
    with pytest.raises(ValueError, match="Full name is required"):
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, _invite_request(full_name="  ")
            )
        )
    assert fake_downstream == []


def test_invite_rejects_non_admin_caller(db_session, fake_downstream):
    user = _create_user(db_session, role="tenant_user", email="user@company.com")
    with pytest.raises(ValueError, match="Only tenant admins"):
        run(
            invitation_service.invite_organization_user(
                db_session, user.id, _invite_request()
            )
        )
    assert fake_downstream == []


def test_invite_rejects_tenant_admin_role_assignment(db_session, fake_downstream):
    admin = _create_user(db_session)
    with pytest.raises(ValueError, match="tenant_user role"):
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, _invite_request(role="tenant_admin")
            )
        )
    assert fake_downstream == []


def test_invite_rejects_existing_member(db_session, fake_downstream):
    admin = _create_user(db_session)
    user_repository.create(
        db_session,
        email="george.miller@gmail.com",
        full_name="George Miller",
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
                db_session, admin.id, _invite_request()
            )
        )
    assert fake_downstream == []


def test_invite_rejects_already_registered_user(db_session, fake_downstream):
    admin = _create_user(db_session)
    user_repository.create(
        db_session,
        email="george.miller@gmail.com",
        full_name="George Miller",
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
                db_session, admin.id, _invite_request()
            )
        )
    assert fake_downstream == []


def test_invite_rejects_pending_invitation_duplicate(db_session, fake_downstream):
    admin = _create_user(db_session)
    run(
        invitation_service.invite_organization_user(
            db_session, admin.id, _invite_request()
        )
    )
    with pytest.raises(ValueError, match="already pending"):
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, _invite_request()
            )
        )


def test_invite_user_not_found(db_session, fake_downstream):
    with pytest.raises(ValueError, match="User not found"):
        run(
            invitation_service.invite_organization_user(
                db_session, 999999, _invite_request()
            )
        )
    assert fake_downstream == []


def test_invite_rejects_admin_without_org_context(db_session, fake_downstream):
    admin = _create_user(db_session, email="admin2@company.com", organization_id=None, tenant_id=None)
    with pytest.raises(ValueError, match="No organization is associated"):
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, _invite_request()
            )
        )
    assert fake_downstream == []


def test_invite_propagates_notification_failure(db_session, monkeypatch):
    admin = _create_user(db_session)

    async def fake_call(client, method, url, service_label, data=None):
        if "/organizations/" in url:
            return FakeResponse(200, {"id": 10, "name": "Acme Org", "primary_domain": "acme.com"})
        return FakeResponse(500, {"detail": "smtp down"})

    monkeypatch.setattr("app.services.invitation_service.call_downstream", fake_call)
    with pytest.raises(HTTPException) as exc_info:
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, _invite_request()
            )
        )
    assert exc_info.value.status_code == 502


def test_invite_propagates_org_lookup_failure(db_session, monkeypatch):
    admin = _create_user(db_session)

    async def fake_call(client, method, url, service_label, data=None):
        return FakeResponse(500, {"detail": "boom"})

    monkeypatch.setattr("app.services.invitation_service.call_downstream", fake_call)
    with pytest.raises(HTTPException) as exc_info:
        run(
            invitation_service.invite_organization_user(
                db_session, admin.id, _invite_request()
            )
        )
    assert exc_info.value.status_code == 502


# ---------------------------------------------------------------------------
# accept_invitation
# ---------------------------------------------------------------------------

def _create_invitation(db, token="invite-secret-token", **overrides):
    invitation = invitation_repository.create(
        db,
        personal_email=overrides.pop("personal_email", "george.miller@gmail.com"),
        full_name=overrides.pop("full_name", "George Miller"),
        tenant_id=overrides.pop("tenant_id", 20),
        organization_id=overrides.pop("organization_id", 10),
        invited_by_user_id=overrides.pop("invited_by_user_id", 1),
        role_code=overrides.pop("role_code", "tenant_user"),
        token_hash=hash_token(token),
        status=overrides.pop("status", "pending"),
        expires_at=overrides.pop(
            "expires_at",
            datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=7),
        ),
        **overrides,
    )
    return invitation, token


def test_accept_provisions_organization_account(db_session, fake_downstream):
    invitation, token = _create_invitation(db_session)
    result = run(invitation_service.accept_invitation(db_session, token, AcceptInvitationRequest()))

    assert result.message == "Invitation accepted"
    assert result.email == "george.miller@acme.com"
    assert result.personal_email == "george.miller@gmail.com"
    assert result.tenant_id == 20
    assert result.organization_id == 10
    assert result.role_code == "tenant_user"
    assert result.status == "accepted"
    assert result.must_change_password is True

    user = user_repository.get_by_email(db_session, "george.miller@acme.com")
    assert user is not None
    assert user.full_name == "George Miller"
    assert user.tenant_id == 20
    assert user.organization_id == 10
    assert user.role == "tenant_user"
    assert user.account_type == "organization"
    assert user.is_email_verified is True
    assert user.status == "active"
    assert user.must_change_password is True
    assert user.password_hash.startswith("$2b$")
    assert user.password_hash != "Temp@1234"

    stored = invitation_repository.get_by_token_hash(db_session, hash_token(token))
    assert stored.status == "accepted"
    assert stored.accepted_at is not None

    membership_call = [
        (m, u, d) for m, u, d in fake_downstream if u.endswith("/internal/v1/memberships")
    ]
    assert len(membership_call) == 1
    _, _, payload = membership_call[0]
    assert payload["tenant_id"] == 20
    assert payload["organization_id"] == 10
    assert payload["user_id"] == user.id
    assert payload["role_code"] == "tenant_user"
    assert payload["status"] == "pending_onboarding"


def test_accept_sends_credentials_to_personal_email(db_session, fake_downstream):
    _, token = _create_invitation(db_session)
    run(invitation_service.accept_invitation(db_session, token, AcceptInvitationRequest()))

    email_calls = [
        (m, u, d) for m, u, d in fake_downstream if u.endswith("/internal/v1/notifications/email")
    ]
    assert len(email_calls) == 1
    _, _, data = email_calls[0]
    assert data["recipient"] == "george.miller@gmail.com"
    assert data["template_name"] == "invitation_account_created"
    assert "george.miller@acme.com" in data["body"]
    assert "Temporary password" in data["body"]


def test_accept_uses_unique_login_email_on_collision(db_session, fake_downstream):
    _create_invitation(db_session)
    user_repository.create(
        db_session,
        email="george.miller@acme.com",
        full_name="Somebody Else",
        password_hash=hash_password("Str0ng@Pass"),
        account_type="organization",
        role="tenant_user",
        status="active",
        is_email_verified=True,
        organization_id=10,
        tenant_id=20,
    )
    result = run(
        invitation_service.accept_invitation(
            db_session, "invite-secret-token", AcceptInvitationRequest()
        )
    )
    assert result.email == "george.miller1@acme.com"


def test_accept_replay_is_idempotent_after_success(db_session, fake_downstream):
    _, token = _create_invitation(db_session)
    first = run(invitation_service.accept_invitation(db_session, token, AcceptInvitationRequest()))
    replay = run(invitation_service.accept_invitation(db_session, token, AcceptInvitationRequest()))

    assert first.user_id == replay.user_id
    assert replay.status == "accepted"
    stored = invitation_repository.get_by_token_hash(db_session, hash_token(token))
    assert stored.status == "accepted"
    assert user_repository.count_users(db_session) == 1


def test_accept_unknown_token_returns_404(db_session):
    with pytest.raises(InvitationRedeemError) as exc_info:
        run(invitation_service.accept_invitation(db_session, "does-not-exist", AcceptInvitationRequest()))
    assert exc_info.value.status_code == 404
    assert "not found" in str(exc_info.value)


def test_accept_marks_expired_invitation(db_session, fake_downstream):
    _create_invitation(
        db_session,
        expires_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1),
    )
    with pytest.raises(InvitationRedeemError) as exc_info:
        run(
            invitation_service.accept_invitation(
                db_session, "invite-secret-token", AcceptInvitationRequest()
            )
        )
    assert exc_info.value.status_code == 400
    assert "expired" in str(exc_info.value)
    stored = invitation_repository.get_by_token_hash(db_session, hash_token("invite-secret-token"))
    assert stored.status == "expired"


def test_accept_rejects_cancelled_invitation(db_session, fake_downstream):
    _create_invitation(db_session, status="cancelled")
    with pytest.raises(InvitationRedeemError) as exc_info:
        run(
            invitation_service.accept_invitation(
                db_session, "invite-secret-token", AcceptInvitationRequest()
            )
        )
    assert exc_info.value.status_code == 400
    assert "cancelled" in str(exc_info.value)


def test_accept_rejects_rejected_invitation(db_session, fake_downstream):
    _create_invitation(db_session, status="rejected")
    with pytest.raises(InvitationRedeemError) as exc_info:
        run(
            invitation_service.accept_invitation(
                db_session, "invite-secret-token", AcceptInvitationRequest()
            )
        )
    assert exc_info.value.status_code == 400
    assert "already been rejected" in str(exc_info.value)


def test_accept_rejects_non_tenant_user_role(db_session, fake_downstream):
    _create_invitation(db_session, role_code="tenant_admin")
    with pytest.raises(InvitationRedeemError) as exc_info:
        run(
            invitation_service.accept_invitation(
                db_session, "invite-secret-token", AcceptInvitationRequest()
            )
        )
    assert exc_info.value.status_code == 400
    assert "role is not permitted" in str(exc_info.value)


def test_accept_rejects_org_without_primary_domain(db_session, monkeypatch):
    _create_invitation(db_session)

    async def fake_org(self, organization_id):
        return {"id": organization_id, "name": "Acme Org", "primary_domain": None}

    monkeypatch.setattr(
        "app.services.invitation_service.InvitationService._get_organization", fake_org
    )
    with pytest.raises(InvitationRedeemError) as exc_info:
        run(
            invitation_service.accept_invitation(
                db_session, "invite-secret-token", AcceptInvitationRequest()
            )
        )
    assert exc_info.value.status_code == 400
    assert "no primary domain" in str(exc_info.value)


def test_accept_membership_failure_rolls_back_user(db_session, monkeypatch):
    _create_invitation(db_session)

    async def fake_org(self, organization_id):
        return {"id": organization_id, "name": "Acme Org", "primary_domain": "acme.com"}

    async def fake_call(client, method, url, service_label, data=None):
        if "/notifications/email" in url:
            return FakeResponse(201, {"status": "queued"})
        return FakeResponse(500, {"detail": "boom"})

    monkeypatch.setattr(
        "app.services.invitation_service.InvitationService._get_organization", fake_org
    )
    monkeypatch.setattr("app.services.invitation_service.call_downstream", fake_call)

    with pytest.raises(HTTPException) as exc_info:
        run(
            invitation_service.accept_invitation(
                db_session, "invite-secret-token", AcceptInvitationRequest()
            )
        )
    assert exc_info.value.status_code == 502
    assert user_repository.count_users(db_session) == 0
    stored = invitation_repository.get_by_token_hash(db_session, hash_token("invite-secret-token"))
    assert stored.status == "pending"


# ---------------------------------------------------------------------------
# reject_invitation
# ---------------------------------------------------------------------------

def test_reject_pending_invitation(db_session, fake_downstream):
    invitation, token = _create_invitation(db_session)
    result = invitation_service.reject_invitation(db_session, token)

    assert result.message == "Invitation rejected"
    assert result.invitation_id == invitation.id
    assert result.personal_email == "george.miller@gmail.com"
    assert result.status == "rejected"

    stored = invitation_repository.get_by_id(db_session, invitation.id)
    assert stored.status == "rejected"
    assert stored.rejected_at is not None
    assert stored.accepted_at is None

    assert user_repository.count_users(db_session) == 0


def test_reject_replay_returns_already_rejected(db_session):
    _, token = _create_invitation(db_session)
    invitation_service.reject_invitation(db_session, token)

    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.reject_invitation(db_session, token)
    assert exc_info.value.status_code == 400
    assert "already been rejected" in str(exc_info.value)


def test_reject_unknown_token_returns_404(db_session):
    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.reject_invitation(db_session, "does-not-exist")
    assert exc_info.value.status_code == 404


def test_reject_expired_invitation(db_session):
    _create_invitation(
        db_session,
        expires_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1),
    )
    with pytest.raises(InvitationRedeemError) as exc_info:
        invitation_service.reject_invitation(db_session, "invite-secret-token")
    assert exc_info.value.status_code == 400
    assert "expired" in str(exc_info.value)
    stored = invitation_repository.get_by_token_hash(db_session, hash_token("invite-secret-token"))
    assert stored.status == "expired"


def test_rejected_invitation_cannot_be_accepted(db_session, fake_downstream):
    _, token = _create_invitation(db_session)
    invitation_service.reject_invitation(db_session, token)

    with pytest.raises(InvitationRedeemError) as exc_info:
        run(
            invitation_service.accept_invitation(
                db_session, token, AcceptInvitationRequest()
            )
        )
    assert exc_info.value.status_code == 400
    assert "already been rejected" in str(exc_info.value)
    assert user_repository.count_users(db_session) == 0


# ---------------------------------------------------------------------------
# list_invitations
# ---------------------------------------------------------------------------

def test_list_invitations_returns_tenant_invitations(db_session, fake_downstream):
    admin = _create_user(db_session)
    _create_invitation(db_session, personal_email="george.miller@gmail.com", full_name="George Miller")
    invitation, token = _create_invitation(
        db_session,
        token="second-token",
        personal_email="emma@yahoo.com",
        full_name="Emma Wilson",
    )
    invitation_service.reject_invitation(db_session, token)

    result = invitation_service.list_invitations(db_session, admin.id)
    assert result.total == 2
    statuses = {i.status for i in result.invitations}
    assert statuses == {"pending", "rejected"}
    names = {i.full_name for i in result.invitations}
    assert names == {"George Miller", "Emma Wilson"}
    rejected = [i for i in result.invitations if i.status == "rejected"][0]
    assert rejected.rejected_at is not None


def test_list_invitations_requires_admin(db_session, fake_downstream):
    user = _create_user(db_session, role="tenant_user", email="user@company.com")
    with pytest.raises(ValueError, match="Only tenant admins"):
        invitation_service.list_invitations(db_session, user.id)


# ---------------------------------------------------------------------------
# cancel_invitation
# ---------------------------------------------------------------------------

def test_cancel_pending_invitation(db_session):
    invitation, _ = _create_invitation(db_session)
    admin = _create_user(db_session)

    result = invitation_service.cancel_invitation(db_session, admin.id, invitation.id)

    assert result.message == "Invitation cancelled"
    assert result.invitation_id == invitation.id
    assert result.personal_email == "george.miller@gmail.com"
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


def test_cancel_frees_email_for_reinvite(db_session, fake_downstream):
    invitation, _ = _create_invitation(db_session)
    admin = _create_user(db_session)
    invitation_service.cancel_invitation(db_session, admin.id, invitation.id)

    assert invitation_repository.get_pending_by_email(db_session, "george.miller@gmail.com") is None

    result = run(
        invitation_service.invite_organization_user(
            db_session, admin.id, _invite_request()
        )
    )
    assert result.status == "pending"


def test_cancel_rejects_non_admin(db_session):
    invitation, _ = _create_invitation(db_session)
    user = _create_user(db_session, role="tenant_user", email="user@company.com")

    with pytest.raises(InvitationCancelError) as exc_info:
        invitation_service.cancel_invitation(db_session, user.id, invitation.id)
    assert exc_info.value.status_code == 403


def test_cancel_rejects_accepted_invitation(db_session, fake_downstream):
    invitation, token = _create_invitation(db_session)
    admin = _create_user(db_session)
    run(invitation_service.accept_invitation(db_session, token, AcceptInvitationRequest()))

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


def test_cancelled_invitation_cannot_be_redeemed(db_session, fake_downstream):
    invitation, token = _create_invitation(db_session)
    admin = _create_user(db_session)
    invitation_service.cancel_invitation(db_session, admin.id, invitation.id)

    with pytest.raises(InvitationRedeemError) as exc_info:
        run(
            invitation_service.accept_invitation(
                db_session, token, AcceptInvitationRequest()
            )
        )
    assert exc_info.value.status_code == 400
    assert "cancelled" in str(exc_info.value)
