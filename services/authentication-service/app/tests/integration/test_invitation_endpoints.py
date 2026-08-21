import pytest
from datetime import datetime, timedelta, timezone

from app.core.security import hash_password, hash_token
from app.repositories.invitation_repository import invitation_repository
from app.repositories.user_repository import user_repository


class FakeResponse:
    def __init__(self, status_code, data=None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data


def _seed_user(
    session_factory,
    email="admin@company.com",
    password="Str0ng@Pass",
    account_type="organization",
    role="tenant_admin",
    organization_id=10,
    tenant_id=20,
    full_name="Jane Admin",
):
    db = session_factory()
    user_repository.create(
        db,
        email=email,
        full_name=full_name,
        password_hash=hash_password(password),
        account_type=account_type,
        role=role,
        status="active",
        is_email_verified=True,
        organization_id=organization_id,
        tenant_id=tenant_id,
    )
    db.close()


def _login(client, email="admin@company.com", password="Str0ng@Pass"):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def _invite_payload(**overrides):
    data = {"full_name": "George Miller", "personal_email": "george.miller@gmail.com"}
    data.update(overrides)
    return data


@pytest.fixture()
def fake_tenant_context(monkeypatch):
    async def fake_get_organization(self, organization_id):
        return {"id": organization_id, "name": "Acme Org", "primary_domain": "acme.com"}

    monkeypatch.setattr(
        "app.services.invitation_service.InvitationService._get_organization",
        fake_get_organization,
    )

    calls = []

    async def fake_call(client, method, url, service_label, data=None):
        calls.append((method, url, data))
        return FakeResponse(201, {"status": "queued"})

    monkeypatch.setattr("app.services.invitation_service.call_downstream", fake_call)
    return calls


# ---------------------------------------------------------------------------
# POST /organizations/users/invite
# ---------------------------------------------------------------------------

def test_invite_requires_auth(client):
    resp = client.post(
        "/api/v1/organizations/users/invite", json=_invite_payload()
    )
    assert resp.status_code == 401


def test_invite_requires_tenant_admin(client, session_factory, fake_tenant_context):
    _seed_user(session_factory, role="tenant_user", email="user@company.com")
    _login(client, email="user@company.com")

    resp = client.post(
        "/api/v1/organizations/users/invite", json=_invite_payload()
    )
    assert resp.status_code == 403


def test_invite_rejects_individual_account(client, session_factory, fake_tenant_context):
    _seed_user(
        session_factory,
        email="user@gmail.com",
        account_type="individual",
        role="individual_user",
        organization_id=None,
        tenant_id=None,
    )
    _login(client, email="user@gmail.com")

    resp = client.post(
        "/api/v1/organizations/users/invite", json=_invite_payload()
    )
    assert resp.status_code == 403


def test_invite_success(client, session_factory, fake_tenant_context):
    calls = fake_tenant_context
    _seed_user(session_factory)
    _login(client)

    resp = client.post(
        "/api/v1/organizations/users/invite", json=_invite_payload(personal_email=" george.miller@gmail.com ")
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["full_name"] == "George Miller"
    assert body["personal_email"] == "george.miller@gmail.com"
    assert body["role_code"] == "tenant_user"
    assert body["status"] == "pending"
    assert body["tenant_id"] == 20
    assert body["organization_id"] == 10
    assert "invitation_token" not in body

    db = session_factory()
    stored = invitation_repository.get_pending_by_email(db, "george.miller@gmail.com")
    db.close()
    assert stored is not None
    assert stored.full_name == "George Miller"
    assert stored.role_code == "tenant_user"

    method, url, data = calls[0]
    assert method == "POST"
    assert url.endswith("/internal/v1/notifications/email")
    assert data["recipient"] == "george.miller@gmail.com"
    assert data["template_name"] == "invitation"


def test_invite_binds_to_authenticated_tenant(client, session_factory, fake_tenant_context):
    _seed_user(session_factory, email="admin@other.com", organization_id=11, tenant_id=21)
    _login(client, email="admin@other.com")

    resp = client.post(
        "/api/v1/organizations/users/invite",
        json=_invite_payload(personal_email="member@other.com"),
    )
    assert resp.status_code == 201
    assert resp.json()["tenant_id"] == 21
    assert resp.json()["organization_id"] == 11


def test_invite_accepts_personal_email_domain(client, session_factory, fake_tenant_context):
    _seed_user(session_factory)
    _login(client)

    resp = client.post(
        "/api/v1/organizations/users/invite",
        json=_invite_payload(personal_email="george@outlook.com"),
    )
    assert resp.status_code == 201


def test_invite_requires_full_name(client, session_factory, fake_tenant_context):
    _seed_user(session_factory)
    _login(client)

    resp = client.post(
        "/api/v1/organizations/users/invite",
        json=_invite_payload(full_name="   "),
    )
    assert resp.status_code == 400
    assert "Full name is required" in resp.json()["detail"]


def test_invite_rejects_invalid_role(client, session_factory, fake_tenant_context):
    _seed_user(session_factory)
    _login(client)

    resp = client.post(
        "/api/v1/organizations/users/invite",
        json=_invite_payload(role="tenant_admin"),
    )
    assert resp.status_code == 400
    assert "tenant_user role" in resp.json()["detail"]


def test_invite_rejects_existing_member(client, session_factory, fake_tenant_context):
    _seed_user(session_factory)
    _seed_user(
        session_factory,
        email="george.miller@gmail.com",
        full_name="George Miller",
        role="tenant_user",
        password="Str0ng@Pass2",
    )
    _login(client)

    resp = client.post(
        "/api/v1/organizations/users/invite", json=_invite_payload()
    )
    assert resp.status_code == 400
    assert "already a member" in resp.json()["detail"]


def test_invite_rejects_pending_duplicate(client, session_factory, fake_tenant_context):
    _seed_user(session_factory)
    _login(client)

    first = client.post(
        "/api/v1/organizations/users/invite", json=_invite_payload()
    )
    assert first.status_code == 201

    second = client.post(
        "/api/v1/organizations/users/invite", json=_invite_payload()
    )
    assert second.status_code == 400
    assert "already pending" in second.json()["detail"]


def test_invite_propagates_notification_failure(client, session_factory, monkeypatch):
    _seed_user(session_factory)
    _login(client)

    async def fake_get_organization(self, organization_id):
        return {"id": organization_id, "name": "Acme Org", "primary_domain": "acme.com"}

    async def fake_call(client, method, url, service_label, data=None):
        return FakeResponse(500, {"detail": "smtp down"})

    monkeypatch.setattr(
        "app.services.invitation_service.InvitationService._get_organization",
        fake_get_organization,
    )
    monkeypatch.setattr("app.services.invitation_service.call_downstream", fake_call)

    resp = client.post(
        "/api/v1/organizations/users/invite", json=_invite_payload()
    )
    assert resp.status_code == 502


def test_invite_does_not_expose_sensitive_data(client, session_factory, fake_tenant_context):
    _seed_user(session_factory)
    _login(client)

    resp = client.post(
        "/api/v1/organizations/users/invite", json=_invite_payload()
    )
    raw = resp.text
    assert resp.status_code == 201
    assert "password_hash" not in raw
    assert "token_hash" not in raw
    assert "invitation_token" not in raw


# ---------------------------------------------------------------------------
# POST /invitations/{token}/accept
# ---------------------------------------------------------------------------

INVITE_TOKEN = "invite-secret-token"


def _seed_invitation(session_factory, **overrides):
    db = session_factory()
    invitation_repository.create(
        db,
        personal_email=overrides.pop("personal_email", "george.miller@gmail.com"),
        full_name=overrides.pop("full_name", "George Miller"),
        tenant_id=overrides.pop("tenant_id", 20),
        organization_id=overrides.pop("organization_id", 10),
        invited_by_user_id=overrides.pop("invited_by_user_id", 1),
        role_code=overrides.pop("role_code", "tenant_user"),
        token_hash=hash_token(overrides.pop("token", INVITE_TOKEN)),
        status=overrides.pop("status", "pending"),
        expires_at=overrides.pop(
            "expires_at",
            datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=7),
        ),
        **overrides,
    )
    db.close()


def test_accept_invitation_success(client, session_factory, fake_tenant_context):
    calls = fake_tenant_context
    _seed_invitation(session_factory)

    resp = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/accept", json={})
    assert resp.status_code == 200
    body = resp.json()
    assert body["message"] == "Invitation accepted"
    assert body["email"] == "george.miller@acme.com"
    assert body["personal_email"] == "george.miller@gmail.com"
    assert body["tenant_id"] == 20
    assert body["organization_id"] == 10
    assert body["role_code"] == "tenant_user"
    assert body["status"] == "accepted"
    assert body["must_change_password"] is True

    db = session_factory()
    user = user_repository.get_by_email(db, "george.miller@acme.com")
    stored = invitation_repository.get_by_token_hash(db, hash_token(INVITE_TOKEN))
    db.close()
    assert user is not None
    assert user.tenant_id == 20
    assert user.role == "tenant_user"
    assert user.must_change_password is True
    assert stored.status == "accepted"
    assert stored.accepted_at is not None

    membership = [
        (m, u, d) for m, u, d in calls if u.endswith("/internal/v1/memberships")
    ]
    assert len(membership) == 1
    assert membership[0][2]["status"] == "pending_onboarding"


def test_accept_invitation_is_public(client, session_factory, fake_tenant_context):
    _seed_invitation(session_factory)
    resp = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/accept", json={})
    assert resp.status_code == 200


def test_accept_invitation_unknown_token(client):
    resp = client.post("/api/v1/invitations/nope/accept", json={})
    assert resp.status_code == 404


def test_accept_invitation_replay_is_idempotent(client, session_factory, fake_tenant_context):
    _seed_invitation(session_factory)
    first = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/accept", json={})
    assert first.status_code == 200

    replay = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/accept", json={})
    assert replay.status_code == 200
    assert replay.json()["user_id"] == first.json()["user_id"]

    db = session_factory()
    assert user_repository.count_users(db) == 1
    stored = invitation_repository.get_by_token_hash(db, hash_token(INVITE_TOKEN))
    db.close()
    assert stored.status == "accepted"


def test_accept_invitation_expired(client, session_factory, fake_tenant_context):
    _seed_invitation(
        session_factory,
        expires_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1),
    )
    resp = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/accept", json={})
    assert resp.status_code == 400
    assert "expired" in resp.json()["detail"]


def test_accept_invitation_rejected(client, session_factory, fake_tenant_context):
    _seed_invitation(session_factory, status="rejected")
    resp = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/accept", json={})
    assert resp.status_code == 400
    assert "already been rejected" in resp.json()["detail"]


def test_accept_invitation_does_not_expose_sensitive_data(client, session_factory, fake_tenant_context):
    _seed_invitation(session_factory)
    resp = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/accept", json={})
    raw = resp.text
    assert resp.status_code == 200
    assert "temporary_password" not in raw
    assert "password_hash" not in raw
    assert "token_hash" not in raw
    assert "invitation_token" not in raw


# ---------------------------------------------------------------------------
# POST /invitations/{token}/reject
# ---------------------------------------------------------------------------

def test_reject_invitation_success(client, session_factory, fake_tenant_context):
    _seed_invitation(session_factory)

    resp = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/reject")
    assert resp.status_code == 200
    body = resp.json()
    assert body["message"] == "Invitation rejected"
    assert body["personal_email"] == "george.miller@gmail.com"
    assert body["status"] == "rejected"

    db = session_factory()
    stored = invitation_repository.get_by_token_hash(db, hash_token(INVITE_TOKEN))
    db.close()
    assert stored.status == "rejected"
    assert stored.rejected_at is not None
    assert stored.accepted_at is None


def test_reject_creates_no_user_or_membership(client, session_factory, fake_tenant_context):
    _seed_invitation(session_factory)
    client.post(f"/api/v1/invitations/{INVITE_TOKEN}/reject")

    db = session_factory()
    assert user_repository.count_users(db) == 0
    db.close()


def test_reject_invitation_is_public(client, session_factory, fake_tenant_context):
    _seed_invitation(session_factory)
    resp = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/reject")
    assert resp.status_code == 200


def test_reject_replay_returns_already_rejected(client, session_factory, fake_tenant_context):
    _seed_invitation(session_factory)
    first = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/reject")
    assert first.status_code == 200

    replay = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/reject")
    assert replay.status_code == 400
    assert "already been rejected" in replay.json()["detail"]


def test_reject_invitation_unknown_token(client):
    resp = client.post("/api/v1/invitations/nope/reject")
    assert resp.status_code == 404


def test_rejected_invitation_cannot_be_accepted(client, session_factory, fake_tenant_context):
    _seed_invitation(session_factory)
    reject = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/reject")
    assert reject.status_code == 200

    accept = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/accept", json={})
    assert accept.status_code == 400
    assert "already been rejected" in accept.json()["detail"]


def test_reject_invitation_expired(client, session_factory, fake_tenant_context):
    _seed_invitation(
        session_factory,
        expires_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1),
    )
    resp = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/reject")
    assert resp.status_code == 400
    assert "expired" in resp.json()["detail"]


# ---------------------------------------------------------------------------
# GET /organizations/users/invitations
# ---------------------------------------------------------------------------

def test_list_invitations_requires_auth(client):
    resp = client.get("/api/v1/organizations/users/invitations")
    assert resp.status_code == 401


def test_list_invitations_requires_tenant_admin(client, session_factory):
    _seed_user(session_factory, role="tenant_user", email="user@company.com")
    _login(client, email="user@company.com")

    resp = client.get("/api/v1/organizations/users/invitations")
    assert resp.status_code == 403


def test_list_invitations_shows_statuses(client, session_factory):
    _seed_user(session_factory)
    _login(client)
    _seed_invitation(session_factory, personal_email="george.miller@gmail.com", full_name="George Miller")
    _seed_invitation(
        session_factory,
        token="second-token",
        personal_email="emma@yahoo.com",
        full_name="Emma Wilson",
        status="accepted",
    )

    resp = client.get("/api/v1/organizations/users/invitations")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 2
    by_status = {i["status"] for i in body["invitations"]}
    assert by_status == {"pending", "accepted"}
    assert {i["full_name"] for i in body["invitations"]} == {"George Miller", "Emma Wilson"}
    assert all("token_hash" not in i for i in body["invitations"])


# ---------------------------------------------------------------------------
# DELETE /organizations/users/invitations/{invitation_id}
# ---------------------------------------------------------------------------

def _cancel_url(invitation_id):
    return f"/api/v1/organizations/users/invitations/{invitation_id}"


def test_cancel_invitation_requires_auth(client):
    resp = client.delete(_cancel_url(1))
    assert resp.status_code == 401


def test_cancel_invitation_requires_tenant_admin(client, session_factory):
    _seed_user(session_factory, role="tenant_user", email="user@company.com")
    _seed_invitation(session_factory)
    _login(client, email="user@company.com")

    resp = client.delete(_cancel_url(1))
    assert resp.status_code == 403


def test_cancel_invitation_success(client, session_factory):
    _seed_user(session_factory)
    _seed_invitation(session_factory)
    _login(client)

    resp = client.delete(_cancel_url(1))
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "cancelled"
    assert body["personal_email"] == "george.miller@gmail.com"

    db = session_factory()
    stored = invitation_repository.get_by_id(db, 1)
    db.close()
    assert stored.status == "cancelled"


def test_cancel_invitation_is_idempotent(client, session_factory):
    _seed_user(session_factory)
    _seed_invitation(session_factory)
    _login(client)

    first = client.delete(_cancel_url(1))
    second = client.delete(_cancel_url(1))
    assert first.status_code == 200
    assert second.status_code == 200


def test_cancel_invitation_scoped_to_own_tenant(client, session_factory):
    _seed_user(session_factory, email="admin@other.com", organization_id=11, tenant_id=21)
    _seed_invitation(session_factory, tenant_id=20, organization_id=10)
    _login(client, email="admin@other.com")

    resp = client.delete(_cancel_url(1))
    assert resp.status_code == 404

    db = session_factory()
    stored = invitation_repository.get_by_id(db, 1)
    db.close()
    assert stored.status == "pending"


def test_cancel_invitation_rejects_accepted(client, session_factory, fake_tenant_context):
    _seed_user(session_factory)
    _seed_invitation(session_factory)
    _login(client)

    accepted = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/accept", json={})
    assert accepted.status_code == 200

    resp = client.delete(_cancel_url(1))
    assert resp.status_code == 400
    assert "Only pending" in resp.json()["detail"]


def test_cancel_invitation_unknown_returns_404(client, session_factory):
    _seed_user(session_factory)
    _login(client)

    resp = client.delete(_cancel_url(999999))
    assert resp.status_code == 404


def test_cancel_invitation_frees_email_for_reinvite(client, session_factory, fake_tenant_context):
    _seed_user(session_factory)
    _seed_invitation(session_factory)
    _login(client)

    cancelled = client.delete(_cancel_url(1))
    assert cancelled.status_code == 200

    reinvite = client.post(
        "/api/v1/organizations/users/invite", json=_invite_payload()
    )
    assert reinvite.status_code == 201


def test_cancelled_invitation_cannot_be_redeemed(client, session_factory):
    _seed_user(session_factory)
    _seed_invitation(session_factory)
    _login(client)

    cancelled = client.delete(_cancel_url(1))
    assert cancelled.status_code == 200

    accept = client.post(f"/api/v1/invitations/{INVITE_TOKEN}/accept", json={})
    assert accept.status_code == 400
    assert "cancelled" in accept.json()["detail"]


def test_cancel_invitation_does_not_expose_sensitive_data(client, session_factory):
    _seed_user(session_factory)
    _seed_invitation(session_factory)
    _login(client)

    resp = client.delete(_cancel_url(1))
    raw = resp.text
    assert resp.status_code == 200
    assert "token_hash" not in raw
    assert "invitation_token" not in raw
