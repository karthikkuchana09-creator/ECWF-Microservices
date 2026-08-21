import pytest

from app.core.config import settings
from app.core.security import hash_password
from app.repositories.user_repository import user_repository

INTERNAL_KEY = settings.INTERNAL_API_KEY
API_V1 = "/api/v1"


class FakeResponse:
    def __init__(self, status_code, data=None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data


def _org_data():
    return {
        "id": 10,
        "name": "Acme",
        "organization_type": "business",
        "primary_domain": "company.com",
        "industry": "Technology",
        "timezone": "UTC",
        "currency": "USD",
        "status": "active",
        "created_by_user_id": 1,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    }


def _tenant_data():
    return {
        "id": 20,
        "organization_id": 10,
        "tenant_code": "T-CODE",
        "status": "active",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    }


def _seed_user(
    session_factory,
    email,
    account_type="organization",
    role="tenant_admin",
    organization_id=None,
    tenant_id=None,
    password="Str0ng@Pass",
    full_name="Seed User",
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


def _login(client, email, password="Str0ng@Pass"):
    return client.post(f"{API_V1}/auth/login", json={"email": email, "password": password})


@pytest.fixture()
def three_roles(session_factory):
    _seed_user(session_factory, email="individual@gmail.com", account_type="individual", role="individual_user")
    _seed_user(
        session_factory,
        email="admin@company.com",
        role="tenant_admin",
        organization_id=10,
        tenant_id=20,
        full_name="Admin",
    )
    _seed_user(
        session_factory,
        email="user@company.com",
        role="tenant_user",
        organization_id=10,
        tenant_id=20,
        full_name="Member",
    )
    _seed_user(
        session_factory,
        email="other@other.com",
        role="tenant_admin",
        organization_id=11,
        tenant_id=21,
        full_name="Other Admin",
    )


@pytest.fixture()
def fake_org_downstream(monkeypatch):
    async def fake_call(client, method, url, service_label, data=None):
        if "/notifications/email" in url:
            return FakeResponse(201, {"status": "queued"})
        if "/api/v1/organizations/" in url:
            return FakeResponse(200, _org_data())
        if "/api/v1/tenants/" in url:
            return FakeResponse(200, _tenant_data())
        if "/api/v1/users" in url:
            return FakeResponse(200, {"users": [{"id": 1}, {"id": 2}]})
        return FakeResponse(200, {})

    monkeypatch.setattr("app.services.organization_profile_service.call_downstream", fake_call)
    monkeypatch.setattr("app.services.dashboard_service.call_downstream", fake_call)
    monkeypatch.setattr("app.services.invitation_service.call_downstream", fake_call)
    return fake_call


@pytest.fixture()
def fake_org_calls(monkeypatch):
    calls = []

    async def fake_call(client, method, url, service_label, data=None):
        calls.append((method, url, data))
        if "/notifications/email" in url:
            return FakeResponse(201, {"status": "queued"})
        if "/api/v1/organizations/" in url:
            return FakeResponse(200, _org_data())
        if "/api/v1/tenants/" in url:
            return FakeResponse(200, _tenant_data())
        return FakeResponse(200, {})

    monkeypatch.setattr("app.services.organization_profile_service.call_downstream", fake_call)
    monkeypatch.setattr("app.services.dashboard_service.call_downstream", fake_call)
    monkeypatch.setattr("app.services.invitation_service.call_downstream", fake_call)
    return calls


def _assert_org_admin_only_endpoints_denied(client):
    assert client.put(f"{API_V1}/organizations/profile", json={"name": "X"}).status_code == 403
    assert (
        client.post(
            f"{API_V1}/organizations/users/invite",
            json={"full_name": "Someone", "personal_email": "someone@other.com"},
        ).status_code
        == 403
    )
    assert client.get(f"{API_V1}/organizations/users").status_code == 403
    assert client.get(f"{API_V1}/organizations/users/1").status_code == 403
    assert client.put(f"{API_V1}/organizations/users/1", json={"full_name": "X"}).status_code == 403
    assert client.patch(f"{API_V1}/organizations/users/1/status", json={"status": "inactive"}).status_code == 403
    assert client.delete(f"{API_V1}/organizations/users/1").status_code == 403


# ---------------------------------------------------------------------------
# Individual User permission matrix
# ---------------------------------------------------------------------------

def test_individual_allowed_own_resources(client, session_factory, three_roles):
    _login(client, email="individual@gmail.com")

    assert client.get(f"{API_V1}/users/profile").status_code == 200
    assert client.get(f"{API_V1}/dashboard/individual").status_code == 200
    resp = client.post(
        f"{API_V1}/users/change-password",
        json={
            "current_password": "Str0ng@Pass",
            "new_password": "Str0ng@Pass1",
            "confirm_password": "Str0ng@Pass1",
        },
    )
    assert resp.status_code == 200


def test_individual_denied_all_organization_resources(client, session_factory, three_roles):
    _login(client, email="individual@gmail.com")

    assert client.get(f"{API_V1}/organizations/profile").status_code == 403
    assert client.get(f"{API_V1}/dashboard/organization").status_code == 403
    _assert_org_admin_only_endpoints_denied(client)


# ---------------------------------------------------------------------------
# Tenant User permission matrix
# ---------------------------------------------------------------------------

def test_tenant_user_allowed_read_only_org_resources(client, session_factory, three_roles, fake_org_downstream):
    _login(client, email="user@company.com")

    assert client.get(f"{API_V1}/users/profile").status_code == 200
    assert client.get(f"{API_V1}/organizations/profile").status_code == 200
    assert client.get(f"{API_V1}/dashboard/organization").status_code == 200


def test_tenant_user_denied_settings_and_management(client, session_factory, three_roles):
    _login(client, email="user@company.com")

    _assert_org_admin_only_endpoints_denied(client)


# ---------------------------------------------------------------------------
# Tenant Admin permission matrix
# ---------------------------------------------------------------------------

def test_tenant_admin_full_access(client, session_factory, three_roles, fake_org_downstream):
    _login(client, email="admin@company.com")
    db = session_factory()
    member = user_repository.get_by_email(db, "user@company.com")
    other = user_repository.get_by_email(db, "other@other.com")
    db.close()

    assert client.get(f"{API_V1}/organizations/profile").status_code == 200
    assert client.put(f"{API_V1}/organizations/profile", json={"name": "Acme Corp"}).status_code == 200
    assert client.get(f"{API_V1}/dashboard/organization").status_code == 200
    assert (
        client.post(
            f"{API_V1}/organizations/users/invite",
            json={"full_name": "New Member", "personal_email": "new@other.com"},
        ).status_code
        == 201
    )
    assert client.get(f"{API_V1}/organizations/users").status_code == 200
    assert client.get(f"{API_V1}/organizations/users/{member.id}").status_code == 200
    assert (
        client.put(f"{API_V1}/organizations/users/{member.id}", json={"full_name": "Renamed"}).status_code == 200
    )
    assert (
        client.patch(
            f"{API_V1}/organizations/users/{member.id}/status", json={"status": "inactive"}
        ).status_code
        == 200
    )
    assert client.delete(f"{API_V1}/organizations/users/{member.id}").status_code == 200

    assert client.get(f"{API_V1}/organizations/users/{other.id}").status_code == 404


# ---------------------------------------------------------------------------
# Cross-tenant isolation
# ---------------------------------------------------------------------------

def test_cross_tenant_management_blocked(client, session_factory, three_roles):
    _login(client, email="admin@company.com")
    db = session_factory()
    other = user_repository.get_by_email(db, "other@other.com")
    db.close()

    assert client.get(f"{API_V1}/organizations/users/{other.id}").status_code == 404
    assert client.put(f"{API_V1}/organizations/users/{other.id}", json={"full_name": "Hacked"}).status_code == 404
    assert (
        client.patch(f"{API_V1}/organizations/users/{other.id}/status", json={"status": "inactive"}).status_code
        == 404
    )
    assert client.delete(f"{API_V1}/organizations/users/{other.id}").status_code == 404


def test_cross_tenant_invitation_isolated(client, session_factory, three_roles, fake_org_downstream):
    _login(client, email="admin@company.com")

    resp = client.post(
        f"{API_V1}/organizations/users/invite",
        json={"full_name": "New Member", "personal_email": "new@other.com"},
    )
    assert resp.status_code == 201
    assert resp.json()["tenant_id"] == 20
    assert resp.json()["organization_id"] == 10


def test_admin_cannot_modify_other_tenant_organization(client, session_factory, three_roles, fake_org_calls):
    _login(client, email="admin@company.com")

    resp = client.put(
        f"{API_V1}/organizations/profile?organization_id=11",
        json={"name": "Hacked", "organization_id": 11, "currency": "USD"},
    )
    assert resp.status_code == 200

    patched = [(method, url, data) for method, url, data in fake_org_calls if method == "PATCH"]
    assert len(patched) == 1
    method, url, data = patched[0]
    assert url.endswith("/api/v1/organizations/10")
    assert "11" not in url
    assert data == {"name": "Hacked", "currency": "USD"}


# ---------------------------------------------------------------------------
# Deactivated / removed user access
# ---------------------------------------------------------------------------

def test_deactivated_user_cannot_access_with_existing_token(client, session_factory, three_roles):
    login = _login(client, email="user@company.com")
    token = login.json()["access_token"]

    client.cookies.clear()
    assert client.get(f"{API_V1}/users/profile", params={"authorization": f"Bearer {token}"}).status_code == 200

    _login(client, email="admin@company.com")
    db = session_factory()
    member = user_repository.get_by_email(db, "user@company.com")
    db.close()
    deactivate = client.patch(f"{API_V1}/organizations/users/{member.id}/status", json={"status": "inactive"})
    assert deactivate.status_code == 200

    client.cookies.clear()
    assert client.get(f"{API_V1}/users/profile", params={"authorization": f"Bearer {token}"}).status_code == 401


def test_deactivated_user_cannot_refresh_session(client, session_factory, three_roles):
    login = _login(client, email="user@company.com")
    refresh_token = login.json()["refresh_token"]

    _login(client, email="admin@company.com")
    db = session_factory()
    member = user_repository.get_by_email(db, "user@company.com")
    db.close()
    deactivate = client.patch(f"{API_V1}/organizations/users/{member.id}/status", json={"status": "inactive"})
    assert deactivate.status_code == 200

    resp = client.post(f"{API_V1}/auth/refresh-token", json={"refresh_token": refresh_token})
    assert resp.status_code == 401


def test_removed_user_cannot_access_with_existing_token(client, session_factory, three_roles):
    login = _login(client, email="user@company.com")
    token = login.json()["access_token"]

    _login(client, email="admin@company.com")
    db = session_factory()
    member = user_repository.get_by_email(db, "user@company.com")
    db.close()
    removed = client.delete(f"{API_V1}/organizations/users/{member.id}")
    assert removed.status_code == 200

    client.cookies.clear()
    assert client.get(f"{API_V1}/users/profile", params={"authorization": f"Bearer {token}"}).status_code == 401


# ---------------------------------------------------------------------------
# Public user-admin routes removed (regression)
# ---------------------------------------------------------------------------

def test_public_user_admin_routes_removed(client, session_factory, three_roles):
    _login(client, email="admin@company.com")
    db = session_factory()
    member = user_repository.get_by_email(db, "user@company.com")
    db.close()

    assert client.get(f"{API_V1}/users/by-email/user@company.com").status_code == 404
    assert client.post(f"{API_V1}/users", json={"email": "x@company.com"}).status_code == 404
    assert client.put(f"{API_V1}/users/{member.id}/password", json={"new_password": "x"}).status_code == 404
    assert client.post(f"{API_V1}/users/{member.id}/revoke-sessions").status_code == 404


# ---------------------------------------------------------------------------
# Internal routes require API key
# ---------------------------------------------------------------------------

def test_internal_user_lookup_requires_key(client, session_factory, three_roles):
    url = f"{API_V1}/internal/v1/users/by-email/user@company.com"

    assert client.get(url).status_code == 403
    assert client.get(url, headers={"X-Internal-API-Key": INTERNAL_KEY}).status_code == 200


def test_internal_user_create_requires_key(client, session_factory):
    payload = {
        "email": "internal@other.com",
        "full_name": "Internal User",
        "password": "Str0ng@Pass",
        "account_type": "organization",
        "role": "tenant_user",
        "organization_id": 10,
        "tenant_id": 20,
    }
    url = f"{API_V1}/internal/v1/users"

    assert client.post(url, json=payload).status_code == 403

    resp = client.post(url, json=payload, headers={"X-Internal-API-Key": INTERNAL_KEY})
    assert resp.status_code == 200

    lookup = client.get(
        f"{API_V1}/internal/v1/users/by-email/internal@other.com",
        headers={"X-Internal-API-Key": INTERNAL_KEY},
    )
    assert lookup.status_code == 200
    assert lookup.json()["email"] == "internal@other.com"


def test_internal_password_reset_requires_key(client, session_factory, three_roles):
    db = session_factory()
    member = user_repository.get_by_email(db, "user@company.com")
    db.close()
    url = f"{API_V1}/internal/v1/users/{member.id}/password"

    assert client.put(url, json={"new_password": "Pwned@123"}).status_code == 403
    assert (
        client.put(url, json={"new_password": "Pwned@123"}, headers={"X-Internal-API-Key": INTERNAL_KEY}).status_code
        == 200
    )


def test_internal_revoke_sessions_requires_key(client, session_factory, three_roles):
    db = session_factory()
    member = user_repository.get_by_email(db, "user@company.com")
    db.close()
    url = f"{API_V1}/internal/v1/users/{member.id}/revoke-sessions"

    assert client.post(url).status_code == 403
    assert client.post(url, headers={"X-Internal-API-Key": INTERNAL_KEY}).status_code == 200


# ---------------------------------------------------------------------------
# Roles listing
# ---------------------------------------------------------------------------

def test_roles_list_includes_all_roles(client):
    resp = client.get(f"{API_V1}/roles")
    assert resp.status_code == 200
    assert resp.json()["roles"] == ["individual_user", "tenant_admin", "tenant_user"]
