import pytest

from app.core.security import hash_password
from app.repositories.user_repository import user_repository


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


def _seed_user(
    session_factory,
    email="admin@company.com",
    password="Str0ng@Pass",
    account_type="organization",
    role="tenant_admin",
    organization_id=10,
    tenant_id=20,
):
    db = session_factory()
    user_repository.create(
        db,
        email=email,
        full_name="Jane Admin",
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


@pytest.fixture()
def fake_org_downstream(monkeypatch):
    calls = []

    async def fake_call(client, method, url, service_label, data=None):
        calls.append((method, url, data))
        return FakeResponse(200, _org_data())

    monkeypatch.setattr("app.services.organization_profile_service.call_downstream", fake_call)
    return calls


# ---------------------------------------------------------------------------
# GET /organizations/profile
# ---------------------------------------------------------------------------

def test_get_org_profile_requires_auth(client):
    resp = client.get("/api/v1/organizations/profile")
    assert resp.status_code == 401


def test_get_org_profile_requires_organization_account(client, session_factory):
    _seed_user(
        session_factory,
        email="user@gmail.com",
        account_type="individual",
        role="individual_user",
        organization_id=None,
        tenant_id=None,
    )
    _login(client, email="user@gmail.com")

    resp = client.get("/api/v1/organizations/profile")
    assert resp.status_code == 403


def test_get_org_profile_returns_authenticated_tenant_org(client, session_factory, fake_org_downstream):
    _seed_user(session_factory)
    _login(client)

    resp = client.get("/api/v1/organizations/profile")
    assert resp.status_code == 200
    body = resp.json()
    assert body["id"] == 10
    assert body["tenant_id"] == 20
    assert body["name"] == "Acme"
    assert body["status"] == "active"

    method, url, data = fake_org_downstream[0]
    assert method == "GET"
    assert url.endswith("/api/v1/organizations/10")


def test_get_org_profile_ignores_client_org_id(client, session_factory, fake_org_downstream):
    _seed_user(session_factory)
    _login(client)

    resp = client.get("/api/v1/organizations/profile?organization_id=999")
    assert resp.status_code == 200
    assert resp.json()["id"] == 10

    method, url, data = fake_org_downstream[0]
    assert url.endswith("/api/v1/organizations/10")


def test_get_org_profile_does_not_expose_sensitive_data(client, session_factory, fake_org_downstream):
    _seed_user(session_factory)
    _login(client)

    resp = client.get("/api/v1/organizations/profile")
    raw = resp.text
    assert "password_hash" not in raw
    assert "access_token" not in raw
    assert "refresh_token" not in raw


# ---------------------------------------------------------------------------
# PUT /organizations/profile
# ---------------------------------------------------------------------------

def test_put_org_profile_requires_auth(client):
    resp = client.put("/api/v1/organizations/profile", json={"name": "Acme Corp"})
    assert resp.status_code == 401


def test_put_org_profile_requires_tenant_admin(client, session_factory):
    _seed_user(session_factory, role="tenant_user")
    _login(client)

    resp = client.put("/api/v1/organizations/profile", json={"name": "Acme Corp"})
    assert resp.status_code == 403


def test_put_org_profile_updates_org(client, session_factory, fake_org_downstream):
    _seed_user(session_factory)
    _login(client)

    resp = client.put("/api/v1/organizations/profile", json={"name": "Acme Corp"})
    assert resp.status_code == 200

    method, url, data = fake_org_downstream[0]
    assert method == "PATCH"
    assert url.endswith("/api/v1/organizations/10")
    assert data == {"name": "Acme Corp"}


def test_put_org_profile_ignores_protected_fields(client, session_factory, fake_org_downstream):
    _seed_user(session_factory)
    _login(client)

    resp = client.put(
        "/api/v1/organizations/profile",
        json={
            "name": "Acme Corp",
            "primary_domain": "evil.com",
            "status": "inactive",
            "created_by_user_id": 99,
        },
    )
    assert resp.status_code == 200

    method, url, data = fake_org_downstream[0]
    assert data == {"name": "Acme Corp"}


def test_put_org_profile_invalid_currency(client, session_factory, fake_org_downstream):
    _seed_user(session_factory)
    _login(client)

    resp = client.put("/api/v1/organizations/profile", json={"currency": "US"})
    assert resp.status_code == 400
    assert "three-letter" in resp.json()["detail"]
