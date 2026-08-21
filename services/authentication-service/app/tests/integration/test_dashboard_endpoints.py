import json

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
    email="user@gmail.com",
    password="Str0ng@Pass",
    account_type="individual",
    role="individual_user",
    organization_id=None,
    tenant_id=None,
):
    db = session_factory()
    user_repository.create(
        db,
        email=email,
        full_name="John Doe",
        password_hash=hash_password(password),
        account_type=account_type,
        role=role,
        status="active",
        is_email_verified=True,
        organization_id=organization_id,
        tenant_id=tenant_id,
    )
    db.close()


@pytest.fixture()
def fake_org_dashboard_downstream(monkeypatch):
    calls = []

    async def fake_call(client, method, url, service_label, data=None):
        calls.append((method, url, data))
        if "/api/v1/organizations/" in url:
            return FakeResponse(200, _org_data())
        if "/api/v1/tenants/" in url:
            return FakeResponse(200, _tenant_data())
        if "/api/v1/users" in url:
            return FakeResponse(200, {"users": [{"id": 1}, {"id": 2}]})
        return FakeResponse(200, {})

    monkeypatch.setattr("app.services.organization_profile_service.call_downstream", fake_call)
    monkeypatch.setattr("app.services.dashboard_service.call_downstream", fake_call)
    return calls


def _login(client, email="user@gmail.com", password="Str0ng@Pass"):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def test_dashboard_requires_auth(client):
    resp = client.get("/api/v1/dashboard/individual")
    assert resp.status_code == 401


def test_individual_dashboard_returns_own_data(client, session_factory):
    _seed_user(session_factory)
    _login(client)

    resp = client.get("/api/v1/dashboard/individual")
    assert resp.status_code == 200
    body = resp.json()
    assert body["profile"]["email"] == "user@gmail.com"
    assert body["profile"]["full_name"] == "John Doe"
    assert body["profile"]["account_type"] == "individual"
    assert body["profile"]["role"] == "individual_user"
    assert body["profile"]["status"] == "active"
    assert body["profile"]["is_email_verified"] is True
    assert body["memberships"]["count"] == 0

    raw = json.dumps(body)
    assert "password_hash" not in raw
    assert "password" not in raw
    assert "access_token" not in raw
    assert "refresh_token" not in raw
    assert "otp" not in raw


def test_dashboard_ignores_client_provided_user_id(client, session_factory):
    _seed_user(session_factory, email="user@gmail.com")
    _seed_user(session_factory, email="other@gmail.com")
    _login(client)

    resp = client.get("/api/v1/dashboard/individual?user_id=999999")
    assert resp.status_code == 200
    assert resp.json()["profile"]["email"] == "user@gmail.com"


def test_organization_user_cannot_access_individual_dashboard(client, session_factory):
    _seed_user(session_factory, email="admin@company.com", account_type="organization", role="tenant_admin")
    _login(client, email="admin@company.com")

    resp = client.get("/api/v1/dashboard/individual")
    assert resp.status_code == 403
    assert "individual" in resp.json()["detail"]


# ---------------------------------------------------------------------------
# GET /dashboard/organization
# ---------------------------------------------------------------------------

def test_org_dashboard_requires_auth(client):
    resp = client.get("/api/v1/dashboard/organization")
    assert resp.status_code == 401


def test_individual_user_cannot_access_org_dashboard(client, session_factory):
    _seed_user(session_factory)
    _login(client)

    resp = client.get("/api/v1/dashboard/organization")
    assert resp.status_code == 403
    assert "organization" in resp.json()["detail"]


def test_org_dashboard_returns_tenant_summary(client, session_factory, fake_org_dashboard_downstream):
    _seed_user(
        session_factory,
        email="admin@company.com",
        account_type="organization",
        role="tenant_admin",
        organization_id=10,
        tenant_id=20,
    )
    _login(client, email="admin@company.com")

    resp = client.get("/api/v1/dashboard/organization")
    assert resp.status_code == 200
    body = resp.json()
    assert body["organization"]["id"] == 10
    assert body["organization"]["name"] == "Acme"
    assert body["organization"]["status"] == "active"
    assert body["tenant"]["id"] == 20
    assert body["tenant"]["tenant_code"] == "T-CODE"
    assert body["tenant"]["status"] == "active"
    assert body["overview"]["members"] == 2


def test_org_dashboard_available_to_tenant_user(client, session_factory, fake_org_dashboard_downstream):
    _seed_user(
        session_factory,
        email="member@company.com",
        account_type="organization",
        role="tenant_user",
        organization_id=10,
        tenant_id=20,
    )
    _login(client, email="member@company.com")

    resp = client.get("/api/v1/dashboard/organization")
    assert resp.status_code == 200


def test_org_dashboard_ignores_client_tenant_id(client, session_factory, fake_org_dashboard_downstream):
    _seed_user(
        session_factory,
        email="admin@company.com",
        account_type="organization",
        role="tenant_admin",
        organization_id=10,
        tenant_id=20,
    )
    _login(client, email="admin@company.com")

    resp = client.get("/api/v1/dashboard/organization?tenant_id=999")
    assert resp.status_code == 200
    assert resp.json()["tenant"]["id"] == 20

    urls = [url for _, url, _ in fake_org_dashboard_downstream]
    assert any("/api/v1/organizations/10" in url for url in urls)
    assert any("/api/v1/tenants/20" in url for url in urls)
    assert any("tenant_id=20" in url for url in urls)
    for url in urls:
        assert "999" not in url


def test_org_dashboard_does_not_expose_sensitive_data(client, session_factory, fake_org_dashboard_downstream):
    _seed_user(
        session_factory,
        email="admin@company.com",
        account_type="organization",
        role="tenant_admin",
        organization_id=10,
        tenant_id=20,
    )
    _login(client, email="admin@company.com")

    resp = client.get("/api/v1/dashboard/organization")
    raw = resp.text
    assert "password_hash" not in raw
    assert "access_token" not in raw
    assert "refresh_token" not in raw
    assert "otp" not in raw
