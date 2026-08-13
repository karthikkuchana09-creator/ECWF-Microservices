import asyncio
from datetime import datetime

import pytest

from app.core.security import hash_password
from app.repositories.user_repository import user_repository
from app.schemas.organization import OrganizationProfileResponse
from app.services.dashboard_service import dashboard_service
from app.services.organization_profile_service import organization_profile_service


def run(coro):
    return asyncio.run(coro)


class FakeResponse:
    def __init__(self, status_code, data=None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data


def _create_user(db, account_type="individual", role="individual_user", email="user@gmail.com"):
    user_repository.create(
        db,
        email=email,
        full_name="John Doe",
        password_hash=hash_password("Str0ng@Pass"),
        account_type=account_type,
        role=role,
        status="active",
        is_email_verified=True,
    )
    return user_repository.get_by_email(db, email)


def _org_profile():
    return OrganizationProfileResponse(
        id=10,
        tenant_id=20,
        name="Acme",
        organization_type="business",
        primary_domain="company.com",
        industry="Technology",
        timezone="UTC",
        currency="USD",
        status="active",
        created_at=datetime(2026, 1, 1),
        updated_at=datetime(2026, 1, 1),
    )


@pytest.fixture()
def fake_org_profile(monkeypatch):
    profile = _org_profile()

    async def fake_get(db, user_id):
        return profile

    monkeypatch.setattr(organization_profile_service, "get_profile", fake_get)
    return profile


@pytest.fixture()
def fake_org_dashboard_downstream(monkeypatch):
    calls = []

    async def fake_call(client, method, url, service_label, data=None):
        calls.append((method, url, data))
        if "/api/v1/tenants/" in url:
            return FakeResponse(
                200,
                {
                    "id": 20,
                    "organization_id": 10,
                    "tenant_code": "T-CODE",
                    "status": "active",
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z",
                },
            )
        if "/api/v1/users" in url:
            return FakeResponse(200, {"users": [{"id": 1}, {"id": 2}]})
        return FakeResponse(200, {})

    monkeypatch.setattr("app.services.dashboard_service.call_downstream", fake_call)
    return calls


def test_get_individual_dashboard_for_individual_user(db_session):
    user = _create_user(db_session)
    result = dashboard_service.get_individual_dashboard(db_session, user.id)

    assert result.profile.email == "user@gmail.com"
    assert result.profile.full_name == "John Doe"
    assert result.profile.account_type == "individual"
    assert result.profile.role == "individual_user"
    assert result.profile.status == "active"
    assert result.profile.is_email_verified is True
    assert result.profile.created_at is not None
    assert result.memberships.count == 0
    assert not hasattr(result, "password_hash")
    assert not hasattr(result.profile, "password_hash")


def test_get_individual_dashboard_rejects_organization_user(db_session):
    user = _create_user(
        db_session, account_type="organization", role="tenant_admin", email="admin@company.com"
    )
    with pytest.raises(ValueError, match="only available for individual accounts"):
        dashboard_service.get_individual_dashboard(db_session, user.id)


def test_get_individual_dashboard_user_not_found(db_session):
    with pytest.raises(ValueError, match="User not found"):
        dashboard_service.get_individual_dashboard(db_session, 999999)


def test_get_organization_dashboard_returns_summary(db_session, fake_org_profile, fake_org_dashboard_downstream):
    result = run(dashboard_service.get_organization_dashboard(db_session, 1))

    assert result.organization.id == 10
    assert result.organization.name == "Acme"
    assert result.tenant.id == 20
    assert result.tenant.tenant_code == "T-CODE"
    assert result.tenant.status == "active"
    assert result.overview.members == 2

    urls = [url for _, url, _ in fake_org_dashboard_downstream]
    assert any("/api/v1/tenants/20" in url for url in urls)
    assert any("/api/v1/users?tenant_id=20" in url for url in urls)


def test_get_organization_dashboard_uses_resolved_tenant_only(db_session, fake_org_profile, fake_org_dashboard_downstream):
    run(dashboard_service.get_organization_dashboard(db_session, 1))

    urls = [url for _, url, _ in fake_org_dashboard_downstream]
    assert any("/api/v1/tenants/20" in url for url in urls)
    assert any("tenant_id=20" in url for url in urls)
    for url in urls:
        assert "999" not in url


def test_get_organization_dashboard_propagates_missing_org(db_session, monkeypatch):
    async def fake_get(db, user_id):
        raise ValueError("No organization is associated with this account")

    monkeypatch.setattr(organization_profile_service, "get_profile", fake_get)
    with pytest.raises(ValueError, match="No organization is associated"):
        run(dashboard_service.get_organization_dashboard(db_session, 1))


def test_get_organization_dashboard_propagates_downstream_error(db_session, fake_org_profile, monkeypatch):
    async def fake_call(client, method, url, service_label, data=None):
        return FakeResponse(404, {"detail": "not found"})

    monkeypatch.setattr("app.services.dashboard_service.call_downstream", fake_call)
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc_info:
        run(dashboard_service.get_organization_dashboard(db_session, 1))
    assert exc_info.value.status_code == 502
