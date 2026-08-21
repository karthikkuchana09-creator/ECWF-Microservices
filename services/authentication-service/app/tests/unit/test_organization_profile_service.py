import asyncio

import pytest
from fastapi import HTTPException

from app.core.security import hash_password
from app.repositories.user_repository import user_repository
from app.schemas.organization import OrganizationProfileUpdate
from app.services.organization_profile_service import organization_profile_service


def run(coro):
    return asyncio.run(coro)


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


def _create_user(
    db,
    account_type="organization",
    role="tenant_admin",
    email="admin@company.com",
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
def fake_tenant_org(monkeypatch):
    calls = []

    async def fake_call(client, method, url, service_label, data=None):
        calls.append((method, url, data))
        return FakeResponse(200, _org_data())

    monkeypatch.setattr("app.services.organization_profile_service.call_downstream", fake_call)
    return calls


def test_get_profile_returns_org_for_authenticated_tenant(db_session, fake_tenant_org):
    user = _create_user(db_session)
    result = run(organization_profile_service.get_profile(db_session, user.id))

    assert result.id == 10
    assert result.tenant_id == 20
    assert result.name == "Acme"
    assert result.primary_domain == "company.com"
    assert result.status == "active"
    assert result.created_at is not None

    method, url, data = fake_tenant_org[0]
    assert method == "GET"
    assert url.endswith("/api/v1/organizations/10")
    assert data is None


def test_get_profile_rejects_individual_user(db_session):
    user = _create_user(
        db_session,
        account_type="individual",
        role="individual_user",
        email="user@gmail.com",
        organization_id=None,
        tenant_id=None,
    )
    with pytest.raises(ValueError, match="only available for organization accounts"):
        run(organization_profile_service.get_profile(db_session, user.id))


def test_get_profile_rejects_user_without_org_context(db_session):
    user = _create_user(db_session, email="admin2@company.com", organization_id=None, tenant_id=None)
    with pytest.raises(ValueError, match="No organization is associated"):
        run(organization_profile_service.get_profile(db_session, user.id))


def test_get_profile_user_not_found(db_session):
    with pytest.raises(ValueError, match="User not found"):
        run(organization_profile_service.get_profile(db_session, 999999))


def test_get_profile_propagates_downstream_error(db_session, monkeypatch):
    user = _create_user(db_session)

    async def fake_call(client, method, url, service_label, data=None):
        return FakeResponse(404, {"detail": "not found"})

    monkeypatch.setattr("app.services.organization_profile_service.call_downstream", fake_call)
    with pytest.raises(HTTPException) as exc_info:
        run(organization_profile_service.get_profile(db_session, user.id))
    assert exc_info.value.status_code == 502


def test_update_profile_sends_only_allowed_fields(db_session, fake_tenant_org):
    user = _create_user(db_session)
    result = run(
        organization_profile_service.update_profile(db_session, user.id, OrganizationProfileUpdate(name="Acme Corp"))
    )
    assert result.name == "Acme"

    method, url, data = fake_tenant_org[0]
    assert method == "PATCH"
    assert url.endswith("/api/v1/organizations/10")
    assert data == {"name": "Acme Corp"}


def test_update_profile_validates_currency(db_session, fake_tenant_org):
    user = _create_user(db_session)
    with pytest.raises(ValueError, match="three-letter"):
        run(organization_profile_service.update_profile(db_session, user.id, OrganizationProfileUpdate(currency="US")))


def test_update_profile_strips_and_uppercases_currency(db_session, fake_tenant_org):
    user = _create_user(db_session)
    run(organization_profile_service.update_profile(db_session, user.id, OrganizationProfileUpdate(currency=" eur ")))

    method, url, data = fake_tenant_org[0]
    assert data["currency"] == "EUR"


def test_update_profile_rejects_empty_name(db_session, fake_tenant_org):
    user = _create_user(db_session)
    with pytest.raises(ValueError, match="cannot be empty"):
        run(organization_profile_service.update_profile(db_session, user.id, OrganizationProfileUpdate(name="  ")))
