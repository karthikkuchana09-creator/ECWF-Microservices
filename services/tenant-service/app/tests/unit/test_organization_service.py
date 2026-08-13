import re

import pytest
from fastapi import HTTPException

from app.models.organization.organization import Organization
from app.models.tenant.tenant import Tenant
from app.repositories.organization.organization_repository import OrganizationRepository
from app.repositories.tenant.tenant_repository import TenantRepository
from app.schemas.organization.organization import OrganizationUpdate
from app.services.organization.organization_service import OrganizationService


def _make_service(db):
    return OrganizationService(db)


def _seed_org(db, name="Acme Inc", domain="acme.com"):
    org = Organization(
        name=name,
        organization_type="business",
        primary_domain=domain,
        industry="Tech",
        timezone="UTC",
        currency="USD",
        status="pending",
        created_by_user_id=None,
    )
    return OrganizationRepository(db).create(org)


# ---------------------------------------------------------------------------
# create_onboarding
# ---------------------------------------------------------------------------

def test_create_onboarding_creates_pending_org_and_tenant(db_session):
    service = _make_service(db_session)
    result = service.create_onboarding(
        name="Acme Inc",
        organization_type="business",
        primary_domain="acme.com",
        industry="Tech",
        timezone="America/New_York",
        currency="USD",
        created_by_user_id=42,
    )

    assert result["status"] == "pending"
    assert result["organization_id"] is not None
    assert result["tenant_id"] is not None
    assert re.match(r"^TN-[0-9A-F]{8}$", result["tenant_code"])

    org = db_session.query(Organization).filter_by(id=result["organization_id"]).first()
    assert org is not None
    assert org.name == "Acme Inc"
    assert org.primary_domain == "acme.com"
    assert org.industry == "Tech"
    assert org.timezone == "America/New_York"
    assert org.currency == "USD"
    assert org.status == "pending"
    assert org.created_by_user_id == 42

    tenant = db_session.query(Tenant).filter_by(id=result["tenant_id"]).first()
    assert tenant is not None
    assert tenant.organization_id == org.id
    assert tenant.tenant_code == result["tenant_code"]
    assert tenant.status == "pending"


def test_create_onboarding_defaults(db_session):
    service = _make_service(db_session)
    result = service.create_onboarding(
        name="Startup Co", organization_type="business", primary_domain="startup.co"
    )

    org = db_session.query(Organization).filter_by(id=result["organization_id"]).first()
    assert org.organization_type == "business"
    assert org.timezone == "UTC"
    assert org.currency == "USD"


def test_create_onboarding_rejects_duplicate_domain(db_session):
    service = _make_service(db_session)
    service.create_onboarding(
        name="Acme Inc", organization_type="business", primary_domain="acme.com"
    )

    with pytest.raises(HTTPException) as exc_info:
        service.create_onboarding(
            name="Acme Clone", organization_type="business", primary_domain="acme.com"
        )
    assert exc_info.value.status_code == 409
    assert "already registered" in exc_info.value.detail


# ---------------------------------------------------------------------------
# activate_organization
# ---------------------------------------------------------------------------

def test_activate_organization_activates_org_and_tenant(db_session):
    service = _make_service(db_session)
    created = service.create_onboarding(
        name="Acme Inc", organization_type="business", primary_domain="acme.com"
    )

    result = service.activate_organization(created["organization_id"])

    assert result["status"] == "active"
    assert result["tenant_id"] == created["tenant_id"]
    assert result["tenant_code"] == created["tenant_code"]

    org = db_session.query(Organization).filter_by(id=created["organization_id"]).first()
    tenant = db_session.query(Tenant).filter_by(id=created["tenant_id"]).first()
    assert org.status == "active"
    assert tenant.status == "active"


def test_activate_organization_missing_org_returns_404(db_session):
    service = _make_service(db_session)
    with pytest.raises(HTTPException) as exc_info:
        service.activate_organization(999999)
    assert exc_info.value.status_code == 404


def test_activate_organization_without_tenant_returns_404(db_session):
    org = _seed_org(db_session)
    service = _make_service(db_session)
    with pytest.raises(HTTPException) as exc_info:
        service.activate_organization(org.id)
    assert exc_info.value.status_code == 404
    assert "No tenant found" in exc_info.value.detail


# ---------------------------------------------------------------------------
# cancel_organization
# ---------------------------------------------------------------------------

def test_cancel_organization_suspends_org_and_tenant(db_session):
    service = _make_service(db_session)
    created = service.create_onboarding(
        name="Acme Inc", organization_type="business", primary_domain="acme.com"
    )
    service.activate_organization(created["organization_id"])

    result = service.cancel_organization(created["organization_id"])

    assert result["status"] == "inactive"
    org = db_session.query(Organization).filter_by(id=created["organization_id"]).first()
    tenant = db_session.query(Tenant).filter_by(id=created["tenant_id"]).first()
    assert org.status == "inactive"
    assert tenant.status == "suspended"


def test_cancel_organization_without_tenant(db_session):
    org = _seed_org(db_session)
    service = _make_service(db_session)

    result = service.cancel_organization(org.id)

    assert result["status"] == "inactive"
    assert result["tenant_id"] is None
    assert db_session.query(Organization).filter_by(id=org.id).first().status == "inactive"


# ---------------------------------------------------------------------------
# check_domain
# ---------------------------------------------------------------------------

def test_check_domain_available(db_session):
    service = _make_service(db_session)
    assert service.check_domain("freshdomain.com") is True


def test_check_domain_taken(db_session):
    _seed_org(db_session, domain="acme.com")
    service = _make_service(db_session)
    assert service.check_domain("acme.com") is False


# ---------------------------------------------------------------------------
# update_organization
# ---------------------------------------------------------------------------

def test_update_organization_fields(db_session):
    org = _seed_org(db_session)
    service = _make_service(db_session)

    updated = service.update_organization(
        org.id, OrganizationUpdate(name="Acme Corp", industry="Finance")
    )

    assert updated.id == org.id
    assert updated.name == "Acme Corp"
    assert updated.industry == "Finance"
    assert updated.primary_domain == "acme.com"


def test_update_organization_rejects_taken_domain(db_session):
    org = _seed_org(db_session, domain="acme.com")
    _seed_org(db_session, name="Other Org", domain="other.com")
    service = _make_service(db_session)

    with pytest.raises(HTTPException) as exc_info:
        service.update_organization(org.id, OrganizationUpdate(primary_domain="other.com"))
    assert exc_info.value.status_code == 409
    assert "already taken" in exc_info.value.detail


def test_update_organization_keeps_own_domain(db_session):
    org = _seed_org(db_session, domain="acme.com")
    service = _make_service(db_session)

    updated = service.update_organization(
        org.id, OrganizationUpdate(primary_domain="acme.com")
    )
    assert updated.primary_domain == "acme.com"
