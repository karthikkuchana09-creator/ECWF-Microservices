from app.core.config import settings
from app.models.organization.organization import Organization
from app.models.tenant.tenant import Tenant


def _api_key_header():
    return {"X-Internal-API-Key": settings.INTERNAL_API_KEY}


# ---------------------------------------------------------------------------
# Internal auth
# ---------------------------------------------------------------------------

def test_internal_requires_api_key(client):
    resp = client.get("/internal/v1/organizations/domain/acme.com")
    assert resp.status_code == 403


def test_internal_rejects_invalid_api_key(client):
    resp = client.get(
        "/internal/v1/organizations/domain/acme.com",
        headers={"X-Internal-API-Key": "wrong-key"},
    )
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# GET /internal/v1/organizations/domain/{domain}
# ---------------------------------------------------------------------------

def test_check_domain_available(client):
    resp = client.get(
        "/internal/v1/organizations/domain/acme.com", headers=_api_key_header()
    )
    assert resp.status_code == 200
    assert resp.json() == {"available": True, "domain": "acme.com"}


def test_check_domain_taken(client, session_factory):
    db = session_factory()
    db.add(
        Organization(
            name="Acme Inc",
            organization_type="business",
            primary_domain="acme.com",
            status="active",
        )
    )
    db.commit()
    db.close()

    resp = client.get(
        "/internal/v1/organizations/domain/acme.com", headers=_api_key_header()
    )
    assert resp.status_code == 200
    assert resp.json() == {"available": False, "domain": "acme.com"}


# ---------------------------------------------------------------------------
# POST /internal/v1/organizations/onboarding
# ---------------------------------------------------------------------------

def test_onboarding_success(client, session_factory):
    payload = {
        "organization_name": "Acme Inc",
        "organization_type": "business",
        "primary_domain": "acme.com",
        "industry": "Tech",
        "timezone": "America/New_York",
        "currency": "USD",
        "created_by_user_id": 7,
    }
    resp = client.post(
        "/internal/v1/organizations/onboarding",
        json=payload,
        headers=_api_key_header(),
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == "pending"
    assert body["tenant_code"].startswith("TN-")

    db = session_factory()
    org = db.query(Organization).filter_by(id=body["organization_id"]).first()
    tenant = db.query(Tenant).filter_by(id=body["tenant_id"]).first()
    db.close()

    assert org is not None
    assert org.primary_domain == "acme.com"
    assert org.status == "pending"
    assert org.created_by_user_id == 7
    assert tenant is not None
    assert tenant.organization_id == org.id
    assert tenant.tenant_code == body["tenant_code"]
    assert tenant.status == "pending"


def test_onboarding_duplicate_domain_conflict(client, session_factory):
    payload = {
        "organization_name": "Acme Inc",
        "primary_domain": "acme.com",
    }
    first = client.post(
        "/internal/v1/organizations/onboarding",
        json=payload,
        headers=_api_key_header(),
    )
    assert first.status_code == 201

    second = client.post(
        "/internal/v1/organizations/onboarding",
        json={**payload, "organization_name": "Acme Clone"},
        headers=_api_key_header(),
    )
    assert second.status_code == 409
    assert "already registered" in second.json()["detail"]


# ---------------------------------------------------------------------------
# POST /internal/v1/organizations/{id}/activate
# ---------------------------------------------------------------------------

def _onboard(client, domain="acme.com"):
    return client.post(
        "/internal/v1/organizations/onboarding",
        json={"organization_name": "Acme Inc", "primary_domain": domain},
        headers=_api_key_header(),
    ).json()


def test_activate_success(client, session_factory):
    created = _onboard(client)

    resp = client.post(
        f"/internal/v1/organizations/{created['organization_id']}/activate",
        headers=_api_key_header(),
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "active"
    assert body["tenant_id"] == created["tenant_id"]

    db = session_factory()
    org = db.query(Organization).filter_by(id=created["organization_id"]).first()
    tenant = db.query(Tenant).filter_by(id=created["tenant_id"]).first()
    db.close()
    assert org.status == "active"
    assert tenant.status == "active"


def test_activate_unknown_org_returns_404(client):
    resp = client.post(
        "/internal/v1/organizations/999999/activate", headers=_api_key_header()
    )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# POST /internal/v1/organizations/{id}/cancel
# ---------------------------------------------------------------------------

def test_cancel_success(client, session_factory):
    created = _onboard(client)

    resp = client.post(
        f"/internal/v1/organizations/{created['organization_id']}/cancel",
        headers=_api_key_header(),
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "inactive"

    db = session_factory()
    org = db.query(Organization).filter_by(id=created["organization_id"]).first()
    tenant = db.query(Tenant).filter_by(id=created["tenant_id"]).first()
    db.close()
    assert org.status == "inactive"
    assert tenant.status == "suspended"
