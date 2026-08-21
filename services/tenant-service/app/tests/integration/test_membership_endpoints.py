from app.core.config import settings
from app.models.membership.membership import Membership


def _api_key_header():
    return {"X-Internal-API-Key": settings.INTERNAL_API_KEY}


def _seed_membership(db, **overrides):
    db.add(
        Membership(
            tenant_id=overrides.pop("tenant_id", 1),
            organization_id=overrides.pop("organization_id", 10),
            user_id=overrides.pop("user_id", 100),
            role_code=overrides.pop("role_code", "tenant_user"),
            status=overrides.pop("status", "pending_onboarding"),
        )
    )
    db.commit()


# ---------------------------------------------------------------------------
# GET /api/v1/memberships
# ---------------------------------------------------------------------------

def test_list_memberships_requires_tenant_id(client):
    resp = client.get("/api/v1/memberships")
    assert resp.status_code == 422


def test_list_memberships_empty(client, session_factory):
    resp = client.get("/api/v1/memberships", params={"tenant_id": 99})
    assert resp.status_code == 200
    assert resp.json() == {"memberships": [], "total": 0}


def test_list_memberships_scoped_to_tenant(client, session_factory):
    db = session_factory()
    _seed_membership(db, tenant_id=1, user_id=100)
    _seed_membership(db, tenant_id=1, user_id=101)
    _seed_membership(db, tenant_id=2, user_id=200)
    db.close()

    resp = client.get("/api/v1/memberships", params={"tenant_id": 1})
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 2
    assert {m["user_id"] for m in body["memberships"]} == {100, 101}
    assert all(m["tenant_id"] == 1 for m in body["memberships"])


# ---------------------------------------------------------------------------
# PATCH /api/v1/memberships/{id}/onboarding
# ---------------------------------------------------------------------------

def _onboard_payload():
    return {
        "employee_id": "EMP-001",
        "department": "Engineering",
        "designation": "Software Engineer",
        "manager": "Jane Admin",
        "joining_date": "2026-08-01",
        "location": "Bengaluru",
    }


def test_complete_onboarding_success(client, session_factory):
    db = session_factory()
    _seed_membership(db)
    db.close()

    resp = client.patch(
        "/api/v1/memberships/1/onboarding",
        params={"tenant_id": 1},
        json=_onboard_payload(),
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "active"
    assert body["employee_id"] == "EMP-001"
    assert body["department"] == "Engineering"
    assert body["designation"] == "Software Engineer"
    assert body["manager"] == "Jane Admin"
    assert body["joining_date"] == "2026-08-01"
    assert body["location"] == "Bengaluru"

    db = session_factory()
    stored = db.query(Membership).filter_by(id=1).first()
    db.close()
    assert stored.status == "active"


def test_complete_onboarding_unknown_membership_returns_404(client):
    resp = client.patch(
        "/api/v1/memberships/999999/onboarding",
        params={"tenant_id": 1},
        json=_onboard_payload(),
    )
    assert resp.status_code == 404


def test_complete_onboarding_scoped_to_tenant(client, session_factory):
    db = session_factory()
    _seed_membership(db, tenant_id=1)
    db.close()

    resp = client.patch(
        "/api/v1/memberships/1/onboarding",
        params={"tenant_id": 99},
        json=_onboard_payload(),
    )
    assert resp.status_code == 404


def test_complete_onboarding_no_fields_returns_400(client, session_factory):
    db = session_factory()
    _seed_membership(db)
    db.close()

    resp = client.patch(
        "/api/v1/memberships/1/onboarding",
        params={"tenant_id": 1},
        json={},
    )
    assert resp.status_code == 400


def test_complete_onboarding_inactive_membership_returns_400(client, session_factory):
    db = session_factory()
    _seed_membership(db, status="inactive")
    db.close()

    resp = client.patch(
        "/api/v1/memberships/1/onboarding",
        params={"tenant_id": 1},
        json=_onboard_payload(),
    )
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# POST /internal/v1/memberships
# ---------------------------------------------------------------------------

def test_internal_create_membership_requires_api_key(client):
    resp = client.post(
        "/internal/v1/memberships",
        json={"tenant_id": 1, "organization_id": 10, "user_id": 100},
    )
    assert resp.status_code == 403


def test_internal_create_membership_success(client, session_factory):
    resp = client.post(
        "/internal/v1/memberships",
        json={"tenant_id": 1, "organization_id": 10, "user_id": 100, "role_code": "tenant_user"},
        headers=_api_key_header(),
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["tenant_id"] == 1
    assert body["organization_id"] == 10
    assert body["user_id"] == 100
    assert body["role_code"] == "tenant_user"
    assert body["status"] == "pending_onboarding"


def test_internal_create_membership_defaults_role_and_status(client):
    resp = client.post(
        "/internal/v1/memberships",
        json={"tenant_id": 1, "organization_id": 10, "user_id": 100},
        headers=_api_key_header(),
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["role_code"] == "tenant_user"
    assert body["status"] == "pending_onboarding"


def test_internal_create_membership_is_idempotent(client, session_factory):
    payload = {"tenant_id": 1, "organization_id": 10, "user_id": 100}
    first = client.post("/internal/v1/memberships", json=payload, headers=_api_key_header())
    second = client.post("/internal/v1/memberships", json=payload, headers=_api_key_header())

    assert first.status_code == 201
    assert second.status_code == 201
    assert first.json()["id"] == second.json()["id"]

    db = session_factory()
    assert db.query(Membership).count() == 1
    db.close()


def test_internal_create_membership_requires_ids(client):
    resp = client.post(
        "/internal/v1/memberships",
        json={"tenant_id": 0, "organization_id": 0, "user_id": 0},
        headers=_api_key_header(),
    )
    assert resp.status_code == 400
    assert "required" in resp.json()["detail"]
