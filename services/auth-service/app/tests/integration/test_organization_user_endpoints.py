import pytest

from app.core.security import hash_password
from app.repositories.user_repository import user_repository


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


@pytest.fixture()
def tenant_context(session_factory):
    _seed_user(session_factory)
    _seed_user(session_factory, email="member1@company.com", role="tenant_user", full_name="Member One")
    _seed_user(session_factory, email="member2@company.com", role="tenant_user", full_name="Member Two")
    _seed_user(
        session_factory,
        email="other@other.com",
        role="tenant_admin",
        organization_id=11,
        tenant_id=21,
        full_name="Other Admin",
    )


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------

def test_management_requires_auth(client):
    assert client.get("/api/v1/organizations/users").status_code == 401
    assert client.get("/api/v1/organizations/users/1").status_code == 401
    assert client.put("/api/v1/organizations/users/1", json={"full_name": "X"}).status_code == 401
    assert client.patch("/api/v1/organizations/users/1/status", json={"status": "inactive"}).status_code == 401
    assert client.delete("/api/v1/organizations/users/1").status_code == 401


def test_management_denied_for_tenant_user(client, session_factory):
    _seed_user(session_factory, email="user@company.com", role="tenant_user")
    _login(client, email="user@company.com")

    assert client.get("/api/v1/organizations/users").status_code == 403
    assert client.get("/api/v1/organizations/users/1").status_code == 403
    assert client.put("/api/v1/organizations/users/1", json={"full_name": "X"}).status_code == 403
    assert client.patch("/api/v1/organizations/users/1/status", json={"status": "inactive"}).status_code == 403
    assert client.delete("/api/v1/organizations/users/1").status_code == 403


def test_management_denied_for_individual(client, session_factory):
    _seed_user(
        session_factory,
        email="user@gmail.com",
        account_type="individual",
        role="individual_user",
        organization_id=None,
        tenant_id=None,
    )
    _login(client, email="user@gmail.com")

    assert client.get("/api/v1/organizations/users").status_code == 403
    assert client.get("/api/v1/organizations/users/1").status_code == 403
    assert client.put("/api/v1/organizations/users/1", json={"full_name": "X"}).status_code == 403
    assert client.patch("/api/v1/organizations/users/1/status", json={"status": "inactive"}).status_code == 403
    assert client.delete("/api/v1/organizations/users/1").status_code == 403


# ---------------------------------------------------------------------------
# GET /organizations/users
# ---------------------------------------------------------------------------

def test_list_users_returns_only_authenticated_tenant(client, session_factory, tenant_context):
    _login(client)

    resp = client.get("/api/v1/organizations/users")
    assert resp.status_code == 200
    body = resp.json()
    emails = {u["email"] for u in body["users"]}
    assert emails == {"admin@company.com", "member1@company.com", "member2@company.com"}
    assert "other@other.com" not in emails
    assert body["total"] == 3


def test_list_users_does_not_expose_sensitive_data(client, session_factory, tenant_context):
    _login(client)

    resp = client.get("/api/v1/organizations/users")
    assert resp.status_code == 200
    raw = resp.text
    assert "password_hash" not in raw
    assert "token_hash" not in raw
    assert "access_token" not in raw


# ---------------------------------------------------------------------------
# GET /organizations/users/{id}
# ---------------------------------------------------------------------------

def test_get_user_returns_tenant_member(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    member = user_repository.get_by_email(db, "member1@company.com")
    db.close()

    resp = client.get(f"/api/v1/organizations/users/{member.id}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["email"] == "member1@company.com"
    assert body["role"] == "tenant_user"
    assert body["tenant_id"] == 20
    assert body["organization_id"] == 10


def test_get_user_cross_tenant_not_found(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    other = user_repository.get_by_email(db, "other@other.com")
    db.close()

    resp = client.get(f"/api/v1/organizations/users/{other.id}")
    assert resp.status_code == 404


def test_get_user_missing_not_found(client, session_factory, tenant_context):
    _login(client)

    resp = client.get("/api/v1/organizations/users/999999")
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# PUT /organizations/users/{id}
# ---------------------------------------------------------------------------

def test_put_user_updates_full_name(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    member = user_repository.get_by_email(db, "member1@company.com")
    db.close()

    resp = client.put(
        f"/api/v1/organizations/users/{member.id}", json={"full_name": "Updated Member"}
    )
    assert resp.status_code == 200
    assert resp.json()["full_name"] == "Updated Member"
    assert resp.json()["role"] == "tenant_user"


def test_put_user_rejects_role_escalation(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    member = user_repository.get_by_email(db, "member1@company.com")
    db.close()

    resp = client.put(f"/api/v1/organizations/users/{member.id}", json={"role": "tenant_admin"})
    assert resp.status_code == 400
    assert "tenant_user role" in resp.json()["detail"]


def test_put_user_rejects_self_role_change(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    admin = user_repository.get_by_email(db, "admin@company.com")
    db.close()

    resp = client.put(f"/api/v1/organizations/users/{admin.id}", json={"role": "tenant_user"})
    assert resp.status_code == 400
    assert "Cannot change your own role" in resp.json()["detail"]


def test_put_user_cross_tenant_not_found(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    other = user_repository.get_by_email(db, "other@other.com")
    db.close()

    resp = client.put(f"/api/v1/organizations/users/{other.id}", json={"full_name": "Hacked"})
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# PATCH /organizations/users/{id}/status
# ---------------------------------------------------------------------------

def test_patch_status_deactivates_user_and_blocks_login(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    member = user_repository.get_by_email(db, "member1@company.com")
    db.close()

    resp = client.patch(f"/api/v1/organizations/users/{member.id}/status", json={"status": "inactive"})
    assert resp.status_code == 200
    assert resp.json()["status"] == "inactive"

    login = _login(client, email="member1@company.com")
    assert login.status_code == 401


def test_patch_status_reactivates_user(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    member = user_repository.get_by_email(db, "member1@company.com")
    db.close()

    first = client.patch(f"/api/v1/organizations/users/{member.id}/status", json={"status": "inactive"})
    assert first.status_code == 200

    second = client.patch(f"/api/v1/organizations/users/{member.id}/status", json={"status": "active"})
    assert second.status_code == 200
    assert second.json()["status"] == "active"


def test_patch_status_rejects_self_deactivation(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    admin = user_repository.get_by_email(db, "admin@company.com")
    db.close()

    resp = client.patch(f"/api/v1/organizations/users/{admin.id}/status", json={"status": "inactive"})
    assert resp.status_code == 400
    assert "Cannot deactivate your own account" in resp.json()["detail"]


def test_patch_status_rejects_locked_status(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    member = user_repository.get_by_email(db, "member1@company.com")
    db.close()

    resp = client.patch(f"/api/v1/organizations/users/{member.id}/status", json={"status": "locked"})
    assert resp.status_code == 400


def test_patch_status_cross_tenant_not_found(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    other = user_repository.get_by_email(db, "other@other.com")
    db.close()

    resp = client.patch(f"/api/v1/organizations/users/{other.id}/status", json={"status": "inactive"})
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# DELETE /organizations/users/{id}
# ---------------------------------------------------------------------------

def test_delete_user_soft_deletes(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    member = user_repository.get_by_email(db, "member1@company.com")
    db.close()

    resp = client.delete(f"/api/v1/organizations/users/{member.id}")
    assert resp.status_code == 200
    assert resp.json()["message"] == "User removed"

    db = session_factory()
    refreshed = user_repository.get_by_email(db, "member1@company.com")
    db.close()
    assert refreshed.status == "inactive"


def test_delete_user_rejects_self_removal(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    admin = user_repository.get_by_email(db, "admin@company.com")
    db.close()

    resp = client.delete(f"/api/v1/organizations/users/{admin.id}")
    assert resp.status_code == 400
    assert "Cannot remove your own account" in resp.json()["detail"]


def test_delete_user_cross_tenant_not_found(client, session_factory, tenant_context):
    _login(client)
    db = session_factory()
    other = user_repository.get_by_email(db, "other@other.com")
    db.close()

    resp = client.delete(f"/api/v1/organizations/users/{other.id}")
    assert resp.status_code == 404
