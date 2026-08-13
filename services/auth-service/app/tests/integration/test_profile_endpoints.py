import pytest

from app.core.security import hash_password, verify_password
from app.core.config import settings
from app.repositories.user_repository import user_repository


def _seed_user(session_factory, email="user@gmail.com", password="Str0ng@Pass"):
    db = session_factory()
    user_repository.create(
        db,
        email=email,
        full_name="John Doe",
        password_hash=hash_password(password),
        account_type="individual",
        role="individual_user",
        status="active",
        is_email_verified=True,
    )
    db.close()


def _login(client, email="user@gmail.com", password="Str0ng@Pass"):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


# ---------------------------------------------------------------------------
# GET /users/profile
# ---------------------------------------------------------------------------

def test_get_profile_requires_auth(client):
    resp = client.get("/api/v1/users/profile")
    assert resp.status_code == 401


def test_get_profile_returns_own_profile(client, session_factory):
    _seed_user(session_factory)
    _login(client)

    resp = client.get("/api/v1/users/profile")
    assert resp.status_code == 200
    body = resp.json()
    assert body["email"] == "user@gmail.com"
    assert body["full_name"] == "John Doe"
    assert body["account_type"] == "individual"
    assert body["role"] == "individual_user"
    assert body["status"] == "active"
    assert body["is_email_verified"] is True
    assert "password_hash" not in body
    assert "created_at" in body


# ---------------------------------------------------------------------------
# PUT /users/profile
# ---------------------------------------------------------------------------

def test_update_profile_requires_auth(client):
    resp = client.put("/api/v1/users/profile", json={"full_name": "Jane Doe"})
    assert resp.status_code == 401


def test_update_profile_updates_full_name(client, session_factory):
    _seed_user(session_factory)
    _login(client)

    resp = client.put("/api/v1/users/profile", json={"full_name": "Jane Doe"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["full_name"] == "Jane Doe"
    assert body["email"] == "user@gmail.com"


def test_update_profile_cannot_change_protected_fields(client, session_factory):
    _seed_user(session_factory)
    _login(client)

    resp = client.put(
        "/api/v1/users/profile",
        json={
            "full_name": "Jane Doe",
            "account_type": "organization",
            "role": "tenant_admin",
            "status": "locked",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["full_name"] == "Jane Doe"
    assert body["account_type"] == "individual"
    assert body["role"] == "individual_user"
    assert body["status"] == "active"


def test_update_profile_empty_full_name_rejected(client, session_factory):
    _seed_user(session_factory)
    _login(client)

    resp = client.put("/api/v1/users/profile", json={"full_name": "  "})
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# POST /users/change-password
# ---------------------------------------------------------------------------

def test_change_password_requires_auth(client):
    resp = client.post(
        "/api/v1/users/change-password",
        json={
            "current_password": "Str0ng@Pass",
            "new_password": "New@Pass123",
            "confirm_password": "New@Pass123",
        },
    )
    assert resp.status_code == 401


def test_change_password_success(client, session_factory):
    _seed_user(session_factory)
    _login(client)

    resp = client.post(
        "/api/v1/users/change-password",
        json={
            "current_password": "Str0ng@Pass",
            "new_password": "New@Pass123",
            "confirm_password": "New@Pass123",
        },
    )
    assert resp.status_code == 200
    assert resp.json()["message"] == "Password changed successfully"

    db = session_factory()
    user = user_repository.get_by_email(db, "user@gmail.com")
    assert verify_password("New@Pass123", user.password_hash) is True
    assert verify_password("Str0ng@Pass", user.password_hash) is False
    db.close()


def test_change_password_wrong_current_rejected(client, session_factory):
    _seed_user(session_factory)
    _login(client)

    resp = client.post(
        "/api/v1/users/change-password",
        json={
            "current_password": "Wrong@Pass",
            "new_password": "New@Pass123",
            "confirm_password": "New@Pass123",
        },
    )
    assert resp.status_code == 400
    assert "Current password is incorrect" in resp.json()["detail"]


def test_change_password_mismatch_rejected(client, session_factory):
    _seed_user(session_factory)
    _login(client)

    resp = client.post(
        "/api/v1/users/change-password",
        json={
            "current_password": "Str0ng@Pass",
            "new_password": "New@Pass123",
            "confirm_password": "Different@123",
        },
    )
    assert resp.status_code == 400
    assert "Passwords do not match" in resp.json()["detail"]
