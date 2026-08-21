import pytest

from app.core.config import settings
from app.core.cookie_store import decode_payload
from app.core.security import decode_token, hash_password, hash_token
from app.repositories.refresh_token_repository import refresh_token_repository
from app.repositories.user_repository import user_repository
from app.repositories.user_oauth_account_repository import (
    PROVIDER_GOOGLE,
    user_oauth_account_repository,
)
from app.services.google_oauth_service import (
    PURPOSE_LINK,
    PURPOSE_LOGIN,
    GoogleOAuthError,
    google_oauth_service,
    placeholder_password_hash,
)

GOOGLE_LOGIN_PATH = "/api/v1/auth/google/login"
GOOGLE_CALLBACK_PATH = "/api/v1/auth/google/callback"
GOOGLE_LINK_PATH = "/api/v1/auth/google/link"
GOOGLE_UNLINK_PATH = "/api/v1/auth/google/unlink"


@pytest.fixture()
def oauth_settings(monkeypatch):
    monkeypatch.setattr(settings, "GOOGLE_OAUTH_CLIENT_ID", "test-client")
    monkeypatch.setattr(settings, "GOOGLE_OAUTH_CLIENT_SECRET", "test-secret")
    monkeypatch.setattr(
        settings,
        "GOOGLE_OAUTH_REDIRECT_URI",
        "http://testserver/api/v1/auth/google/callback",
    )
    monkeypatch.setattr(settings, "GOOGLE_OAUTH_AUTO_CREATE_USER", True)
    return settings


@pytest.fixture()
def stub_google(monkeypatch):
    async def fake_exchange(code, code_verifier):
        return "fake-id-token"

    async def fake_verify(id_token):
        return {
            "sub": "google-sub-123",
            "email": "person@gmail.com",
            "full_name": "Google Person",
        }

    monkeypatch.setattr(google_oauth_service, "_exchange_code", fake_exchange)
    monkeypatch.setattr(google_oauth_service, "_verify_id_token", fake_verify)


def _state_from_cookie(client):
    raw = client.cookies.get(settings.GOOGLE_OAUTH_STATE_COOKIE_NAME)
    flow = decode_payload(raw)
    return flow["state"], flow


def _set_cookie_headers(response):
    return [v for k, v in response.headers.multi_items() if k.lower() == "set-cookie"]


def _seed_user(session_factory, email="user@gmail.com", password="Str0ng@Pass"):
    db = session_factory()
    user = user_repository.create(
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
    return user


def _seed_google_mapping(session_factory, user_id, sub="google-sub-123"):
    db = session_factory()
    user_oauth_account_repository.create(
        db,
        user_id=user_id,
        provider=PROVIDER_GOOGLE,
        provider_account_id=sub,
        email="person@gmail.com",
    )
    db.close()


# ---------------------------------------------------------------------------
# Login flow
# ---------------------------------------------------------------------------


class TestGoogleLogin:
    def test_login_redirects_to_google_with_state_and_pkce(self, client, oauth_settings):
        resp = client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)

        assert resp.status_code == 302
        location = resp.headers["location"]
        assert location.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
        assert "response_type=code" in location
        assert "client_id=test-client" in location
        assert "code_challenge_method=S256" in location
        assert "code_challenge=" in location

        state, flow = _state_from_cookie(client)
        assert flow["purpose"] == PURPOSE_LOGIN
        assert f"state={state}" in location

        cookies = _set_cookie_headers(resp)
        assert any(settings.GOOGLE_OAUTH_STATE_COOKIE_NAME + "=" in c for c in cookies)
        assert any("HttpOnly" in c for c in cookies)

    def test_login_not_configured_returns_503(self, client, monkeypatch):
        monkeypatch.setattr(settings, "GOOGLE_OAUTH_CLIENT_ID", "")
        resp = client.get(GOOGLE_LOGIN_PATH)
        assert resp.status_code == 503

    def test_callback_login_redirects_to_frontend_and_sets_auth_cookies(
        self, client, oauth_settings, stub_google, session_factory
    ):
        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        state, _ = _state_from_cookie(client)

        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

        assert resp.status_code == 302
        assert resp.headers["location"].startswith(settings.FRONTEND_URL)
        assert client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN)
        assert client.cookies.get(settings.COOKIE_NAME_REFRESH_TOKEN)
        assert client.cookies.get(settings.GOOGLE_OAUTH_STATE_COOKIE_NAME) is None

        cookies = _set_cookie_headers(resp)
        assert any("access_token=" in c for c in cookies)
        assert any("HttpOnly" in c for c in cookies)

        me = client.get("/api/v1/auth/me")
        assert me.status_code == 200
        assert me.json()["email"] == "person@gmail.com"

    def test_callback_login_links_existing_email(
        self, client, oauth_settings, stub_google, session_factory
    ):
        _seed_user(session_factory, email="person@gmail.com")
        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        state, _ = _state_from_cookie(client)

        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

        assert resp.status_code == 302
        db = session_factory()
        mapping = user_oauth_account_repository.get_by_provider_account(
            db, PROVIDER_GOOGLE, "google-sub-123"
        )
        db.close()
        assert mapping is not None
        assert user_repository.count_users(db) == 1

    def test_callback_auto_creates_individual_user(
        self, client, oauth_settings, stub_google, session_factory
    ):
        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        state, _ = _state_from_cookie(client)

        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

        assert resp.status_code == 302
        db = session_factory()
        user = user_repository.get_by_email(db, "person@gmail.com")
        db.close()
        assert user is not None
        assert user.account_type == "individual"
        assert user.role == "individual_user"

    def test_callback_state_mismatch_redirects_with_error(
        self, client, oauth_settings, stub_google
    ):
        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)

        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": "wrong-state"},
            follow_redirects=False,
        )

        assert resp.status_code == 302
        assert "error=" in resp.headers["location"]
        assert client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN) is None

    def test_callback_without_state_cookie_redirects_with_error(
        self, client, oauth_settings, stub_google
    ):
        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": "x"},
            follow_redirects=False,
        )
        assert resp.status_code == 302
        assert "error=" in resp.headers["location"]

    def test_callback_exchange_error_redirects_with_error_and_no_tokens(
        self, client, oauth_settings, session_factory, monkeypatch
    ):
        async def failing_exchange(code, code_verifier):
            raise GoogleOAuthError(400, "Unable to complete Google sign-in")

        monkeypatch.setattr(google_oauth_service, "_exchange_code", failing_exchange)
        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        state, _ = _state_from_cookie(client)

        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "bad-code", "state": state},
            follow_redirects=False,
        )

        assert resp.status_code == 302
        assert "error=" in resp.headers["location"]
        assert client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN) is None
        assert client.cookies.get(settings.COOKIE_NAME_REFRESH_TOKEN) is None
        assert client.cookies.get(settings.GOOGLE_OAUTH_STATE_COOKIE_NAME) is None
        db = session_factory()
        assert user_repository.count_users(db) == 0
        db.close()

    def test_callback_google_service_unavailable_redirects_with_error(
        self, client, oauth_settings, session_factory, monkeypatch
    ):
        async def unavailable_exchange(code, code_verifier):
            raise GoogleOAuthError(504, "Google sign-in timed out")

        monkeypatch.setattr(google_oauth_service, "_exchange_code", unavailable_exchange)
        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        state, _ = _state_from_cookie(client)

        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

        assert resp.status_code == 302
        assert "error=" in resp.headers["location"]
        assert client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN) is None
        assert client.cookies.get(settings.COOKIE_NAME_REFRESH_TOKEN) is None

    def test_callback_invalid_google_identity_redirects_with_error(
        self, client, oauth_settings, session_factory, monkeypatch
    ):
        async def fake_exchange(code, code_verifier):
            return "fake-id-token"

        async def rejecting_verify(id_token):
            raise GoogleOAuthError(400, "Invalid Google identity")

        monkeypatch.setattr(google_oauth_service, "_exchange_code", fake_exchange)
        monkeypatch.setattr(google_oauth_service, "_verify_id_token", rejecting_verify)
        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        state, _ = _state_from_cookie(client)

        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

        assert resp.status_code == 302
        assert "error=" in resp.headers["location"]
        assert client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN) is None

    def test_organization_user_google_login_keeps_role(
        self, client, oauth_settings, stub_google, session_factory
    ):
        db = session_factory()
        user = user_repository.create(
            db,
            email="person@gmail.com",
            full_name="Org Person",
            password_hash=hash_password("Str0ng@Pass"),
            account_type="organization",
            role="tenant_admin",
            organization_id=10,
            tenant_id=20,
            status="active",
            is_email_verified=True,
        )
        user_oauth_account_repository.create(
            db,
            user_id=user.id,
            provider=PROVIDER_GOOGLE,
            provider_account_id="google-sub-123",
            email="person@gmail.com",
        )
        db.close()

        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        state, _ = _state_from_cookie(client)
        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

        assert resp.status_code == 302
        me = client.get("/api/v1/auth/me")
        assert me.status_code == 200
        body = me.json()
        assert body["email"] == "person@gmail.com"
        assert body["account_type"] == "organization"
        assert body["role"] == "tenant_admin"

    def test_google_login_issues_identity_for_own_tenant_only(
        self, client, oauth_settings, session_factory, monkeypatch
    ):
        async def fake_exchange(code, code_verifier):
            return "fake-id-token"

        def _google_login(sub, email):
            async def fake_verify(id_token):
                return {"sub": sub, "email": email, "full_name": email}

            monkeypatch.setattr(google_oauth_service, "_exchange_code", fake_exchange)
            monkeypatch.setattr(google_oauth_service, "_verify_id_token", fake_verify)
            client.cookies.clear()
            client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
            state, _ = _state_from_cookie(client)
            resp = client.get(
                GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
                follow_redirects=False,
            )
            assert resp.status_code == 302
            assert client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN)

        def _seed_org_user(email, sub, org_id, tenant_id):
            db = session_factory()
            user = user_repository.create(
                db,
                email=email,
                full_name="Org Member",
                password_hash=hash_password("Str0ng@Pass"),
                account_type="organization",
                role="tenant_user",
                organization_id=org_id,
                tenant_id=tenant_id,
                status="active",
                is_email_verified=True,
            )
            user_oauth_account_repository.create(
                db,
                user_id=user.id,
                provider=PROVIDER_GOOGLE,
                provider_account_id=sub,
                email=email,
            )
            user_id = user.id
            db.close()
            return user_id

        user_a_id = _seed_org_user("a@corp-one.com", "sub-tenant-a", 1, 100)
        user_b_id = _seed_org_user("b@corp-two.com", "sub-tenant-b", 2, 200)

        _google_login("sub-tenant-a", "a@corp-one.com")
        me_a = client.get("/api/v1/auth/me")
        assert me_a.json()["email"] == "a@corp-one.com"
        token_a = decode_token(client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN))
        assert token_a["sub"] == str(user_a_id)

        _google_login("sub-tenant-b", "b@corp-two.com")
        me_b = client.get("/api/v1/auth/me")
        assert me_b.json()["email"] == "b@corp-two.com"
        token_b = decode_token(client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN))
        assert token_b["sub"] == str(user_b_id)

    def test_oauth_only_user_cannot_login_with_password(
        self, client, oauth_settings, session_factory
    ):
        db = session_factory()
        user_repository.create(
            db,
            email="person@gmail.com",
            full_name="OAuth Only",
            password_hash=placeholder_password_hash(),
            account_type="individual",
            role="individual_user",
            status="active",
            is_email_verified=True,
        )
        db.close()

        resp = client.post(
            "/api/v1/auth/login",
            json={"email": "person@gmail.com", "password": "Str0ng@Pass"},
        )

        assert resp.status_code == 401
        assert client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN) is None

    def test_callback_redirect_has_no_body_and_cookie_flags(
        self, client, oauth_settings, stub_google, session_factory
    ):
        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        state, _ = _state_from_cookie(client)

        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

        assert resp.status_code == 302
        assert resp.content == b""
        cookies = _set_cookie_headers(resp)
        access = next(c for c in cookies if "access_token=" in c)
        assert "HttpOnly" in access
        assert "SameSite=lax" in access
        assert "Path=/" in access
        assert "Max-Age=" in access

    def test_cookie_secure_flag_honored(self, client, oauth_settings, monkeypatch):
        from app.core.cookie_store import cookie_params

        monkeypatch.setattr(settings, "COOKIE_SECURE", True)
        params = cookie_params("test-cookie", "value", 100)
        assert params["secure"] is True
        assert params["httponly"] is True
        assert params["samesite"] == "lax"

        resp = client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        cookies = _set_cookie_headers(resp)
        state = next(
            c for c in cookies if settings.GOOGLE_OAUTH_STATE_COOKIE_NAME + "=" in c
        )
        assert "Secure" in state
        assert "HttpOnly" in state

    def test_no_raw_tokens_stored_in_database(
        self, client, oauth_settings, stub_google, session_factory
    ):
        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        state, _ = _state_from_cookie(client)
        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )
        assert resp.status_code == 302

        access_token = client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN)
        refresh_token = client.cookies.get(settings.COOKIE_NAME_REFRESH_TOKEN)
        payload = decode_token(refresh_token)

        db = session_factory()
        record = refresh_token_repository.get_by_jti(db, payload["jti"])
        assert record is not None
        assert record.token_hash == hash_token(refresh_token)
        assert record.token_hash != refresh_token
        assert record.token_hash != access_token
        db.close()


# ---------------------------------------------------------------------------
# Link flow
# ---------------------------------------------------------------------------


class TestGoogleLink:
    def test_link_requires_authentication(self, client, oauth_settings):
        resp = client.post(GOOGLE_LINK_PATH)
        assert resp.status_code == 401

    def test_link_initiates_flow_for_authenticated_user(
        self, client, oauth_settings, session_factory
    ):
        _seed_user(session_factory)
        client.post(
            "/api/v1/auth/login",
            json={"email": "user@gmail.com", "password": "Str0ng@Pass"},
        )

        resp = client.post(GOOGLE_LINK_PATH)

        assert resp.status_code == 200
        body = resp.json()
        assert body["authorization_url"].startswith(
            "https://accounts.google.com/o/oauth2/v2/auth?"
        )
        _, flow = _state_from_cookie(client)
        assert flow["purpose"] == PURPOSE_LINK

    def test_callback_link_binds_google_account(
        self, client, oauth_settings, stub_google, session_factory
    ):
        user = _seed_user(session_factory)
        client.post(
            "/api/v1/auth/login",
            json={"email": "user@gmail.com", "password": "Str0ng@Pass"},
        )
        client.post(GOOGLE_LINK_PATH)
        state, _ = _state_from_cookie(client)

        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

        assert resp.status_code == 302
        assert "oauth_linked=true" in resp.headers["location"]
        db = session_factory()
        mapping = user_oauth_account_repository.get_by_user_and_provider(
            db, user.id, PROVIDER_GOOGLE
        )
        db.close()
        assert mapping is not None
        assert mapping.provider_account_id == "google-sub-123"

    def test_callback_link_requires_authentication(
        self, client, oauth_settings, stub_google
    ):
        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        login_state, _ = _state_from_cookie(client)
        flow = {"purpose": PURPOSE_LINK, "state": "link-state", "code_verifier": "x",
                "code_challenge": "y"}
        import time
        from app.core.cookie_store import encode_payload
        flow["exp"] = time.time() + 600
        client.cookies.set(settings.GOOGLE_OAUTH_STATE_COOKIE_NAME, encode_payload(flow))

        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": "link-state"},
            follow_redirects=False,
        )
        assert resp.status_code == 302
        assert "error=" in resp.headers["location"]
        assert client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN) is None

    def test_callback_cross_user_google_account_rejected(
        self, client, oauth_settings, stub_google, session_factory
    ):
        user_a = _seed_user(session_factory)
        user_b = _seed_user(session_factory, email="other@gmail.com")
        _seed_google_mapping(session_factory, user_b.id, sub="google-sub-123")

        client.post(
            "/api/v1/auth/login",
            json={"email": "user@gmail.com", "password": "Str0ng@Pass"},
        )
        client.post(GOOGLE_LINK_PATH)
        state, _ = _state_from_cookie(client)

        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

        assert resp.status_code == 302
        assert "error=" in resp.headers["location"]
        db = session_factory()
        assert user_oauth_account_repository.get_by_user_and_provider(
            db, user_a.id, PROVIDER_GOOGLE
        ) is None
        assert user_oauth_account_repository.get_by_user_and_provider(
            db, user_b.id, PROVIDER_GOOGLE
        ) is not None
        db.close()


# ---------------------------------------------------------------------------
# Unlink
# ---------------------------------------------------------------------------


class TestGoogleUnlink:
    def test_unlink_requires_authentication(self, client, oauth_settings):
        resp = client.delete(GOOGLE_UNLINK_PATH)
        assert resp.status_code == 401

    def test_unlink_removes_mapping_for_user_with_password(
        self, client, oauth_settings, session_factory
    ):
        user = _seed_user(session_factory)
        _seed_google_mapping(session_factory, user.id)
        client.post(
            "/api/v1/auth/login",
            json={"email": "user@gmail.com", "password": "Str0ng@Pass"},
        )

        resp = client.delete(GOOGLE_UNLINK_PATH)

        assert resp.status_code == 200
        assert resp.json()["message"] == "Google account unlinked"
        db = session_factory()
        assert user_oauth_account_repository.get_by_user_and_provider(
            db, user.id, PROVIDER_GOOGLE
        ) is None
        assert user_repository.get_by_id(db, user.id) is not None
        db.close()

    def test_unlink_not_linked_returns_404(self, client, oauth_settings, session_factory):
        _seed_user(session_factory)
        client.post(
            "/api/v1/auth/login",
            json={"email": "user@gmail.com", "password": "Str0ng@Pass"},
        )

        resp = client.delete(GOOGLE_UNLINK_PATH)

        assert resp.status_code == 404

    def test_unlink_blocked_for_oauth_only_user(
        self, client, oauth_settings, stub_google, session_factory
    ):
        db = session_factory()
        user = user_repository.create(
            db,
            email="person@gmail.com",
            full_name="OAuth Only",
            password_hash=placeholder_password_hash(),
            account_type="individual",
            role="individual_user",
            status="active",
            is_email_verified=True,
        )
        user_oauth_account_repository.create(
            db,
            user_id=user.id,
            provider=PROVIDER_GOOGLE,
            provider_account_id="google-sub-123",
            email="person@gmail.com",
        )
        user_id = user.id
        db.close()

        client.get(GOOGLE_LOGIN_PATH, follow_redirects=False)
        state, _ = _state_from_cookie(client)
        resp = client.get(
            GOOGLE_CALLBACK_PATH, params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )
        assert resp.status_code == 302

        resp = client.delete(GOOGLE_UNLINK_PATH)

        assert resp.status_code == 400
        db = session_factory()
        assert user_oauth_account_repository.get_by_user_and_provider(
            db, user_id, PROVIDER_GOOGLE
        ) is not None
        db.close()
