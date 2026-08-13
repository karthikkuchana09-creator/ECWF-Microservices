import base64
import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core.config import settings
from app.core.cookie_store import encode_payload
from app.core.enums import AccountType, Role, UserStatus
from app.core.security import hash_password
from app.repositories.user_repository import user_repository
from app.repositories.user_oauth_account_repository import (
    PROVIDER_GOOGLE,
    user_oauth_account_repository,
)
from app.services.google_oauth_service import (
    GOOGLE_ISSUER,
    PURPOSE_LINK,
    PURPOSE_LOGIN,
    GoogleOAuthError,
    has_configured_password,
    placeholder_password_hash,
    google_oauth_service,
)


def _run(coro):
    return asyncio.run(coro)


def _b64u(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _create_user(db, email="user@gmail.com", password="Str0ng@Pass", status="active"):
    return user_repository.create(
        db,
        email=email,
        full_name="John Doe",
        password_hash=hash_password(password),
        account_type="individual",
        role="individual_user",
        status=status,
        is_email_verified=True,
    )


class FakeRequest:
    def __init__(self, query_params=None, cookies=None):
        self.query_params = query_params or {}
        self.cookies = cookies or {}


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
def mock_exchange(monkeypatch):
    async def fake_exchange(code, code_verifier):
        return "fake-id-token"

    monkeypatch.setattr(google_oauth_service, "_exchange_code", fake_exchange)
    return fake_exchange


@pytest.fixture()
def google_signing(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key()
    nums = pub.public_numbers()
    kid = "test-kid"
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": kid,
                "n": _b64u(nums.n),
                "e": _b64u(nums.e),
            }
        ]
    }
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    async def fake_fetch_jwks():
        return jwks

    monkeypatch.setattr(google_oauth_service, "_fetch_jwks", fake_fetch_jwks)

    def sign(claims):
        return pyjwt.encode(claims, pem, algorithm="RS256", headers={"kid": kid, "alg": "RS256"})

    return sign


def _google_claims(sub="google-sub-1", email="person@gmail.com", **overrides):
    claims = {
        "sub": sub,
        "email": email,
        "email_verified": True,
        "name": "Google Person",
        "iss": GOOGLE_ISSUER,
        "aud": "test-client",
        "exp": datetime.now(timezone.utc) + timedelta(hours=1),
    }
    claims.update(overrides)
    return claims


def _flow(purpose=PURPOSE_LOGIN):
    return google_oauth_service.new_flow(purpose)


def _login_identity(sub="google-sub-1", email="person@gmail.com", full_name="Google Person"):
    return {"sub": sub, "email": email, "full_name": full_name}


def _stub_verify(identity):
    async def fake_verify(id_token):
        return identity

    return fake_verify


# ---------------------------------------------------------------------------
# ID token verification
# ---------------------------------------------------------------------------


class TestVerifyIdToken:
    def test_valid_token_accepted(self, oauth_settings, google_signing):
        token = google_signing(_google_claims())
        identity = _run(google_oauth_service._verify_id_token(token))

        assert identity == {
            "sub": "google-sub-1",
            "email": "person@gmail.com",
            "full_name": "Google Person",
        }

    def test_email_normalized(self, oauth_settings, google_signing):
        token = google_signing(_google_claims(email="Person@Gmail.com"))
        identity = _run(google_oauth_service._verify_id_token(token))
        assert identity["email"] == "person@gmail.com"

    def test_unverified_email_rejected(self, oauth_settings, google_signing):
        token = google_signing(_google_claims(email_verified=False))
        with pytest.raises(GoogleOAuthError, match="not verified"):
            _run(google_oauth_service._verify_id_token(token))

    def test_wrong_audience_rejected(self, oauth_settings, google_signing):
        token = google_signing(_google_claims(aud="some-other-client"))
        with pytest.raises(GoogleOAuthError):
            _run(google_oauth_service._verify_id_token(token))

    def test_wrong_issuer_rejected(self, oauth_settings, google_signing):
        token = google_signing(_google_claims(iss="https://evil.example"))
        with pytest.raises(GoogleOAuthError):
            _run(google_oauth_service._verify_id_token(token))

    def test_expired_token_rejected(self, oauth_settings, google_signing):
        token = google_signing(_google_claims(exp=datetime.now(timezone.utc) - timedelta(hours=1)))
        with pytest.raises(GoogleOAuthError):
            _run(google_oauth_service._verify_id_token(token))

    def test_missing_sub_rejected(self, oauth_settings, google_signing):
        token = google_signing(_google_claims(sub=""))
        with pytest.raises(GoogleOAuthError):
            _run(google_oauth_service._verify_id_token(token))

    def test_missing_email_rejected(self, oauth_settings, google_signing):
        token = google_signing(_google_claims(email=""))
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service._verify_id_token(token))
        assert "missing required fields" in str(exc_info.value)


# ---------------------------------------------------------------------------
# Google API transport error handling (timeouts, connectivity, bad payloads)
# ---------------------------------------------------------------------------


class TestGoogleApiErrorHandling:
    def _fake_async_client(self, monkeypatch, exc=None, response=None):
        class FakeAsyncClient:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc_details):
                return False

            async def post(self, *args, **kwargs):
                if exc is not None:
                    raise exc
                return response

            async def get(self, *args, **kwargs):
                if exc is not None:
                    raise exc
                return response

        monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    def test_exchange_code_timeout_raises_504(self, oauth_settings, monkeypatch):
        self._fake_async_client(monkeypatch, exc=httpx.TimeoutException("boom"))
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service._exchange_code("code-1", "verifier"))
        assert exc_info.value.status_code == 504

    def test_exchange_code_connection_error_raises_502(self, oauth_settings, monkeypatch):
        self._fake_async_client(monkeypatch, exc=httpx.RequestError("boom"))
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service._exchange_code("code-1", "verifier"))
        assert exc_info.value.status_code == 502

    def test_exchange_code_error_status_raises_400(self, oauth_settings, monkeypatch):
        self._fake_async_client(
            monkeypatch, response=httpx.Response(400, json={"error": "invalid_grant"})
        )
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service._exchange_code("code-1", "verifier"))
        assert exc_info.value.status_code == 400

    def test_exchange_code_non_json_response_raises_502(self, oauth_settings, monkeypatch):
        self._fake_async_client(monkeypatch, response=httpx.Response(200, text="<html>oops</html>"))
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service._exchange_code("code-1", "verifier"))
        assert exc_info.value.status_code == 502

    def test_exchange_code_missing_id_token_raises_400(self, oauth_settings, monkeypatch):
        self._fake_async_client(
            monkeypatch, response=httpx.Response(200, json={"access_token": "x"})
        )
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service._exchange_code("code-1", "verifier"))
        assert exc_info.value.status_code == 400

    def test_fetch_jwks_timeout_raises_504(self, oauth_settings, monkeypatch):
        google_oauth_service._jwks = None
        google_oauth_service._jwks_fetched_at = 0.0
        self._fake_async_client(monkeypatch, exc=httpx.TimeoutException("boom"))
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service._fetch_jwks())
        assert exc_info.value.status_code == 504

    def test_fetch_jwks_connection_error_raises_502(self, oauth_settings, monkeypatch):
        google_oauth_service._jwks = None
        google_oauth_service._jwks_fetched_at = 0.0
        self._fake_async_client(monkeypatch, exc=httpx.RequestError("boom"))
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service._fetch_jwks())
        assert exc_info.value.status_code == 502

    def test_fetch_jwks_non_json_response_raises_502(self, oauth_settings, monkeypatch):
        google_oauth_service._jwks = None
        google_oauth_service._jwks_fetched_at = 0.0
        self._fake_async_client(monkeypatch, response=httpx.Response(200, text="<html>oops</html>"))
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service._fetch_jwks())
        assert exc_info.value.status_code == 502


# ---------------------------------------------------------------------------
# Flow lifecycle / state / PKCE
# ---------------------------------------------------------------------------


class TestFlow:
    def test_authorization_url_contains_expected_params(self, oauth_settings):
        flow = _flow()
        url = google_oauth_service.authorization_url(flow)

        assert url.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
        assert "response_type=code" in url
        assert "client_id=test-client" in url
        assert "code_challenge_method=S256" in url
        assert f"state={flow['state']}" in url
        assert f"code_challenge={flow['code_challenge']}" in url

    def test_pkce_challenge_is_sha256_of_verifier(self, oauth_settings):
        import hashlib

        flow = _flow()
        expected = base64.urlsafe_b64encode(
            hashlib.sha256(flow["code_verifier"].encode()).digest()
        ).rstrip(b"=").decode()
        assert flow["code_challenge"] == expected

    def test_not_configured_raises_503(self, monkeypatch):
        monkeypatch.setattr(settings, "GOOGLE_OAUTH_CLIENT_ID", "")
        with pytest.raises(GoogleOAuthError) as exc_info:
            google_oauth_service.new_flow(PURPOSE_LOGIN)
        assert exc_info.value.status_code == 503

    def test_read_flow_missing_cookie_rejected(self):
        with pytest.raises(GoogleOAuthError) as exc_info:
            google_oauth_service.read_flow(FakeRequest(cookies={}))
        assert exc_info.value.status_code == 400

    def test_read_flow_expired_rejected(self, oauth_settings):
        flow = _flow()
        flow["exp"] = datetime.now(timezone.utc).timestamp() - 1
        request = FakeRequest(
            cookies={settings.GOOGLE_OAUTH_STATE_COOKIE_NAME: encode_payload(flow)}
        )
        with pytest.raises(GoogleOAuthError):
            google_oauth_service.read_flow(request)

    def test_state_mismatch_rejected(self, oauth_settings):
        flow = _flow()
        with pytest.raises(GoogleOAuthError) as exc_info:
            google_oauth_service.verify_state(flow, "wrong-state")
        assert exc_info.value.status_code == 400

    def test_missing_state_param_rejected(self, oauth_settings):
        flow = _flow()
        for returned_state in (None, ""):
            with pytest.raises(GoogleOAuthError) as exc_info:
                google_oauth_service.verify_state(flow, returned_state)
            assert exc_info.value.status_code == 400

    def test_authorization_url_has_scopes_redirect_uri_and_no_secret(self, oauth_settings):
        from urllib.parse import urlencode

        flow = _flow()
        url = google_oauth_service.authorization_url(flow)

        assert urlencode({"redirect_uri": settings.GOOGLE_OAUTH_REDIRECT_URI}) in url
        assert urlencode({"scope": settings.GOOGLE_OAUTH_SCOPES}) in url
        assert "prompt=select_account" in url
        assert "client_secret" not in url
        assert "GOOGLE_OAUTH_CLIENT_SECRET" not in url


# ---------------------------------------------------------------------------
# Login callback
# ---------------------------------------------------------------------------


class TestLoginCallback:
    def test_existing_oauth_account_signs_in(self, db_session, oauth_settings, mock_exchange, monkeypatch):
        user = _create_user(db_session)
        user_oauth_account_repository.create(
            db_session,
            user_id=user.id,
            provider=PROVIDER_GOOGLE,
            provider_account_id="google-sub-1",
            email=user.email,
        )
        identity = _login_identity(sub="google-sub-1", email=user.email)
        monkeypatch.setattr(google_oauth_service, "_verify_id_token", _stub_verify(identity))

        flow = _flow()
        result = _run(
            google_oauth_service.handle_login_callback(
                _request(flow, code="code-1"), db_session, flow
            )
        )

        assert result["access_token"]
        assert result["refresh_token"]
        assert user_repository.count_users(db_session) == 1

    def test_new_google_account_links_existing_email(self, db_session, oauth_settings, mock_exchange, monkeypatch):
        user = _create_user(db_session)
        identity = _login_identity(email=user.email)
        monkeypatch.setattr(google_oauth_service, "_verify_id_token", _stub_verify(identity))

        flow = _flow()
        result = _run(
            google_oauth_service.handle_login_callback(
                _request(flow, code="code-1"), db_session, flow
            )
        )

        assert result["access_token"]
        mapping = user_oauth_account_repository.get_by_provider_account(
            db_session, PROVIDER_GOOGLE, "google-sub-1"
        )
        assert mapping is not None
        assert mapping.user_id == user.id
        assert user_repository.count_users(db_session) == 1

    def test_unknown_email_auto_creates_individual(self, db_session, oauth_settings, mock_exchange, monkeypatch):
        identity = _login_identity(email="newperson@gmail.com")
        monkeypatch.setattr(google_oauth_service, "_verify_id_token", _stub_verify(identity))

        flow = _flow()
        result = _run(
            google_oauth_service.handle_login_callback(
                _request(flow, code="code-1"), db_session, flow
            )
        )

        assert result["access_token"]
        user = user_repository.get_by_email(db_session, "newperson@gmail.com")
        assert user is not None
        assert user.account_type == AccountType.INDIVIDUAL.value
        assert user.role == Role.INDIVIDUAL_USER.value
        assert user.is_email_verified is True
        assert has_configured_password(user.password_hash) is False
        mapping = user_oauth_account_repository.get_by_provider_account(
            db_session, PROVIDER_GOOGLE, "google-sub-1"
        )
        assert mapping.user_id == user.id

    def test_unknown_email_rejected_when_auto_create_disabled(self, db_session, oauth_settings, mock_exchange, monkeypatch):
        monkeypatch.setattr(settings, "GOOGLE_OAUTH_AUTO_CREATE_USER", False)
        identity = _login_identity(email="newperson@gmail.com")
        monkeypatch.setattr(google_oauth_service, "_verify_id_token", _stub_verify(identity))

        flow = _flow()
        with pytest.raises(GoogleOAuthError, match="No ECWF account"):
            _run(
                google_oauth_service.handle_login_callback(
                    _request(flow, code="code-1"), db_session, flow
                )
            )

    def test_inactive_user_rejected(self, db_session, oauth_settings, mock_exchange, monkeypatch):
        user = _create_user(db_session, status=UserStatus.INACTIVE.value)
        user_oauth_account_repository.create(
            db_session,
            user_id=user.id,
            provider=PROVIDER_GOOGLE,
            provider_account_id="google-sub-1",
            email=user.email,
        )
        identity = _login_identity(sub="google-sub-1", email=user.email)
        monkeypatch.setattr(google_oauth_service, "_verify_id_token", _stub_verify(identity))

        flow = _flow()
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(
                google_oauth_service.handle_login_callback(
                    _request(flow, code="code-1"), db_session, flow
                )
            )
        assert exc_info.value.status_code == 401

    def test_missing_code_rejected(self, db_session, oauth_settings):
        flow = _flow()
        request = FakeRequest(cookies=_cookie(flow))
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service.handle_login_callback(request, db_session, flow))
        assert exc_info.value.status_code == 400

    def test_wrong_purpose_rejected(self, db_session, oauth_settings, mock_exchange):
        flow = _flow(PURPOSE_LINK)
        with pytest.raises(GoogleOAuthError):
            _run(
                google_oauth_service.handle_login_callback(
                    _request(flow, code="code-1"), db_session, flow
                )
            )


# ---------------------------------------------------------------------------
# Link callback
# ---------------------------------------------------------------------------


class TestLinkCallback:
    def test_links_google_account(self, db_session, oauth_settings, mock_exchange, monkeypatch):
        user = _create_user(db_session)
        identity = _login_identity(sub="google-sub-9", email="different@gmail.com")
        monkeypatch.setattr(google_oauth_service, "_verify_id_token", _stub_verify(identity))

        flow = _flow(PURPOSE_LINK)
        _run(google_oauth_service.handle_link_callback(_request(flow, code="code-1"), db_session, flow, user.id))

        mapping = user_oauth_account_repository.get_by_user_and_provider(db_session, user.id, PROVIDER_GOOGLE)
        assert mapping is not None
        assert mapping.provider_account_id == "google-sub-9"

    def test_link_same_account_idempotent(self, db_session, oauth_settings, mock_exchange, monkeypatch):
        user = _create_user(db_session)
        user_oauth_account_repository.create(
            db_session,
            user_id=user.id,
            provider=PROVIDER_GOOGLE,
            provider_account_id="google-sub-9",
            email="different@gmail.com",
        )
        identity = _login_identity(sub="google-sub-9", email="different@gmail.com")
        monkeypatch.setattr(google_oauth_service, "_verify_id_token", _stub_verify(identity))

        flow = _flow(PURPOSE_LINK)
        _run(google_oauth_service.handle_link_callback(_request(flow, code="code-1"), db_session, flow, user.id))

        assert user_oauth_account_repository.get_by_user_and_provider(db_session, user.id, PROVIDER_GOOGLE) is not None

    def test_google_account_linked_elsewhere_rejected(self, db_session, oauth_settings, mock_exchange, monkeypatch):
        user = _create_user(db_session)
        other = _create_user(db_session, email="other@gmail.com")
        user_oauth_account_repository.create(
            db_session,
            user_id=other.id,
            provider=PROVIDER_GOOGLE,
            provider_account_id="google-sub-9",
            email=other.email,
        )
        identity = _login_identity(sub="google-sub-9", email="other@gmail.com")
        monkeypatch.setattr(google_oauth_service, "_verify_id_token", _stub_verify(identity))

        flow = _flow(PURPOSE_LINK)
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service.handle_link_callback(_request(flow, code="code-1"), db_session, flow, user.id))
        assert exc_info.value.status_code == 409

    def test_second_google_account_rejected(self, db_session, oauth_settings, mock_exchange, monkeypatch):
        user = _create_user(db_session)
        user_oauth_account_repository.create(
            db_session,
            user_id=user.id,
            provider=PROVIDER_GOOGLE,
            provider_account_id="already-linked",
            email=user.email,
        )
        identity = _login_identity(sub="google-sub-9", email="different@gmail.com")
        monkeypatch.setattr(google_oauth_service, "_verify_id_token", _stub_verify(identity))

        flow = _flow(PURPOSE_LINK)
        with pytest.raises(GoogleOAuthError) as exc_info:
            _run(google_oauth_service.handle_link_callback(_request(flow, code="code-1"), db_session, flow, user.id))
        assert exc_info.value.status_code == 409


# ---------------------------------------------------------------------------
# Unlink
# ---------------------------------------------------------------------------


class TestUnlink:
    def test_unlink_removes_mapping_keeps_user(self, db_session):
        user = _create_user(db_session)
        user_oauth_account_repository.create(
            db_session,
            user_id=user.id,
            provider=PROVIDER_GOOGLE,
            provider_account_id="google-sub-1",
            email=user.email,
        )

        result = google_oauth_service.unlink_account(db_session, user.id)

        assert result["message"] == "Google account unlinked"
        assert user_repository.get_by_id(db_session, user.id) is not None
        assert user_oauth_account_repository.get_by_user_and_provider(db_session, user.id, PROVIDER_GOOGLE) is None

    def test_unlink_blocked_without_configured_password(self, db_session):
        user = user_repository.create(
            db_session,
            email="oauthonly@gmail.com",
            full_name="OAuth Only",
            password_hash=placeholder_password_hash(),
            account_type="individual",
            role="individual_user",
            status="active",
            is_email_verified=True,
        )
        user_oauth_account_repository.create(
            db_session,
            user_id=user.id,
            provider=PROVIDER_GOOGLE,
            provider_account_id="google-sub-1",
            email=user.email,
        )

        with pytest.raises(GoogleOAuthError, match="Set a password"):
            google_oauth_service.unlink_account(db_session, user.id)

    def test_unlink_no_mapping_raises_404(self, db_session):
        user = _create_user(db_session)
        with pytest.raises(GoogleOAuthError) as exc_info:
            google_oauth_service.unlink_account(db_session, user.id)
        assert exc_info.value.status_code == 404


# ---------------------------------------------------------------------------
# Placeholder password helpers
# ---------------------------------------------------------------------------


class TestPlaceholderPassword:
    def test_placeholder_is_not_a_configured_password(self):
        assert has_configured_password(placeholder_password_hash()) is False

    def test_real_password_is_configured(self):
        assert has_configured_password(hash_password("Str0ng@Pass")) is True

    def test_empty_hash_is_not_configured(self):
        assert has_configured_password("") is False


def _cookie(flow):
    return {settings.GOOGLE_OAUTH_STATE_COOKIE_NAME: encode_payload(flow)}


def _request(flow, code=None, state=None):
    params = {}
    if code is not None:
        params["code"] = code
    params["state"] = flow["state"] if state is None else state
    return FakeRequest(query_params=params, cookies=_cookie(flow))

