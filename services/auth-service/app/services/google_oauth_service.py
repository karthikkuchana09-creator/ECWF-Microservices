import base64
import hashlib
import secrets
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx
from jose import jwt as jose_jwt
from jose.exceptions import JWTError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.cookie_store import cookie_params, decode_payload, encode_payload
from app.core.enums import AccountType, Role, UserStatus
from app.core.internal_http import http_timeout
from app.core.security import hash_password, pwd_context
from app.core.validators import normalize_email
from app.repositories.user_repository import user_repository
from app.repositories.user_oauth_account_repository import (
    PROVIDER_GOOGLE,
    user_oauth_account_repository,
)
from app.services.token_service import token_service

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_ISSUER = "https://accounts.google.com"

PURPOSE_LOGIN = "login"
PURPOSE_LINK = "link"


class GoogleOAuthError(ValueError):
    """Raised for any Google OAuth failure; carries the HTTP status."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


def _placeholder_secret() -> str:
    """Unpredictable sentinel used as the plaintext for OAuth-only users' password hash.

    Detecting this sentinel against the stored hash tells us whether the user has a
    real password configured, without any schema change or change to password auth.
    """
    return hashlib.sha256(f"ecwf-oauth-placeholder:{settings.JWT_SECRET_KEY}".encode()).hexdigest()


def placeholder_password_hash() -> str:
    return hash_password(_placeholder_secret())


def has_configured_password(password_hash: str) -> bool:
    if not password_hash:
        return False
    return not pwd_context.verify(_placeholder_secret(), password_hash)


def _base64url_sha256(value: str) -> str:
    digest = hashlib.sha256(value.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


class GoogleOAuthService:
    def __init__(self):
        self._jwks = None
        self._jwks_fetched_at = 0.0

    def _check_configured(self) -> None:
        missing = []
        if not settings.GOOGLE_OAUTH_CLIENT_ID:
            missing.append("GOOGLE_OAUTH_CLIENT_ID")
        if not settings.GOOGLE_OAUTH_CLIENT_SECRET:
            missing.append("GOOGLE_OAUTH_CLIENT_SECRET")
        if not settings.GOOGLE_OAUTH_REDIRECT_URI:
            missing.append("GOOGLE_OAUTH_REDIRECT_URI")
        if missing:
            raise GoogleOAuthError(503, "Google OAuth is not configured")

    def new_flow(self, purpose: str) -> dict:
        self._check_configured()
        state = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(48)
        return {
            "purpose": purpose,
            "state": state,
            "code_verifier": code_verifier,
            "code_challenge": _base64url_sha256(code_verifier),
            "exp": (
                datetime.now(timezone.utc)
                + timedelta(seconds=settings.GOOGLE_OAUTH_STATE_MAX_AGE_SECONDS)
            ).timestamp(),
        }

    def set_state_cookie(self, response, flow: dict) -> None:
        response.set_cookie(
            **cookie_params(
                settings.GOOGLE_OAUTH_STATE_COOKIE_NAME,
                encode_payload(flow),
                settings.GOOGLE_OAUTH_STATE_MAX_AGE_SECONDS,
            )
        )

    def clear_state_cookie(self, response) -> None:
        response.delete_cookie(
            settings.GOOGLE_OAUTH_STATE_COOKIE_NAME, path=settings.COOKIE_PATH
        )

    def authorization_url(self, flow: dict) -> str:
        self._check_configured()
        params = {
            "response_type": "code",
            "client_id": settings.GOOGLE_OAUTH_CLIENT_ID,
            "redirect_uri": settings.GOOGLE_OAUTH_REDIRECT_URI,
            "scope": settings.GOOGLE_OAUTH_SCOPES,
            "state": flow["state"],
            "code_challenge": flow["code_challenge"],
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        return f"{GOOGLE_AUTH_URL}?{urlencode(params)}"

    def read_flow(self, request) -> dict:
        raw = request.cookies.get(settings.GOOGLE_OAUTH_STATE_COOKIE_NAME)
        flow = decode_payload(raw)
        if not flow:
            raise GoogleOAuthError(400, "OAuth session expired or invalid")
        if not flow.get("exp") or flow["exp"] < time.time():
            raise GoogleOAuthError(400, "OAuth session expired or invalid")
        if not flow.get("state") or not flow.get("code_verifier"):
            raise GoogleOAuthError(400, "OAuth session expired or invalid")
        return flow

    def verify_state(self, flow: dict, returned_state: str) -> None:
        if not returned_state or not secrets.compare_digest(flow["state"], returned_state):
            raise GoogleOAuthError(400, "OAuth state mismatch")

    async def _exchange_code(self, code: str, code_verifier: str) -> str:
        data = {
            "code": code,
            "client_id": settings.GOOGLE_OAUTH_CLIENT_ID,
            "client_secret": settings.GOOGLE_OAUTH_CLIENT_SECRET,
            "redirect_uri": settings.GOOGLE_OAUTH_REDIRECT_URI,
            "grant_type": "authorization_code",
            "code_verifier": code_verifier,
        }
        try:
            async with httpx.AsyncClient(timeout=http_timeout()) as client:
                response = await client.post(GOOGLE_TOKEN_URL, data=data)
        except httpx.TimeoutException as exc:
            raise GoogleOAuthError(504, "Google sign-in timed out") from exc
        except httpx.RequestError as exc:
            raise GoogleOAuthError(502, "Unable to reach the Google sign-in service") from exc
        if response.status_code != 200:
            raise GoogleOAuthError(400, "Unable to complete Google sign-in")
        try:
            id_token = response.json().get("id_token")
        except ValueError:
            raise GoogleOAuthError(502, "Google sign-in returned an invalid response")
        if not id_token:
            raise GoogleOAuthError(400, "Google did not return a valid identity")
        return id_token

    async def _fetch_jwks(self) -> dict:
        now = time.time()
        if self._jwks is None or now - self._jwks_fetched_at > 3600:
            try:
                async with httpx.AsyncClient(timeout=http_timeout()) as client:
                    response = await client.get(GOOGLE_JWKS_URL)
            except httpx.TimeoutException as exc:
                raise GoogleOAuthError(504, "Google identity check timed out") from exc
            except httpx.RequestError as exc:
                raise GoogleOAuthError(502, "Unable to reach the Google identity service") from exc
            if response.status_code != 200:
                raise GoogleOAuthError(502, "Unable to verify Google identity")
            try:
                self._jwks = response.json()
            except ValueError:
                raise GoogleOAuthError(502, "Google identity service returned an invalid response")
            self._jwks_fetched_at = now
        return self._jwks

    async def _verify_id_token(self, id_token: str) -> dict:
        try:
            jwks = await self._fetch_jwks()
            payload = jose_jwt.decode(
                id_token,
                jwks,
                algorithms=["RS256"],
                audience=settings.GOOGLE_OAUTH_CLIENT_ID,
                issuer=GOOGLE_ISSUER,
                options={"verify_at_hash": False},
            )
        except JWTError:
            raise GoogleOAuthError(400, "Invalid Google identity")
        if not payload.get("email_verified"):
            raise GoogleOAuthError(400, "Google email is not verified")
        sub = payload.get("sub")
        email = payload.get("email")
        if not sub or not email:
            raise GoogleOAuthError(400, "Google identity is missing required fields")
        return {
            "sub": sub,
            "email": normalize_email(email),
            "full_name": (payload.get("name") or "").strip() or None,
        }

    def _require_active_user(self, user):
        if not user:
            raise GoogleOAuthError(404, "User not found")
        if user.status == UserStatus.LOCKED.value:
            raise GoogleOAuthError(401, "Account is locked")
        if user.status != UserStatus.ACTIVE.value:
            raise GoogleOAuthError(401, "Account is inactive")
        return user

    def _create_mapping(self, db: Session, user_id: int, sub: str, email: str):
        existing = user_oauth_account_repository.get_by_provider_account(
            db, PROVIDER_GOOGLE, sub
        )
        if existing:
            if existing.user_id != user_id:
                raise GoogleOAuthError(
                    409, "This Google account is already linked to another ECWF user"
                )
            return existing
        return user_oauth_account_repository.create(
            db,
            user_id=user_id,
            provider=PROVIDER_GOOGLE,
            provider_account_id=sub,
            email=email,
        )

    def _create_oauth_user(self, db: Session, identity: dict):
        full_name = identity["full_name"] or identity["email"].split("@")[0]
        return user_repository.create(
            db,
            email=identity["email"],
            full_name=full_name,
            password_hash=placeholder_password_hash(),
            account_type=AccountType.INDIVIDUAL.value,
            role=Role.INDIVIDUAL_USER.value,
            status="active",
            is_email_verified=True,
        )

    def _issue_tokens(self, db: Session, user) -> dict:
        tokens = token_service.create_token_pair(db, user.id, user.email, user.role)
        return {"access_token": tokens["access_token"], "refresh_token": tokens["refresh_token"]}

    async def handle_login_callback(self, request, db: Session, flow: dict) -> dict:
        self._check_configured()
        if flow["purpose"] != PURPOSE_LOGIN:
            raise GoogleOAuthError(400, "Invalid OAuth flow")
        self.verify_state(flow, request.query_params.get("state"))
        code = request.query_params.get("code")
        if not code:
            raise GoogleOAuthError(400, "Authorization code missing")

        id_token = await self._exchange_code(code, flow["code_verifier"])
        identity = await self._verify_id_token(id_token)

        account = user_oauth_account_repository.get_by_provider_account(
            db, PROVIDER_GOOGLE, identity["sub"]
        )
        if account:
            user = self._require_active_user(user_repository.get_by_id(db, account.user_id))
            return self._issue_tokens(db, user)

        user = user_repository.get_by_email(db, identity["email"])
        if user:
            self._require_active_user(user)
            self._create_mapping(db, user.id, identity["sub"], identity["email"])
            return self._issue_tokens(db, user)

        if not settings.GOOGLE_OAUTH_AUTO_CREATE_USER:
            raise GoogleOAuthError(400, "No ECWF account is associated with this Google account")

        user = self._create_oauth_user(db, identity)
        self._create_mapping(db, user.id, identity["sub"], identity["email"])
        return self._issue_tokens(db, user)

    async def handle_link_callback(self, request, db: Session, flow: dict, user_id: int) -> None:
        self._check_configured()
        if flow["purpose"] != PURPOSE_LINK:
            raise GoogleOAuthError(400, "Invalid OAuth flow")
        self.verify_state(flow, request.query_params.get("state"))
        code = request.query_params.get("code")
        if not code:
            raise GoogleOAuthError(400, "Authorization code missing")

        id_token = await self._exchange_code(code, flow["code_verifier"])
        identity = await self._verify_id_token(id_token)

        account = user_oauth_account_repository.get_by_provider_account(
            db, PROVIDER_GOOGLE, identity["sub"]
        )
        if account:
            if account.user_id != user_id:
                raise GoogleOAuthError(
                    409, "This Google account is already linked to another ECWF user"
                )
            return

        existing = user_oauth_account_repository.get_by_user_and_provider(
            db, user_id, PROVIDER_GOOGLE
        )
        if existing:
            raise GoogleOAuthError(409, "A Google account is already linked to this user")

        user_oauth_account_repository.create(
            db,
            user_id=user_id,
            provider=PROVIDER_GOOGLE,
            provider_account_id=identity["sub"],
            email=identity["email"],
        )

    def unlink_account(self, db: Session, user_id: int) -> dict:
        user = user_repository.get_by_id(db, user_id)
        if not user:
            raise GoogleOAuthError(404, "User not found")
        account = user_oauth_account_repository.get_by_user_and_provider(
            db, user_id, PROVIDER_GOOGLE
        )
        if not account:
            raise GoogleOAuthError(404, "No linked Google account")
        if not has_configured_password(user.password_hash):
            raise GoogleOAuthError(
                400, "Set a password before unlinking your Google account"
            )
        user_oauth_account_repository.delete(db, account)
        return {"message": "Google account unlinked"}


google_oauth_service = GoogleOAuthService()
