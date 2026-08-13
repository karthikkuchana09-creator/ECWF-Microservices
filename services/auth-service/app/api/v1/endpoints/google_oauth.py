from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.api.v1.endpoints.auth import ACCESS_COOKIE_MAX_AGE, REFRESH_COOKIE_MAX_AGE
from app.core.config import settings
from app.core.cookie_store import cookie_params
from app.dependencies.authentication import get_current_user_id
from app.dependencies.database import get_db
from app.schemas.oauth import GoogleLinkInitiateResponse, GoogleUnlinkResponse
from app.services.google_oauth_service import (
    PURPOSE_LINK,
    PURPOSE_LOGIN,
    GoogleOAuthError,
    google_oauth_service,
)

router = APIRouter()


def _set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    response.set_cookie(
        **cookie_params(settings.COOKIE_NAME_ACCESS_TOKEN, access_token, ACCESS_COOKIE_MAX_AGE)
    )
    response.set_cookie(
        **cookie_params(settings.COOKIE_NAME_REFRESH_TOKEN, refresh_token, REFRESH_COOKIE_MAX_AGE)
    )


def _frontend_redirect(params: dict | None = None) -> RedirectResponse:
    url = settings.FRONTEND_URL
    if params:
        query = "&".join(f"{k}={quote(str(v))}" for k, v in params.items())
        url = f"{url}?{query}"
    return RedirectResponse(url, status_code=status.HTTP_302_FOUND)


def _current_user_id_or_none(request: Request, db: Session) -> int | None:
    try:
        return get_current_user_id(request, None, db)
    except HTTPException:
        return None


@router.get(
    "/login",
    summary="Continue with Google",
    description="Initiates the Google OAuth authorization-code flow with state and PKCE. "
    "Redirects the browser to Google; the callback completes the sign-in.",
    openapi_extra={"security": []},
)
def google_login():
    try:
        flow = google_oauth_service.new_flow(PURPOSE_LOGIN)
        url = google_oauth_service.authorization_url(flow)
    except GoogleOAuthError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    response = RedirectResponse(url, status_code=status.HTTP_302_FOUND)
    google_oauth_service.set_state_cookie(response, flow)
    return response


@router.get(
    "/callback",
    summary="Google OAuth Callback",
    description="Handles the Google redirect. For a login flow it signs the user in "
    "(auto-creating an individual account when allowed), issues the standard ECWF token "
    "pair in HTTP-only cookies, and redirects to the frontend. For a link flow it binds "
    "the Google identity to the authenticated user.",
    openapi_extra={"security": []},
)
async def google_callback(request: Request, db: Session = Depends(get_db)):
    try:
        flow = google_oauth_service.read_flow(request)
        if flow["purpose"] == PURPOSE_LINK:
            user_id = _current_user_id_or_none(request, db)
            if user_id is None:
                raise GoogleOAuthError(
                    status.HTTP_401_UNAUTHORIZED,
                    "Authentication required to link a Google account",
                )
            await google_oauth_service.handle_link_callback(request, db, flow, user_id)
            response = _frontend_redirect({"oauth_linked": "true"})
            google_oauth_service.clear_state_cookie(response)
            return response

        tokens = await google_oauth_service.handle_login_callback(request, db, flow)
    except GoogleOAuthError as e:
        response = _frontend_redirect({"error": str(e)})
        google_oauth_service.clear_state_cookie(response)
        return response

    response = _frontend_redirect()
    google_oauth_service.clear_state_cookie(response)
    _set_auth_cookies(response, tokens["access_token"], tokens["refresh_token"])
    return response


@router.post(
    "/link",
    response_model=GoogleLinkInitiateResponse,
    summary="Initiate Google Account Linking",
    description="Authenticated users can connect a Google account to their ECWF login. "
    "Returns the Google authorization URL for a popup; the callback (link flow) "
    "completes the binding.",
)
def google_link(response: Response, user_id: int = Depends(get_current_user_id)):
    try:
        flow = google_oauth_service.new_flow(PURPOSE_LINK)
        url = google_oauth_service.authorization_url(flow)
    except GoogleOAuthError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    google_oauth_service.set_state_cookie(response, flow)
    return GoogleLinkInitiateResponse(authorization_url=url)


@router.delete(
    "/unlink",
    response_model=GoogleUnlinkResponse,
    summary="Unlink Google Account",
    description="Removes the Google identity mapping from the authenticated user. "
    "Requires the user to have a password configured; OAuth-only accounts must set a "
    "password first. Never deletes the ECWF user or their data.",
)
def google_unlink(user_id: int = Depends(get_current_user_id), db: Session = Depends(get_db)):
    try:
        return google_oauth_service.unlink_account(db, user_id)
    except GoogleOAuthError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
