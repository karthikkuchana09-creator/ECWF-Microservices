from fastapi import APIRouter, Depends, HTTPException, Response, Request, status
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.cookie_store import cookie_params
from app.dependencies.database import get_db
from app.dependencies.authentication import get_current_user_id
from app.schemas.auth import LoginRequest, LoginResponse
from app.schemas.mfa import (
    MFALoginRequiredResponse,
    MFAVerifyLoginRequest,
    MFAResendRequest,
    MFAResendResponse,
)
from app.schemas.token import RefreshTokenRequest, TokenResponse
from app.schemas.registration import (
    IndividualRegistrationRequest,
    OrganizationRegistrationRequest,
    RegisterRequest,
    RegistrationResponse,
)
from app.schemas.otp import VerifyOTPRequest, ResendOTPRequest
from app.schemas.password_reset import (
    PasswordResetStartRequest,
    VerifyPasswordResetOTPRequest,
    CompletePasswordResetRequest,
    PasswordResetResponse,
)
from app.schemas.common import SuccessResponse
from app.schemas.user import UserInfo
from app.services.auth_service import auth_service
from app.services.registration_service import registration_service
from app.services.password_service import password_service
from app.services.otp_service import otp_service, RetryableOTPError
from app.services.mfa_service import MFAError, mfa_service
from app.services.token_service import token_service

router = APIRouter()

ACCESS_COOKIE_MAX_AGE = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
REFRESH_COOKIE_MAX_AGE = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
OTP_COOKIE_MAX_AGE = settings.OTP_EXPIRE_MINUTES * 60
MFA_TOKEN_MAX_AGE = settings.MFA_OTP_EXPIRE_MINUTES * 60


def _set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    response.set_cookie(**cookie_params(settings.COOKIE_NAME_ACCESS_TOKEN, access_token, ACCESS_COOKIE_MAX_AGE))
    response.set_cookie(**cookie_params(settings.COOKIE_NAME_REFRESH_TOKEN, refresh_token, REFRESH_COOKIE_MAX_AGE))


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(settings.COOKIE_NAME_ACCESS_TOKEN, path=settings.COOKIE_PATH)
    response.delete_cookie(settings.COOKIE_NAME_REFRESH_TOKEN, path=settings.COOKIE_PATH)


def _set_otp_cookie(response: Response, otp_token: str) -> None:
    response.set_cookie(**cookie_params(settings.COOKIE_NAME_OTP, otp_token, OTP_COOKIE_MAX_AGE))


def _clear_otp_cookie(response: Response) -> None:
    response.delete_cookie(settings.COOKIE_NAME_OTP, path=settings.COOKIE_PATH)


def _set_mfa_token_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        **cookie_params(settings.COOKIE_NAME_MFA_TOKEN, token, MFA_TOKEN_MAX_AGE)
    )


def _clear_mfa_token_cookie(response: Response) -> None:
    response.delete_cookie(settings.COOKIE_NAME_MFA_TOKEN, path=settings.COOKIE_PATH)


def _otp_payload(request: Request) -> dict | None:
    return otp_service.decode_otp_token(request.cookies.get(settings.COOKIE_NAME_OTP))


# ---------------------------------------------------------------------------
# Authentication APIs
# ---------------------------------------------------------------------------

@router.post("/register", response_model=RegistrationResponse, openapi_extra={"security": []})
async def register(request: RegisterRequest, response: Response, db: Session = Depends(get_db)):
    try:
        result, otp_token = await registration_service.start_registration(db, request)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    _set_otp_cookie(response, otp_token)
    return result


@router.post("/verify-otp", openapi_extra={"security": []})
async def verify_otp(
    request: Request,
    body: VerifyOTPRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    flow_payload = _otp_payload(request)
    registration_token = body.registration_token or (flow_payload or {}).get("flow_token")
    if not registration_token:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Registration token is required")
    try:
        result, _ = await registration_service.verify_registration_otp(
            db, registration_token, body.otp_code, flow_payload
        )
    except RetryableOTPError as e:
        _set_otp_cookie(response, otp_service.create_otp_token(e.payload))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    _clear_otp_cookie(response)
    return result


@router.post("/resend-otp", response_model=RegistrationResponse, openapi_extra={"security": []})
async def resend_otp(
    request: Request,
    body: ResendOTPRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    flow_payload = _otp_payload(request)
    registration_token = body.registration_token or (flow_payload or {}).get("flow_token")
    if not registration_token:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Registration token is required")
    try:
        result, otp_token = await registration_service.resend_registration_otp(db, registration_token, flow_payload)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    _set_otp_cookie(response, otp_token)
    return result


@router.post("/login", response_model=LoginResponse, openapi_extra={"security": []})
def login(request: LoginRequest, response: Response, db: Session = Depends(get_db)):
    try:
        result = auth_service.login(db, request.email, request.password)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
    _set_auth_cookies(response, result.access_token, result.refresh_token)
    return result


@router.post("/logout", response_model=SuccessResponse, openapi_extra={"security": []})
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    refresh = request.cookies.get(settings.COOKIE_NAME_REFRESH_TOKEN)
    _clear_auth_cookies(response)
    _clear_otp_cookie(response)
    return auth_service.logout(db, refresh)


@router.post("/refresh-token", response_model=TokenResponse, openapi_extra={"security": []})
def refresh_token(request: Request, body: RefreshTokenRequest, response: Response, db: Session = Depends(get_db)):
    refresh = body.refresh_token
    if not refresh:
        refresh = request.cookies.get(settings.COOKIE_NAME_REFRESH_TOKEN)
    if not refresh:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token not provided")
    try:
        result = auth_service.refresh_token(db, refresh)
        _set_auth_cookies(response, result["access_token"], result["refresh_token"])
        return TokenResponse(**result)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))


# ---------------------------------------------------------------------------
# MFA Login APIs
# ---------------------------------------------------------------------------

MFA_LOGIN_OPENAPI = {"responses": {status.HTTP_401_UNAUTHORIZED: {"description": "Invalid credentials"}}}


@router.post(
    "/login-mfa",
    response_model=MFALoginRequiredResponse | LoginResponse,
    openapi_extra={"security": []},
    summary="Login (MFA-aware)",
    description="Validates credentials. If MFA is disabled, returns access/refresh tokens directly. "
    "If MFA is enabled, returns an MFA challenge instead of tokens. "
    "No tokens are issued when MFA is required.",
)
async def login_mfa(request: LoginRequest, response: Response, db: Session = Depends(get_db)):
    try:
        result = auth_service.validate_credentials(db, request.email, request.password)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))

    if not result["mfa_enabled"]:
        tokens = token_service.create_token_pair(db, result["user_id"], result["email"], result["role"])
        _set_auth_cookies(response, tokens["access_token"], tokens["refresh_token"])
        return LoginResponse(
            access_token=tokens["access_token"],
            refresh_token=tokens["refresh_token"],
            token_type="bearer",
            user=UserInfo(
                id=result["user_id"],
                email=result["email"],
                account_type=result["account_type"],
                role=result["role"],
                must_change_password=result["must_change_password"],
                mfa_enabled=False,
            ),
            must_change_password=result["must_change_password"],
        )

    try:
        mfa_result = await mfa_service.start_mfa_login(db, result["user_id"], result["email"])
    except MFAError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))

    _set_mfa_token_cookie(response, mfa_result["mfa_token"])
    return MFALoginRequiredResponse(
        mfa_required=True,
        challenge_id=mfa_result["challenge_id"],
        message="MFA verification required",
        user=UserInfo(
            id=result["user_id"],
            email=result["email"],
            account_type=result["account_type"],
            role=result["role"],
            must_change_password=result["must_change_password"],
            mfa_enabled=True,
        ),
    )


@router.post(
    "/verify-mfa",
    response_model=TokenResponse,
    openapi_extra={"security": []},
    summary="Verify MFA OTP (Login)",
    description="Verifies the MFA OTP sent during /login-mfa. "
    "On success, issues access and refresh tokens. "
    "The OTP can be provided in the request body or read from the mfa_token cookie. "
    "The MFA challenge is consumed on successful verification.",
    responses={
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid or expired OTP"},
        status.HTTP_429_TOO_MANY_REQUESTS: {"description": "Maximum verification attempts exceeded"},
    },
)
def verify_mfa(request: Request, body: MFAVerifyLoginRequest, response: Response, db: Session = Depends(get_db)):
    cookie_token = request.cookies.get(settings.COOKIE_NAME_MFA_TOKEN)
    try:
        result = mfa_service.verify_mfa_login(
            db,
            body.otp_code,
            mfa_token_body=body.mfa_token,
            mfa_token_cookie=cookie_token,
        )
    except MFAError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))

    tokens = token_service.create_token_pair(db, result["user_id"], result["email"], result["role"])
    _set_auth_cookies(response, tokens["access_token"], tokens["refresh_token"])
    _clear_mfa_token_cookie(response)

    return TokenResponse(**tokens)


@router.post(
    "/resend-mfa",
    response_model=MFAResendResponse,
    openapi_extra={"security": []},
    summary="Resend MFA OTP (Login)",
    description="Resends the MFA OTP during login. "
    "Requires an active MFA challenge. Applies cooldown and maximum resend restrictions. "
    "Generates a new OTP and invalidates the previous challenge. "
    "Does not issue authenticated JWT tokens.",
    responses={
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid or expired MFA token"},
        status.HTTP_429_TOO_MANY_REQUESTS: {"description": "Resend rate-limited"},
    },
)
async def resend_mfa(request: Request, body: MFAResendRequest, response: Response, db: Session = Depends(get_db)):
    cookie_token = request.cookies.get(settings.COOKIE_NAME_MFA_TOKEN)
    try:
        result = await mfa_service.resend_mfa_login(
            db,
            mfa_token_body=body.mfa_token,
            mfa_token_cookie=cookie_token,
        )
    except MFAError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))

    _set_mfa_token_cookie(response, result["mfa_token"])
    return MFAResendResponse(
        message="MFA OTP resent to your registered email",
        challenge_id=result["challenge_id"],
    )


# ---------------------------------------------------------------------------
# Password Management APIs
# ---------------------------------------------------------------------------

@router.post("/forgot-password", response_model=PasswordResetResponse, openapi_extra={"security": []})
async def forgot_password(request: PasswordResetStartRequest, response: Response, db: Session = Depends(get_db)):
    try:
        result, otp_token = await password_service.start_password_reset(db, request.email)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    if otp_token:
        _set_otp_cookie(response, otp_token)
    return result


@router.post("/verify-forgot-otp", openapi_extra={"security": []})
def verify_forgot_otp(
    request: Request,
    body: VerifyPasswordResetOTPRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    flow_payload = _otp_payload(request)
    reset_token = body.reset_token or (flow_payload or {}).get("flow_token")
    if not reset_token:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reset token is required")
    try:
        result, otp_token = password_service.verify_password_reset_otp(
            db, reset_token, body.otp_code, flow_payload
        )
    except RetryableOTPError as e:
        _set_otp_cookie(response, otp_service.create_otp_token(e.payload))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    _set_otp_cookie(response, otp_token)
    return result


@router.post("/reset-password", response_model=SuccessResponse, openapi_extra={"security": []})
def reset_password(
    request: Request,
    body: CompletePasswordResetRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    flow_payload = _otp_payload(request)
    verified_reset_token = body.verified_reset_token or (flow_payload or {}).get("flow_token")
    if not verified_reset_token:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reset token is required")
    try:
        result, _ = password_service.complete_password_reset(
            db, verified_reset_token, body.new_password, body.confirm_new_password, flow_payload
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    _clear_otp_cookie(response)
    return result


@router.get("/me", response_model=UserInfo)
def get_me(user_id: int = Depends(get_current_user_id), db: Session = Depends(get_db)):
    try:
        return auth_service.get_current_user(db, user_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


# ---------------------------------------------------------------------------
# Deprecated aliases (kept for backward compatibility)
# ---------------------------------------------------------------------------

@router.post("/registrations/individual", response_model=RegistrationResponse, deprecated=True, openapi_extra={"security": []})
async def register_individual(
    request: IndividualRegistrationRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    try:
        result, otp_token = await registration_service.start_individual_registration(db, request)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    _set_otp_cookie(response, otp_token)
    return result


@router.post("/registrations/organization", response_model=RegistrationResponse, deprecated=True, openapi_extra={"security": []})
async def register_organization(
    request: OrganizationRegistrationRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    try:
        result, otp_token = await registration_service.start_organization_registration(db, request)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    _set_otp_cookie(response, otp_token)
    return result


@router.post("/registrations/verify-otp", deprecated=True, openapi_extra={"security": []})
async def verify_registration_otp(
    request: Request,
    body: VerifyOTPRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    return await verify_otp(request, body, response, db)


@router.post("/registrations/resend-otp", response_model=RegistrationResponse, deprecated=True, openapi_extra={"security": []})
async def resend_registration_otp(
    request: Request,
    body: ResendOTPRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    return await resend_otp(request, body, response, db)


@router.post("/refresh", response_model=TokenResponse, deprecated=True, openapi_extra={"security": []})
def refresh_token_alias(request: Request, body: RefreshTokenRequest, response: Response, db: Session = Depends(get_db)):
    return refresh_token(request, body, response, db)


@router.post("/password-resets", response_model=PasswordResetResponse, deprecated=True, openapi_extra={"security": []})
async def start_password_reset(request: PasswordResetStartRequest, response: Response, db: Session = Depends(get_db)):
    return await forgot_password(request, response, db)


@router.post("/password-resets/verify-otp", deprecated=True, openapi_extra={"security": []})
def verify_password_reset_otp(
    request: Request,
    body: VerifyPasswordResetOTPRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    return verify_forgot_otp(request, body, response, db)


@router.post("/password-resets/complete", response_model=SuccessResponse, deprecated=True, openapi_extra={"security": []})
def complete_password_reset(
    request: Request,
    body: CompletePasswordResetRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    return reset_password(request, body, response, db)
