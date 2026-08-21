from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.cookie_store import cookie_params
from app.dependencies.authentication import get_current_user_id
from app.dependencies.database import get_db
from app.schemas.mfa import (
    MFADisableResponse,
    MFAEnableResponse,
    MFAStatusResponse,
    MFAVerifyDisableRequest,
    MFAVerifyDisableResponse,
    MFAVerifySetupRequest,
    MFAVerifySetupResponse,
)
from app.services.mfa_service import MFAError, mfa_service

router = APIRouter()

MFA_TOKEN_MAX_AGE = settings.MFA_OTP_EXPIRE_MINUTES * 60


def _set_mfa_token_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        **cookie_params(settings.COOKIE_NAME_MFA_TOKEN, token, MFA_TOKEN_MAX_AGE)
    )


def _clear_mfa_token_cookie(response: Response) -> None:
    response.delete_cookie(settings.COOKIE_NAME_MFA_TOKEN, path=settings.COOKIE_PATH)


@router.get(
    "/mfa/status",
    response_model=MFAStatusResponse,
    summary="Get MFA Status",
    description="Returns whether MFA is enabled for the authenticated user's account.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
    },
)
def get_mfa_status(
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    enabled = mfa_service.is_mfa_enabled(db, user_id)
    return MFAStatusResponse(mfa_enabled=enabled)


@router.post(
    "/mfa/enable",
    response_model=MFAEnableResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Enable MFA (Step 1: Send Setup OTP)",
    description="Initiates MFA setup for the authenticated user. "
    "Sends a one-time verification code to the user's registered email. "
    "The OTP must be verified via /mfa/verify-enable before MFA becomes active. "
    "MFA is NOT enabled until the OTP is verified successfully.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_400_BAD_REQUEST: {"description": "MFA is already enabled"},
        status.HTTP_502_BAD_GATEWAY: {"description": "Notification Service failed to send OTP"},
    },
)
async def enable_mfa(
    request: Request,
    response: Response,
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    try:
        result = await mfa_service.start_enable_mfa(db, user_id)
    except MFAError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    _set_mfa_token_cookie(response, result["mfa_setup_token"])
    return MFAEnableResponse(
        message="MFA setup OTP sent to your registered email",
        mfa_setup_token=result["mfa_setup_token"],
        challenge_id=result["challenge_id"],
    )


@router.post(
    "/mfa/verify-enable",
    response_model=MFAVerifySetupResponse,
    summary="Enable MFA (Step 2: Verify Setup OTP)",
    description="Completes MFA setup by verifying the OTP sent during /mfa/enable. "
    "On success, MFA is activated for the authenticated user's account. "
    "The OTP can be provided in the request body or read from the mfa_token cookie.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid or expired OTP"},
        status.HTTP_403_FORBIDDEN: {"description": "Token does not belong to this user"},
        status.HTTP_429_TOO_MANY_REQUESTS: {"description": "Maximum verification attempts exceeded"},
    },
)
def verify_enable_mfa(
    request: Request,
    body: MFAVerifySetupRequest,
    response: Response,
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    cookie_token = request.cookies.get(settings.COOKIE_NAME_MFA_TOKEN)
    try:
        result = mfa_service.complete_enable_mfa(
            db, user_id, body.otp_code,
            mfa_setup_token=body.mfa_setup_token,
            mfa_token_cookie=cookie_token,
        )
    except MFAError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    _clear_mfa_token_cookie(response)
    return MFAVerifySetupResponse(**result)


@router.post(
    "/mfa/disable",
    response_model=MFADisableResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Disable MFA (Step 1: Send Disable OTP)",
    description="Initiates MFA disable for the authenticated user. "
    "Sends a one-time verification code to the user's registered email. "
    "The OTP must be verified via /mfa/verify-disable before MFA is deactivated. "
    "MFA is NOT disabled until the OTP is verified successfully.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_400_BAD_REQUEST: {"description": "MFA is not enabled"},
        status.HTTP_502_BAD_GATEWAY: {"description": "Notification Service failed to send OTP"},
    },
)
async def disable_mfa(
    request: Request,
    response: Response,
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    try:
        result = await mfa_service.start_disable_mfa(db, user_id)
    except MFAError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    _set_mfa_token_cookie(response, result["mfa_disable_token"])
    return MFADisableResponse(
        message="MFA disable OTP sent to your registered email",
        mfa_disable_token=result["mfa_disable_token"],
        challenge_id=result["challenge_id"],
    )


@router.post(
    "/mfa/verify-disable",
    response_model=MFAVerifyDisableResponse,
    summary="Disable MFA (Step 2: Verify Disable OTP)",
    description="Completes MFA disable by verifying the OTP sent during /mfa/disable. "
    "On success, MFA is deactivated for the authenticated user's account. "
    "The OTP can be provided in the request body or read from the mfa_token cookie.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid or expired OTP"},
        status.HTTP_403_FORBIDDEN: {"description": "Token does not belong to this user"},
        status.HTTP_429_TOO_MANY_REQUESTS: {"description": "Maximum verification attempts exceeded"},
    },
)
def verify_disable_mfa(
    request: Request,
    body: MFAVerifyDisableRequest,
    response: Response,
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    cookie_token = request.cookies.get(settings.COOKIE_NAME_MFA_TOKEN)
    try:
        result = mfa_service.complete_disable_mfa(
            db, user_id, body.otp_code,
            mfa_disable_token=body.mfa_disable_token,
            mfa_token_cookie=cookie_token,
        )
    except MFAError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    _clear_mfa_token_cookie(response)
    return MFAVerifyDisableResponse(**result)
