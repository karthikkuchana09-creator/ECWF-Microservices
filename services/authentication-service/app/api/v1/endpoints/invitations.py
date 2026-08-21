from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.dependencies.database import get_db
from app.schemas.invitation import (
    AcceptInvitationRequest,
    AcceptInvitationResponse,
    RejectInvitationResponse,
)
from app.services.invitation_service import InvitationRedeemError, invitation_service

router = APIRouter()


@router.post(
    "/{token}/accept",
    response_model=AcceptInvitationResponse,
    summary="Accept Organization Invitation",
    description="Public endpoint that completes onboarding for an invited user using the "
    "one-time invitation token from the invitation email. "
    "The token is a secret belonging to that invitation; the backend resolves the "
    "tenant and organization itself. Acceptance automatically provisions the "
    "organization account (generates the organization login email and a temporary "
    "password), creates the membership and sends the account credentials to the "
    "invitee's personal email. The endpoint is idempotent on replay.",
    responses={
        status.HTTP_404_NOT_FOUND: {"description": "Invitation not found"},
        status.HTTP_400_BAD_REQUEST: {
            "description": "Invitation expired, cancelled, already rejected/used, or the "
            "organization cannot be resolved"
        },
        status.HTTP_502_BAD_GATEWAY: {
            "description": "Notification or Tenant Service failed during provisioning"
        },
    },
    openapi_extra={"security": []},
)
async def accept_invitation(
    token: str,
    request: AcceptInvitationRequest,
    db: Session = Depends(get_db),
):
    try:
        return await invitation_service.accept_invitation(db, token, request)
    except InvitationRedeemError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))


@router.post(
    "/{token}/reject",
    response_model=RejectInvitationResponse,
    summary="Reject Organization Invitation",
    description="Public endpoint that declines an invitation using the one-time invitation "
    "token. Only the invitation status is updated (status=rejected, rejected_at set); "
    "no user account, organization login or membership is created. "
    "A rejected invitation cannot subsequently be accepted with the same token.",
    responses={
        status.HTTP_404_NOT_FOUND: {"description": "Invitation not found"},
        status.HTTP_400_BAD_REQUEST: {
            "description": "Invitation expired, cancelled, already rejected, or already used"
        },
    },
    openapi_extra={"security": []},
)
def reject_invitation(
    token: str,
    db: Session = Depends(get_db),
):
    try:
        return invitation_service.reject_invitation(db, token)
    except InvitationRedeemError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
