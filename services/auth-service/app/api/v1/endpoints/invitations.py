from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.dependencies.database import get_db
from app.schemas.invitation import AcceptInvitationRequest, AcceptInvitationResponse
from app.services.invitation_service import InvitationRedeemError, invitation_service

router = APIRouter()


@router.post(
    "/{token}/accept",
    response_model=AcceptInvitationResponse,
    summary="Accept Organization Invitation",
    description="Public endpoint that completes onboarding for an invited user using the "
    "one-time invitation token from the invitation email. "
    "The invitation is bound to a single tenant and organization; the tenant is never "
    "supplied by the client. The endpoint is idempotent for users already belonging to "
    "the invited tenant. New users must supply a full name and a password.",
    responses={
        status.HTTP_404_NOT_FOUND: {"description": "Invitation not found"},
        status.HTTP_400_BAD_REQUEST: {
            "description": "Invitation expired, cancelled, already used, or invalid onboarding details"
        },
        status.HTTP_409_CONFLICT: {
            "description": "The email is already registered to another organization"
        },
    },
    openapi_extra={"security": []},
)
def accept_invitation(
    token: str,
    request: AcceptInvitationRequest,
    db: Session = Depends(get_db),
):
    try:
        return invitation_service.accept_invitation(db, token, request)
    except InvitationRedeemError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
