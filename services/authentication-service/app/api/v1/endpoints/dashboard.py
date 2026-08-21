from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.enums import AccountType
from app.dependencies.database import get_db
from app.dependencies.roles import require_account_type
from app.schemas.dashboard import IndividualDashboardResponse, OrganizationDashboardResponse
from app.services.dashboard_service import dashboard_service

router = APIRouter()


@router.get(
    "/individual",
    response_model=IndividualDashboardResponse,
    summary="Get Individual Dashboard",
    description="Returns a lightweight dashboard summary for the authenticated individual user. "
    "The user is resolved from the access token; clients cannot request another user's dashboard.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Account is not an individual account"},
        status.HTTP_404_NOT_FOUND: {"description": "User not found"},
    },
)
def get_individual_dashboard(
    user_id: int = Depends(require_account_type(AccountType.INDIVIDUAL)),
    db: Session = Depends(get_db),
):
    try:
        return dashboard_service.get_individual_dashboard(db, user_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.get(
    "/organization",
    response_model=OrganizationDashboardResponse,
    summary="Get Organization Dashboard",
    description="Returns an organization-level summary for the authenticated organization user. "
    "The organization and tenant are resolved from the authenticated user; a tenant_id supplied "
    "by the client is ignored. Individual accounts are rejected.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Account is not an organization account"},
        status.HTTP_404_NOT_FOUND: {"description": "User or organization not found"},
    },
)
async def get_organization_dashboard(
    user_id: int = Depends(require_account_type(AccountType.ORGANIZATION)),
    db: Session = Depends(get_db),
):
    try:
        return await dashboard_service.get_organization_dashboard(db, user_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
