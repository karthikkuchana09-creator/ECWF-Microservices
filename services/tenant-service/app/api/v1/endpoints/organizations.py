from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session
from app.dependencies.database import get_db
from app.services.organization.organization_service import OrganizationService
from app.schemas.organization.organization import OrganizationUpdate, OrganizationResponse

router = APIRouter()


@router.get("/{organization_id}", response_model=OrganizationResponse)
def get_organization(
    organization_id: int,
    db: Session = Depends(get_db),
):
    service = OrganizationService(db)
    return service.get_organization(organization_id)


@router.patch("/{organization_id}", response_model=OrganizationResponse)
def update_organization(
    organization_id: int,
    data: OrganizationUpdate,
    db: Session = Depends(get_db),
):
    service = OrganizationService(db)
    return service.update_organization(organization_id, data)
