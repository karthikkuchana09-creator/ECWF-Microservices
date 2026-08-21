from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.dependencies.database import get_db
from app.dependencies.internal_auth import verify_internal_api_key
from app.services.organization.organization_service import OrganizationService
from app.services.membership.membership_service import MembershipService
from app.schemas.internal import (
    OnboardingRequest,
    OnboardingResponse,
    DomainCheckResponse,
)
from app.schemas.membership.membership import (
    MembershipCreateRequest,
    MembershipResponse,
)

router = APIRouter(dependencies=[Depends(verify_internal_api_key)])


@router.get(
    "/organizations/domain/{domain}",
    response_model=DomainCheckResponse,
    status_code=status.HTTP_200_OK,
)
def check_domain_availability(
    domain: str,
    db: Session = Depends(get_db),
):
    service = OrganizationService(db)
    available = service.check_domain(domain)
    return DomainCheckResponse(available=available, domain=domain)


@router.post(
    "/organizations/onboarding",
    response_model=OnboardingResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_onboarding(
    request: OnboardingRequest,
    db: Session = Depends(get_db),
):
    service = OrganizationService(db)
    result = service.create_onboarding(
        name=request.organization_name,
        organization_type=request.organization_type,
        primary_domain=request.primary_domain,
        industry=request.industry,
        timezone=request.timezone or "UTC",
        currency=request.currency or "USD",
        created_by_user_id=request.created_by_user_id,
    )
    return OnboardingResponse(**result)


@router.post(
    "/organizations/{organization_id}/activate",
    response_model=OnboardingResponse,
    status_code=status.HTTP_200_OK,
)
def activate_organization(
    organization_id: int,
    db: Session = Depends(get_db),
):
    service = OrganizationService(db)
    result = service.activate_organization(organization_id)
    return OnboardingResponse(**result)


@router.post(
    "/organizations/{organization_id}/cancel",
    response_model=OnboardingResponse,
    status_code=status.HTTP_200_OK,
)
def cancel_organization(
    organization_id: int,
    db: Session = Depends(get_db),
):
    service = OrganizationService(db)
    result = service.cancel_organization(organization_id)
    return OnboardingResponse(**result)


@router.post(
    "/memberships",
    response_model=MembershipResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_membership(
    request: MembershipCreateRequest,
    db: Session = Depends(get_db),
):
    service = MembershipService(db)
    try:
        return service.create(request)
    except HTTPException:
        raise
