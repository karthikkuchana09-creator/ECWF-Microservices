from sqlalchemy.orm import Session
from fastapi import HTTPException, status
from app.models.organization.organization import Organization
from app.models.tenant.tenant import Tenant
from app.repositories.organization.organization_repository import OrganizationRepository
from app.repositories.tenant.tenant_repository import TenantRepository
from app.schemas.organization.organization import OrganizationCreate, OrganizationUpdate


class OrganizationService:
    def __init__(self, db: Session):
        self.db = db
        self.org_repo = OrganizationRepository(db)
        self.tenant_repo = TenantRepository(db)

    def get_organization(self, organization_id: int) -> Organization:
        org = self.org_repo.get_by_id(organization_id)
        if not org:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Organization with id {organization_id} not found",
            )
        return org

    def update_organization(
        self, organization_id: int, data: OrganizationUpdate
    ) -> Organization:
        org = self.get_organization(organization_id)
        update_data = data.model_dump(exclude_unset=True)

        if "primary_domain" in update_data:
            existing = self.org_repo.get_by_domain(update_data["primary_domain"])
            if existing and existing.id != organization_id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Domain '{update_data['primary_domain']}' is already taken",
                )

        for field, value in update_data.items():
            setattr(org, field, value)

        return self.org_repo.update(org)

    def check_domain(self, domain: str) -> bool:
        existing = self.org_repo.get_by_domain(domain)
        return existing is None

    def create_onboarding(
        self,
        name: str,
        organization_type: str,
        primary_domain: str,
        industry: str | None = None,
        timezone: str = "UTC",
        currency: str = "USD",
        created_by_user_id: int | None = None,
    ) -> dict:
        existing = self.org_repo.get_by_domain(primary_domain)
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Domain '{primary_domain}' is already registered",
            )

        org = Organization(
            name=name,
            organization_type=organization_type,
            primary_domain=primary_domain,
            industry=industry,
            timezone=timezone,
            currency=currency,
            status="pending",
            created_by_user_id=created_by_user_id,
        )
        org = self.org_repo.create(org)

        tenant_code = self.tenant_repo.generate_tenant_code()
        tenant = Tenant(
            organization_id=org.id,
            tenant_code=tenant_code,
            status="pending",
        )
        tenant = self.tenant_repo.create(tenant)

        return {
            "organization_id": org.id,
            "tenant_id": tenant.id,
            "tenant_code": tenant.tenant_code,
            "status": "pending",
        }

    def activate_organization(self, organization_id: int) -> dict:
        org = self.get_organization(organization_id)
        tenant = self.tenant_repo.get_by_organization_id(organization_id)
        if not tenant:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No tenant found for organization {organization_id}",
            )

        org.status = "active"
        self.org_repo.update(org)

        tenant = self.tenant_repo.update_status(tenant, "active")

        return {
            "organization_id": org.id,
            "tenant_id": tenant.id,
            "tenant_code": tenant.tenant_code,
            "status": "active",
        }

    def cancel_organization(self, organization_id: int) -> dict:
        org = self.get_organization(organization_id)
        tenant = self.tenant_repo.get_by_organization_id(organization_id)

        org.status = "inactive"
        self.org_repo.update(org)

        if tenant:
            tenant = self.tenant_repo.update_status(tenant, "suspended")

        return {
            "organization_id": org.id,
            "tenant_id": tenant.id if tenant else None,
            "tenant_code": tenant.tenant_code if tenant else None,
            "status": "inactive",
        }
