from sqlalchemy.orm import Session
from typing import Optional
from app.repositories.tenant.tenant_repository import TenantRepository
from app.models.tenant.tenant import Tenant


class TenantService:
    def __init__(self, db: Session):
        self.db = db
        self.tenant_repo = TenantRepository(db)

    def get_tenant(self, tenant_id: int) -> Optional[Tenant]:
        return self.tenant_repo.get_by_id(tenant_id)

    def get_by_organization_id(self, organization_id: int) -> Optional[Tenant]:
        return self.tenant_repo.get_by_organization_id(organization_id)

    def create_tenant(self, organization_id: int) -> Tenant:
        tenant_code = self.tenant_repo.generate_tenant_code()
        tenant = Tenant(
            organization_id=organization_id,
            tenant_code=tenant_code,
            status="pending",
        )
        return self.tenant_repo.create(tenant)

    def update_status(self, tenant_id: int, status: str) -> Optional[Tenant]:
        tenant = self.tenant_repo.get_by_id(tenant_id)
        if not tenant:
            return None
        return self.tenant_repo.update_status(tenant, status)


def get_tenant_service(db: Session) -> TenantService:
    return TenantService(db)
