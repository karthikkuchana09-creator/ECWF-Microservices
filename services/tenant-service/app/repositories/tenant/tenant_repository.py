import uuid
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models.tenant.tenant import Tenant


class TenantRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_id(self, tenant_id: int) -> Tenant | None:
        return self.db.query(Tenant).filter(Tenant.id == tenant_id).first()

    def get_by_organization_id(self, organization_id: int) -> Tenant | None:
        return (
            self.db.query(Tenant)
            .filter(Tenant.organization_id == organization_id)
            .first()
        )

    def create(self, tenant: Tenant) -> Tenant:
        self.db.add(tenant)
        self.db.commit()
        self.db.refresh(tenant)
        return tenant

    def update_status(self, tenant: Tenant, status: str) -> Tenant:
        tenant.status = status
        self.db.commit()
        self.db.refresh(tenant)
        return tenant

    def generate_tenant_code(self) -> str:
        return f"TN-{uuid.uuid4().hex[:8].upper()}"
