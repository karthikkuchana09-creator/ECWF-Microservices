from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models.organization.organization import Organization


class OrganizationRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_id(self, organization_id: int) -> Organization | None:
        return self.db.query(Organization).filter(Organization.id == organization_id).first()

    def get_by_domain(self, domain: str) -> Organization | None:
        return (
            self.db.query(Organization)
            .filter(Organization.primary_domain == domain)
            .first()
        )

    def create(self, organization: Organization) -> Organization:
        self.db.add(organization)
        self.db.commit()
        self.db.refresh(organization)
        return organization

    def update(self, organization: Organization) -> Organization:
        self.db.commit()
        self.db.refresh(organization)
        return organization

    def list_organizations(
        self, skip: int = 0, limit: int = 100
    ) -> list[Organization]:
        return (
            self.db.query(Organization)
            .offset(skip)
            .limit(limit)
            .all()
        )
