from typing import Optional

from sqlalchemy.orm import Session

from app.models.membership.membership import Membership


class MembershipRepository:
    def __init__(self, db: Session):
        self.db = db

    def create(self, membership: Membership) -> Membership:
        self.db.add(membership)
        self.db.commit()
        self.db.refresh(membership)
        return membership

    def get_by_id_and_tenant(self, membership_id: int, tenant_id: int) -> Optional[Membership]:
        return (
            self.db.query(Membership)
            .filter(Membership.id == membership_id, Membership.tenant_id == tenant_id)
            .first()
        )

    def get_by_user_and_tenant(self, user_id: int, tenant_id: int) -> Optional[Membership]:
        return (
            self.db.query(Membership)
            .filter(Membership.user_id == user_id, Membership.tenant_id == tenant_id)
            .first()
        )

    def list_by_tenant(self, tenant_id: int, skip: int = 0, limit: int = 200) -> list[Membership]:
        return (
            self.db.query(Membership)
            .filter(Membership.tenant_id == tenant_id)
            .order_by(Membership.created_at.desc())
            .offset(skip)
            .limit(limit)
            .all()
        )

    def count_by_tenant(self, tenant_id: int) -> int:
        return self.db.query(Membership).filter(Membership.tenant_id == tenant_id).count()

    def update(self, membership: Membership) -> Membership:
        self.db.commit()
        self.db.refresh(membership)
        return membership
