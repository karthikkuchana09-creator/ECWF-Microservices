from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from app.models.invitation import Invitation


class InvitationRepository:
    def get_pending_by_email(self, db: Session, email: str) -> Optional[Invitation]:
        return (
            db.query(Invitation)
            .filter(Invitation.email == email, Invitation.status == "pending")
            .order_by(Invitation.created_at.desc())
            .first()
        )

    def get_by_token_hash(self, db: Session, token_hash: str) -> Optional[Invitation]:
        return db.query(Invitation).filter(Invitation.token_hash == token_hash).first()

    def get_by_id(self, db: Session, invitation_id: int) -> Optional[Invitation]:
        return db.query(Invitation).filter(Invitation.id == invitation_id).first()

    def get_by_id_and_tenant(
        self, db: Session, invitation_id: int, tenant_id: int
    ) -> Optional[Invitation]:
        return (
            db.query(Invitation)
            .filter(Invitation.id == invitation_id, Invitation.tenant_id == tenant_id)
            .first()
        )

    def create(self, db: Session, **kwargs) -> Invitation:
        invitation = Invitation(**kwargs)
        db.add(invitation)
        db.commit()
        db.refresh(invitation)
        return invitation

    def update_status(self, db: Session, invitation_id: int, status: str) -> Optional[Invitation]:
        invitation = db.query(Invitation).filter(Invitation.id == invitation_id).first()
        if invitation:
            invitation.status = status
            db.commit()
            db.refresh(invitation)
        return invitation

    def accept(self, db: Session, invitation_id: int) -> Optional[Invitation]:
        invitation = db.query(Invitation).filter(Invitation.id == invitation_id).first()
        if invitation:
            invitation.status = "accepted"
            invitation.accepted_at = datetime.now(timezone.utc).replace(tzinfo=None)
            db.commit()
            db.refresh(invitation)
        return invitation


invitation_repository = InvitationRepository()
