from datetime import datetime, timedelta, timezone

import httpx
from fastapi import status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.enums import AccountType, InvitationStatus, Role
from app.core.internal_http import bad_gateway, call_downstream, http_timeout
from app.core.security import (
    generate_invitation_token,
    hash_password,
    hash_token,
    validate_password_policy,
)
from app.core.validators import normalize_email, validate_business_email
from app.repositories.invitation_repository import invitation_repository
from app.repositories.user_repository import user_repository
from app.schemas.invitation import (
    AcceptInvitationRequest,
    AcceptInvitationResponse,
    CancelInvitationResponse,
    OrganizationUserInviteRequest,
    OrganizationUserInviteResponse,
)


class InvitationRedeemError(ValueError):
    """Raised when an invitation cannot be redeemed; carries the HTTP status."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


class InvitationCancelError(ValueError):
    """Raised when an invitation cannot be cancelled; carries the HTTP status."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


class InvitationService:
    async def _send_invitation_email(
        self, email: str, token: str, tenant_id: int, organization_id: int
    ) -> None:
        invite_url = f"{settings.FRONTEND_URL}/invitations/{token}"
        notification_url = f"{settings.NOTIFICATION_SERVICE_URL}/internal/v1/notifications/email"
        notification_data = {
            "recipient": email,
            "subject": "You have been invited to join an organization on ECWF",
            "body": (
                f"You have been invited to join an organization.\n\n"
                f"Complete your onboarding to become a team member:\n{invite_url}\n\n"
                f"The invitation expires in {settings.INVITATION_EXPIRE_DAYS} days."
            ),
            "template_name": "invitation",
            "template_variables": {
                "invite_url": invite_url,
                "tenant_id": tenant_id,
                "organization_id": organization_id,
            },
        }

        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            response = await call_downstream(
                client, "POST", notification_url, "Notification Service", notification_data
            )
            if response.status_code != status.HTTP_201_CREATED:
                raise bad_gateway("Notification Service", status.HTTP_201_CREATED, response)

    async def invite_organization_user(
        self, db: Session, admin_user_id: int, request: OrganizationUserInviteRequest
    ) -> OrganizationUserInviteResponse:
        admin = user_repository.get_by_id(db, admin_user_id)
        if not admin:
            raise ValueError("User not found")
        if admin.role != Role.TENANT_ADMIN:
            raise ValueError("Only tenant admins can invite organization users")
        if not admin.organization_id or not admin.tenant_id:
            raise ValueError("No organization is associated with this account")

        email = normalize_email(request.email)
        role = (request.role or "").strip().lower()

        if role != Role.TENANT_USER.value:
            raise ValueError("Only the tenant_user role can be assigned through invitations")

        if not validate_business_email(email):
            raise ValueError("Invitees must have a business email address")

        existing_user = user_repository.get_by_email(db, email)
        if existing_user:
            if existing_user.tenant_id == admin.tenant_id:
                raise ValueError("A user with this email is already a member of this organization")
            raise ValueError("A user with this email is already registered")

        if invitation_repository.get_pending_by_email(db, email):
            raise ValueError("An invitation for this email is already pending")

        token = generate_invitation_token()
        expires_at = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(
            days=settings.INVITATION_EXPIRE_DAYS
        )

        invitation = invitation_repository.create(
            db,
            email=email,
            tenant_id=admin.tenant_id,
            organization_id=admin.organization_id,
            invited_by_user_id=admin.id,
            role=role,
            token_hash=hash_token(token),
            status=InvitationStatus.PENDING.value,
            expires_at=expires_at,
        )

        await self._send_invitation_email(email, token, admin.tenant_id, admin.organization_id)

        return OrganizationUserInviteResponse(
            invitation_id=invitation.id,
            email=email,
            tenant_id=admin.tenant_id,
            organization_id=admin.organization_id,
            role=role,
            status=invitation.status,
            invitation_token=token,
            expires_at=invitation.expires_at,
        )

    def cancel_invitation(
        self, db: Session, admin_user_id: int, invitation_id: int
    ) -> CancelInvitationResponse:
        admin = user_repository.get_by_id(db, admin_user_id)
        if not admin:
            raise InvitationCancelError(404, "User not found")
        if admin.role != Role.TENANT_ADMIN:
            raise InvitationCancelError(403, "Only tenant admins can cancel invitations")
        if not admin.tenant_id:
            raise InvitationCancelError(400, "No organization is associated with this account")

        invitation = invitation_repository.get_by_id_and_tenant(db, invitation_id, admin.tenant_id)
        if not invitation:
            raise InvitationCancelError(404, "Invitation not found")

        if invitation.status == InvitationStatus.CANCELLED.value:
            return CancelInvitationResponse(
                message="Invitation cancelled",
                invitation_id=invitation.id,
                email=invitation.email,
                status=InvitationStatus.CANCELLED.value,
            )

        if invitation.status != InvitationStatus.PENDING.value:
            raise InvitationCancelError(400, "Only pending invitations can be cancelled")

        invitation_repository.update_status(db, invitation.id, InvitationStatus.CANCELLED.value)
        return CancelInvitationResponse(
            message="Invitation cancelled",
            invitation_id=invitation.id,
            email=invitation.email,
            status=InvitationStatus.CANCELLED.value,
        )

    def _redeemable(self, db: Session, token: str):
        """Resolve and validate an invitation token for redemption."""
        invitation = invitation_repository.get_by_token_hash(db, hash_token(token))
        if not invitation:
            raise InvitationRedeemError(404, "Invitation not found")

        if invitation.status == InvitationStatus.EXPIRED.value:
            raise InvitationRedeemError(400, "Invitation has expired")
        if invitation.status == InvitationStatus.CANCELLED.value:
            raise InvitationRedeemError(400, "Invitation has been cancelled")
        if invitation.status != InvitationStatus.PENDING.value:
            raise InvitationRedeemError(400, "Invitation has already been used")

        if invitation.expires_at is None or invitation.expires_at < datetime.now(timezone.utc).replace(tzinfo=None):
            invitation_repository.update_status(db, invitation.id, InvitationStatus.EXPIRED.value)
            raise InvitationRedeemError(400, "Invitation has expired")

        role = (invitation.role or "").strip().lower()
        if role != Role.TENANT_USER.value:
            raise InvitationRedeemError(400, "Invitation role is not permitted")

        if not invitation.tenant_id or not invitation.organization_id:
            raise InvitationRedeemError(400, "Invitation is not bound to a valid tenant")

        return invitation

    def _accept_response(self, invitation, user_id: int) -> AcceptInvitationResponse:
        return AcceptInvitationResponse(
            message="Invitation accepted",
            user_id=user_id,
            email=invitation.email,
            tenant_id=invitation.tenant_id,
            organization_id=invitation.organization_id,
            role=Role.TENANT_USER.value,
            status=InvitationStatus.ACCEPTED.value,
        )

    def accept_invitation(
        self, db: Session, token: str, request: AcceptInvitationRequest
    ) -> AcceptInvitationResponse:
        invitation = invitation_repository.get_by_token_hash(db, hash_token(token))
        if not invitation:
            raise InvitationRedeemError(404, "Invitation not found")

        if invitation.status == InvitationStatus.ACCEPTED.value:
            existing = user_repository.get_by_email(db, invitation.email)
            if existing and existing.tenant_id == invitation.tenant_id:
                return self._accept_response(invitation, existing.id)

        invitation = self._redeemable(db, token)

        existing = user_repository.get_by_email(db, invitation.email)
        if existing:
            if existing.tenant_id == invitation.tenant_id:
                invitation_repository.accept(db, invitation.id)
                return self._accept_response(invitation, existing.id)

            if existing.tenant_id is not None:
                raise InvitationRedeemError(
                    409, "This email is already registered to another organization"
                )

            user_repository.update(
                db,
                existing.id,
                organization_id=invitation.organization_id,
                tenant_id=invitation.tenant_id,
                role=Role.TENANT_USER.value,
                account_type=AccountType.ORGANIZATION.value,
            )
            invitation_repository.accept(db, invitation.id)
            return self._accept_response(invitation, existing.id)

        full_name = (request.full_name or "").strip()
        if not full_name:
            raise InvitationRedeemError(400, "Full name is required to complete your onboarding")

        password = request.password
        if not password:
            raise InvitationRedeemError(400, "A password is required to complete your onboarding")
        if request.confirm_password != password:
            raise InvitationRedeemError(400, "Passwords do not match")

        valid, policy_errors = validate_password_policy(password)
        if not valid:
            raise InvitationRedeemError(400, "; ".join(policy_errors))

        user = user_repository.create(
            db,
            email=invitation.email,
            full_name=full_name,
            password_hash=hash_password(password),
            account_type=AccountType.ORGANIZATION.value,
            role=Role.TENANT_USER.value,
            organization_id=invitation.organization_id,
            tenant_id=invitation.tenant_id,
            status="active",
            is_email_verified=True,
        )
        invitation_repository.accept(db, invitation.id)
        return self._accept_response(invitation, user.id)


invitation_service = InvitationService()
