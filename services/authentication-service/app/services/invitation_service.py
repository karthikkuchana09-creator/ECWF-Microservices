import re
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.enums import AccountType, InvitationStatus, MembershipStatus, Role
from app.core.internal_http import bad_gateway, call_downstream, http_timeout
from app.core.security import (
    generate_invitation_token,
    generate_temporary_password,
    hash_password,
    hash_token,
)
from app.core.validators import normalize_email
from app.repositories.invitation_repository import invitation_repository
from app.repositories.user_repository import user_repository
from app.schemas.invitation import (
    AcceptInvitationRequest,
    AcceptInvitationResponse,
    CancelInvitationResponse,
    InvitationListItem,
    InvitationListResponse,
    OrganizationUserInviteRequest,
    OrganizationUserInviteResponse,
    RejectInvitationResponse,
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


def _slugify_name(full_name: str) -> str:
    parts = re.findall(r"[a-z0-9]+", (full_name or "").strip().lower())
    return ".".join(parts) if parts else "user"


def _generate_org_login_email(db: Session, full_name: str, domain: str) -> str:
    base = _slugify_name(full_name)
    domain = (domain or "").strip().lower().lstrip("@")
    candidate = f"{base}@{domain}"
    suffix = 1
    while user_repository.get_by_email(db, candidate):
        candidate = f"{base}{suffix}@{domain}"
        suffix += 1
    return candidate


class InvitationService:
    async def _get_organization(self, organization_id: int) -> dict:
        url = f"{settings.TENANT_SERVICE_URL}/api/v1/organizations/{organization_id}"
        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            response = await call_downstream(client, "GET", url, "Tenant Service")
            if response.status_code == status.HTTP_404_NOT_FOUND:
                raise InvitationRedeemError(
                    400, "The organization for this invitation could not be found"
                )
            if response.status_code != status.HTTP_200_OK:
                raise bad_gateway("Tenant Service", status.HTTP_200_OK, response)
        return response.json()

    async def _send_invitation_email(
        self,
        personal_email: str,
        token: str,
        organization_name: str,
        tenant_id: int,
        organization_id: int,
    ) -> None:
        invite_url = f"{settings.FRONTEND_URL}/invitations/{token}"
        notification_url = f"{settings.NOTIFICATION_SERVICE_URL}/internal/v1/notifications/email"
        notification_data = {
            "recipient": personal_email,
            "subject": f"You have been invited to join {organization_name}",
            "body": (
                f"You have been invited to join {organization_name}.\n\n"
                f"Click Accept Invitation to continue your onboarding.\n{invite_url}\n\n"
                f"The invitation expires in {settings.INVITATION_EXPIRE_DAYS} days."
            ),
            "template_name": "invitation",
            "template_variables": {
                "invite_url": invite_url,
                "organization_name": organization_name,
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

    async def _send_account_created_email(
        self,
        personal_email: str,
        organization_name: str,
        login_email: str,
        temporary_password: str,
    ) -> None:
        notification_url = f"{settings.NOTIFICATION_SERVICE_URL}/internal/v1/notifications/email"
        notification_data = {
            "recipient": personal_email,
            "subject": f"Your {organization_name} account has been created",
            "body": (
                f"Your {organization_name} account has been created.\n\n"
                f"Login ID: {login_email}\n"
                f"Temporary password: {temporary_password}\n\n"
                f"Use these credentials to sign in. You will be required to change "
                f"your password on first sign-in."
            ),
            "template_name": "invitation_account_created",
            "template_variables": {
                "login_email": login_email,
                "organization_name": organization_name,
            },
        }

        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            response = await call_downstream(
                client, "POST", notification_url, "Notification Service", notification_data
            )
            if response.status_code != status.HTTP_201_CREATED:
                raise bad_gateway("Notification Service", status.HTTP_201_CREATED, response)

    async def _create_membership(
        self, tenant_id: int, organization_id: int, user_id: int, role_code: str
    ) -> None:
        url = f"{settings.TENANT_SERVICE_URL}/internal/v1/memberships"
        payload = {
            "tenant_id": tenant_id,
            "organization_id": organization_id,
            "user_id": user_id,
            "role_code": role_code,
            "status": MembershipStatus.PENDING_ONBOARDING.value,
        }
        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            response = await call_downstream(client, "POST", url, "Tenant Service", payload)
            if response.status_code != status.HTTP_201_CREATED:
                raise bad_gateway("Tenant Service", status.HTTP_201_CREATED, response)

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

        personal_email = normalize_email(request.personal_email)
        role = (request.role or "").strip().lower()
        full_name = (request.full_name or "").strip()

        if role != Role.TENANT_USER.value:
            raise ValueError("Only the tenant_user role can be assigned through invitations")

        if not full_name:
            raise ValueError("Full name is required")

        existing_user = user_repository.get_by_email(db, personal_email)
        if existing_user:
            if existing_user.tenant_id == admin.tenant_id:
                raise ValueError("A user with this email is already a member of this organization")
            raise ValueError("A user with this email is already registered")

        if invitation_repository.get_pending_by_email(db, personal_email):
            raise ValueError("An invitation for this email is already pending")

        organization = await self._get_organization(admin.organization_id)
        organization_name = organization.get("name") or "organization"

        token = generate_invitation_token()
        expires_at = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(
            days=settings.INVITATION_EXPIRE_DAYS
        )

        invitation = invitation_repository.create(
            db,
            personal_email=personal_email,
            full_name=full_name,
            tenant_id=admin.tenant_id,
            organization_id=admin.organization_id,
            invited_by_user_id=admin.id,
            role_code=role,
            token_hash=hash_token(token),
            status=InvitationStatus.PENDING.value,
            expires_at=expires_at,
        )

        await self._send_invitation_email(
            personal_email,
            token,
            organization_name,
            admin.tenant_id,
            admin.organization_id,
        )

        return OrganizationUserInviteResponse(
            invitation_id=invitation.id,
            full_name=full_name,
            personal_email=personal_email,
            tenant_id=admin.tenant_id,
            organization_id=admin.organization_id,
            role_code=role,
            status=invitation.status,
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
                personal_email=invitation.personal_email,
                status=InvitationStatus.CANCELLED.value,
            )

        if invitation.status != InvitationStatus.PENDING.value:
            raise InvitationCancelError(400, "Only pending invitations can be cancelled")

        invitation_repository.update_status(db, invitation.id, InvitationStatus.CANCELLED.value)
        return CancelInvitationResponse(
            message="Invitation cancelled",
            invitation_id=invitation.id,
            personal_email=invitation.personal_email,
            status=InvitationStatus.CANCELLED.value,
        )

    def list_invitations(self, db: Session, admin_user_id: int) -> InvitationListResponse:
        admin = user_repository.get_by_id(db, admin_user_id)
        if not admin:
            raise ValueError("User not found")
        if admin.role != Role.TENANT_ADMIN:
            raise ValueError("Only tenant admins can view invitations")
        if not admin.tenant_id:
            raise ValueError("No organization is associated with this account")

        invitations = invitation_repository.list_by_tenant(db, admin.tenant_id)
        return InvitationListResponse(
            invitations=[
                InvitationListItem(
                    id=invitation.id,
                    full_name=invitation.full_name,
                    personal_email=invitation.personal_email,
                    role_code=invitation.role_code,
                    status=invitation.status,
                    expires_at=invitation.expires_at,
                    accepted_at=invitation.accepted_at,
                    rejected_at=invitation.rejected_at,
                    created_at=invitation.created_at,
                )
                for invitation in invitations
            ],
            total=len(invitations),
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
        if invitation.status == InvitationStatus.REJECTED.value:
            raise InvitationRedeemError(400, "This invitation has already been rejected.")
        if invitation.status != InvitationStatus.PENDING.value:
            raise InvitationRedeemError(400, "Invitation has already been used")

        if invitation.expires_at is None or invitation.expires_at < datetime.now(timezone.utc).replace(tzinfo=None):
            invitation_repository.update_status(db, invitation.id, InvitationStatus.EXPIRED.value)
            raise InvitationRedeemError(400, "Invitation has expired")

        role = (invitation.role_code or "").strip().lower()
        if role != Role.TENANT_USER.value:
            raise InvitationRedeemError(400, "Invitation role is not permitted")

        if not invitation.tenant_id or not invitation.organization_id:
            raise InvitationRedeemError(400, "Invitation is not bound to a valid tenant")

        return invitation

    def _accept_response(self, invitation, user) -> AcceptInvitationResponse:
        return AcceptInvitationResponse(
            message="Invitation accepted",
            user_id=user.id,
            email=user.email,
            personal_email=invitation.personal_email,
            tenant_id=invitation.tenant_id,
            organization_id=invitation.organization_id,
            role_code=Role.TENANT_USER.value,
            status=InvitationStatus.ACCEPTED.value,
            must_change_password=bool(user.must_change_password),
        )

    async def accept_invitation(
        self, db: Session, token: str, request: AcceptInvitationRequest
    ) -> AcceptInvitationResponse:
        invitation = invitation_repository.get_by_token_hash(db, hash_token(token))
        if not invitation:
            raise InvitationRedeemError(404, "Invitation not found")

        if invitation.status == InvitationStatus.ACCEPTED.value:
            # Replay safety: the account provisioned for this invitation already exists.
            for candidate in user_repository.list_by_tenant(db, invitation.tenant_id):
                if (
                    candidate.full_name == invitation.full_name
                    and candidate.role == Role.TENANT_USER.value
                ):
                    return self._accept_response(invitation, candidate)
            raise InvitationRedeemError(400, "Invitation has already been used")

        invitation = self._redeemable(db, token)

        organization = await self._get_organization(invitation.organization_id)
        organization_name = organization.get("name") or "organization"
        primary_domain = organization.get("primary_domain")
        if not primary_domain:
            raise InvitationRedeemError(
                400, "The organization has no primary domain configured to generate a login"
            )

        login_email = _generate_org_login_email(db, invitation.full_name, primary_domain)
        temporary_password = generate_temporary_password()

        await self._send_account_created_email(
            invitation.personal_email,
            organization_name,
            login_email,
            temporary_password,
        )

        user = user_repository.create(
            db,
            email=login_email,
            full_name=invitation.full_name,
            password_hash=hash_password(temporary_password),
            account_type=AccountType.ORGANIZATION.value,
            role=Role.TENANT_USER.value,
            organization_id=invitation.organization_id,
            tenant_id=invitation.tenant_id,
            status="active",
            is_email_verified=True,
            must_change_password=True,
        )

        try:
            await self._create_membership(
                invitation.tenant_id,
                invitation.organization_id,
                user.id,
                Role.TENANT_USER.value,
            )
        except Exception:
            user_repository.delete(db, user.id)
            raise

        invitation_repository.accept(db, invitation.id)
        return self._accept_response(invitation, user)

    def reject_invitation(self, db: Session, token: str) -> RejectInvitationResponse:
        invitation = invitation_repository.get_by_token_hash(db, hash_token(token))
        if not invitation:
            raise InvitationRedeemError(404, "Invitation not found")

        if invitation.status == InvitationStatus.REJECTED.value:
            raise InvitationRedeemError(400, "This invitation has already been rejected.")
        if invitation.status == InvitationStatus.CANCELLED.value:
            raise InvitationRedeemError(400, "Invitation has been cancelled")
        if invitation.status == InvitationStatus.EXPIRED.value:
            raise InvitationRedeemError(400, "Invitation has expired")
        if invitation.status != InvitationStatus.PENDING.value:
            raise InvitationRedeemError(400, "Invitation has already been used")

        if invitation.expires_at is None or invitation.expires_at < datetime.now(timezone.utc).replace(tzinfo=None):
            invitation_repository.update_status(db, invitation.id, InvitationStatus.EXPIRED.value)
            raise InvitationRedeemError(400, "Invitation has expired")

        invitation_repository.reject(db, invitation.id)
        return RejectInvitationResponse(
            message="Invitation rejected",
            invitation_id=invitation.id,
            personal_email=invitation.personal_email,
            status=InvitationStatus.REJECTED.value,
        )


invitation_service = InvitationService()
