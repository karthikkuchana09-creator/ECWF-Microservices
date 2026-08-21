from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.enums import AccountType, Role
from app.dependencies.database import get_db
from app.dependencies.roles import require_account_type, require_role
from app.schemas.common import SuccessResponse
from app.schemas.invitation import (
    CancelInvitationResponse,
    InvitationListResponse,
    OrganizationUserInviteRequest,
    OrganizationUserInviteResponse,
)
from app.schemas.organization import OrganizationProfileResponse, OrganizationProfileUpdate
from app.schemas.organization_user import (
    OrganizationUserListResponse,
    OrganizationUserResponse,
    OrganizationUserStatusUpdateRequest,
    OrganizationUserUpdateRequest,
)
from app.services.invitation_service import InvitationCancelError, invitation_service
from app.services.organization_profile_service import organization_profile_service
from app.services.organization_user_service import USER_NOT_FOUND, organization_user_service

router = APIRouter()


def _map_management_error(exc: ValueError) -> HTTPException:
    if str(exc) == USER_NOT_FOUND:
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get(
    "/profile",
    response_model=OrganizationProfileResponse,
    summary="Get Organization Profile",
    description="Returns the organization profile for the authenticated user's tenant. "
    "The tenant is resolved from the authenticated user; a tenant_id supplied by the client is ignored. "
    "Only the organization belonging to the authenticated tenant is returned.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Account is not an organization account"},
        status.HTTP_404_NOT_FOUND: {"description": "User or organization not found"},
    },
)
async def get_organization_profile(
    user_id: int = Depends(require_account_type(AccountType.ORGANIZATION)),
    db: Session = Depends(get_db),
):
    try:
        return await organization_profile_service.get_profile(db, user_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.put(
    "/profile",
    response_model=OrganizationProfileResponse,
    summary="Update Organization Profile",
    description="Updates the organization profile for the authenticated tenant. "
    "Only tenant admins may update organization details. "
    "Protected tenant identifiers (id, primary domain, status, ownership) cannot be changed through this endpoint.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Requires the tenant_admin role"},
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid profile fields"},
    },
)
async def update_organization_profile(
    request: OrganizationProfileUpdate,
    user_id: int = Depends(require_role(Role.TENANT_ADMIN)),
    db: Session = Depends(get_db),
):
    try:
        return await organization_profile_service.update_profile(db, user_id, request)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.post(
    "/users/invite",
    response_model=OrganizationUserInviteResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Invite Organization User",
    description="Invites a user to join the authenticated admin's organization. "
    "Only tenant admins may send invitations, and the assigned role is always tenant_user. "
    "The invitee supplies their full name and personal email; the organization login email "
    "is generated only after the invitation is accepted. "
    "The invitation token is a secret credential sent to the invitee's personal email and "
    "is never returned to the admin.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Requires the tenant_admin role"},
        status.HTTP_400_BAD_REQUEST: {
            "description": "Invalid role, personal email, or user already registered/invited"
        },
        status.HTTP_502_BAD_GATEWAY: {"description": "Notification Service failed to send the email"},
    },
)
async def invite_organization_user(
    request: OrganizationUserInviteRequest,
    user_id: int = Depends(require_role(Role.TENANT_ADMIN)),
    db: Session = Depends(get_db),
):
    try:
        return await invitation_service.invite_organization_user(db, user_id, request)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get(
    "/users/invitations",
    response_model=InvitationListResponse,
    summary="List Organization Invitations",
    description="Returns the invitations belonging to the authenticated admin's tenant. "
    "Shows each invitee's full name, personal email and invitation status "
    "(pending, accepted, rejected, expired, cancelled).",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Requires the tenant_admin role"},
    },
)
def list_organization_invitations(
    user_id: int = Depends(require_role(Role.TENANT_ADMIN)),
    db: Session = Depends(get_db),
):
    try:
        return invitation_service.list_invitations(db, user_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.delete(
    "/users/invitations/{invitation_id}",
    response_model=CancelInvitationResponse,
    summary="Cancel Organization Invitation",
    description="Cancels a pending invitation sent by the authenticated admin's tenant. "
    "A cancelled invitation can no longer be redeemed and frees the email so it can be "
    "invited again. Only pending invitations can be cancelled; cancelling is scoped to "
    "the authenticated tenant, so invitations from other tenants are never exposed.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Requires the tenant_admin role"},
        status.HTTP_404_NOT_FOUND: {"description": "Invitation not found in the authenticated tenant"},
        status.HTTP_400_BAD_REQUEST: {"description": "Invitation is no longer pending"},
    },
)
def cancel_organization_invitation(
    invitation_id: int,
    user_id: int = Depends(require_role(Role.TENANT_ADMIN)),
    db: Session = Depends(get_db),
):
    try:
        return invitation_service.cancel_invitation(db, user_id, invitation_id)
    except InvitationCancelError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))


@router.get(
    "/users",
    response_model=OrganizationUserListResponse,
    summary="List Organization Users",
    description="Returns the users belonging to the authenticated admin's tenant. "
    "Tenant isolation is enforced by the authenticated tenant; "
    "users from other tenants are never returned. Tenant users and individuals are denied.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Requires the tenant_admin role"},
    },
)
def list_organization_users(
    user_id: int = Depends(require_role(Role.TENANT_ADMIN)),
    db: Session = Depends(get_db),
):
    try:
        return organization_user_service.list_users(db, user_id)
    except ValueError as e:
        raise _map_management_error(e)


@router.get(
    "/users/{user_id}",
    response_model=OrganizationUserResponse,
    summary="Get Organization User",
    description="Returns a user only if they belong to the authenticated admin's tenant. "
    "Users from other tenants are not exposed.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Requires the tenant_admin role"},
        status.HTTP_404_NOT_FOUND: {"description": "User not found in the authenticated tenant"},
    },
)
def get_organization_user(
    user_id: int,
    admin_user_id: int = Depends(require_role(Role.TENANT_ADMIN)),
    db: Session = Depends(get_db),
):
    try:
        return organization_user_service.get_user(db, admin_user_id, user_id)
    except ValueError as e:
        raise _map_management_error(e)


@router.put(
    "/users/{user_id}",
    response_model=OrganizationUserResponse,
    summary="Update Organization User",
    description="Updates permitted user fields (full_name and role). "
    "Only the tenant_user role can be assigned; tenant_admin cannot be assigned "
    "and an admin cannot change their own role. Cross-tenant users are never exposed.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Requires the tenant_admin role"},
        status.HTTP_404_NOT_FOUND: {"description": "User not found in the authenticated tenant"},
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid fields or role escalation"},
    },
)
def update_organization_user(
    user_id: int,
    request: OrganizationUserUpdateRequest,
    admin_user_id: int = Depends(require_role(Role.TENANT_ADMIN)),
    db: Session = Depends(get_db),
):
    try:
        return organization_user_service.update_user(db, admin_user_id, user_id, request)
    except ValueError as e:
        raise _map_management_error(e)


@router.patch(
    "/users/{user_id}/status",
    response_model=OrganizationUserResponse,
    summary="Update Organization User Status",
    description="Activates or deactivates a tenant user. "
    "Only active/inactive are supported; an admin cannot deactivate their own account. "
    "Deactivated users are blocked from signing in and their sessions are revoked.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Requires the tenant_admin role"},
        status.HTTP_404_NOT_FOUND: {"description": "User not found in the authenticated tenant"},
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid status or self-deactivation"},
    },
)
def update_organization_user_status(
    user_id: int,
    request: OrganizationUserStatusUpdateRequest,
    admin_user_id: int = Depends(require_role(Role.TENANT_ADMIN)),
    db: Session = Depends(get_db),
):
    try:
        return organization_user_service.update_status(db, admin_user_id, user_id, request)
    except ValueError as e:
        raise _map_management_error(e)


@router.delete(
    "/users/{user_id}",
    response_model=SuccessResponse,
    summary="Remove Organization User",
    description="Removes a tenant user using the existing soft-delete convention "
    "(the user's status is set to inactive and their sessions are revoked). "
    "An admin cannot remove their own account.",
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Not authenticated"},
        status.HTTP_403_FORBIDDEN: {"description": "Requires the tenant_admin role"},
        status.HTTP_404_NOT_FOUND: {"description": "User not found in the authenticated tenant"},
        status.HTTP_400_BAD_REQUEST: {"description": "Cannot remove your own account"},
    },
)
def remove_organization_user(
    user_id: int,
    admin_user_id: int = Depends(require_role(Role.TENANT_ADMIN)),
    db: Session = Depends(get_db),
):
    try:
        return organization_user_service.remove_user(db, admin_user_id, user_id)
    except ValueError as e:
        raise _map_management_error(e)
