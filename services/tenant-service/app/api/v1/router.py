from fastapi import APIRouter
from app.api.v1.endpoints import (
    tenants,
    organizations,
    users,
    roles,
    permissions,
    workspaces,
    channels,
    memberships,
    internal,
)

api_router = APIRouter()
internal_router = APIRouter()

api_router.include_router(tenants.router, prefix="/tenants", tags=["Tenants"])
api_router.include_router(organizations.router, prefix="/organizations", tags=["Organizations"])
api_router.include_router(users.router, prefix="/users", tags=["Users"])
api_router.include_router(roles.router, prefix="/roles", tags=["Roles"])
api_router.include_router(permissions.router, prefix="/permissions", tags=["Permissions"])
api_router.include_router(workspaces.router, prefix="/workspaces", tags=["Workspaces"])
api_router.include_router(channels.router, prefix="/channels", tags=["Channels"])
api_router.include_router(memberships.router, prefix="/memberships", tags=["Memberships"])

internal_router.include_router(internal.router, tags=["Internal"])
