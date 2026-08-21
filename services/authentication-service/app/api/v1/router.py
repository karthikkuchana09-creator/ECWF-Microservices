from fastapi import APIRouter
from app.api.v1.endpoints import (
    auth,
    users,
    roles,
    tokens,
    dashboard,
    organizations,
    invitations,
    google_oauth,
    internal,
    mfa,
)
from app.core.constants import INTERNAL_ROUTE_PREFIX

api_router = APIRouter()

api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])
api_router.include_router(users.router, prefix="/users", tags=["Users"])
api_router.include_router(roles.router, prefix="/roles", tags=["Roles"])
api_router.include_router(tokens.router, prefix="/tokens", tags=["Tokens"])
api_router.include_router(dashboard.router, prefix="/dashboard", tags=["Dashboard"])
api_router.include_router(organizations.router, prefix="/organizations", tags=["Organizations"])
api_router.include_router(invitations.router, prefix="/invitations", tags=["Invitations"])
api_router.include_router(google_oauth.router, prefix="/auth/google", tags=["Google OAuth"])
api_router.include_router(mfa.router, prefix="/auth", tags=["MFA"])

internal_router = APIRouter(prefix=INTERNAL_ROUTE_PREFIX, tags=["Internal"])
internal_router.include_router(internal.router, prefix="", tags=["Internal Users"])
api_router.include_router(internal_router)
