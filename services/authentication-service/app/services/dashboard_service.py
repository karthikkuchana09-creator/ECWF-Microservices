import httpx
from fastapi import status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.enums import AccountType
from app.core.internal_http import bad_gateway, call_downstream, http_timeout
from app.schemas.dashboard import (
    DashboardMemberships,
    IndividualDashboardResponse,
    OrganizationDashboardOverview,
    OrganizationDashboardResponse,
    OrganizationDashboardTenant,
)
from app.services.organization_profile_service import organization_profile_service
from app.services.profile_service import profile_service
from app.services.user_service import user_service


class DashboardService:
    def get_individual_dashboard(self, db: Session, user_id: int) -> IndividualDashboardResponse:
        user = user_service.get_user_by_id(db, user_id)
        if not user:
            raise ValueError("User not found")

        if user.account_type != AccountType.INDIVIDUAL:
            raise ValueError("Individual dashboard is only available for individual accounts")

        profile = profile_service.get_profile(db, user_id)
        return IndividualDashboardResponse(
            profile=profile,
            memberships=DashboardMemberships(
                count=0,
                organization_id=user.organization_id,
                tenant_id=user.tenant_id,
            ),
        )

    async def get_organization_dashboard(self, db: Session, user_id: int) -> OrganizationDashboardResponse:
        organization = await organization_profile_service.get_profile(db, user_id)

        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            tenant_response = await call_downstream(
                client,
                "GET",
                f"{settings.TENANT_SERVICE_URL}/api/v1/tenants/{organization.tenant_id}",
                "Tenant Service",
            )
            if tenant_response.status_code != status.HTTP_200_OK:
                raise bad_gateway("Tenant Service", status.HTTP_200_OK, tenant_response)
            tenant_data = tenant_response.json()

            members_response = await call_downstream(
                client,
                "GET",
                f"{settings.TENANT_SERVICE_URL}/api/v1/users?tenant_id={organization.tenant_id}",
                "Tenant Service",
            )
            if members_response.status_code != status.HTTP_200_OK:
                raise bad_gateway("Tenant Service", status.HTTP_200_OK, members_response)
            members = members_response.json().get("users", [])

        return OrganizationDashboardResponse(
            organization=organization,
            tenant=OrganizationDashboardTenant(
                id=tenant_data["id"],
                tenant_code=tenant_data["tenant_code"],
                status=tenant_data["status"],
            ),
            overview=OrganizationDashboardOverview(members=len(members)),
        )


dashboard_service = DashboardService()
