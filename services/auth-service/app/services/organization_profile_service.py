from fastapi import status
from sqlalchemy.orm import Session

import httpx

from app.core.config import settings
from app.core.enums import AccountType
from app.core.internal_http import bad_gateway, call_downstream, http_timeout
from app.schemas.organization import OrganizationProfileResponse, OrganizationProfileUpdate
from app.services.user_service import user_service

ORGANIZATION_ENDPOINT = f"{settings.TENANT_SERVICE_URL}/api/v1/organizations"


class OrganizationProfileService:
    def _get_organization_user(self, db: Session, user_id: int):
        user = user_service.get_user_by_id(db, user_id)
        if not user:
            raise ValueError("User not found")
        if user.account_type != AccountType.ORGANIZATION:
            raise ValueError("Organization profile is only available for organization accounts")
        if not user.organization_id or not user.tenant_id:
            raise ValueError("No organization is associated with this account")
        return user

    def _to_response(self, data: dict, tenant_id: int) -> OrganizationProfileResponse:
        return OrganizationProfileResponse(
            id=data["id"],
            tenant_id=tenant_id,
            name=data["name"],
            organization_type=data["organization_type"],
            primary_domain=data["primary_domain"],
            industry=data.get("industry"),
            timezone=data["timezone"],
            currency=data["currency"],
            status=data["status"],
            created_at=data["created_at"],
            updated_at=data["updated_at"],
        )

    def _validated_update(self, data: OrganizationProfileUpdate) -> dict:
        updates = data.model_dump(exclude_unset=True)

        if "name" in updates:
            name = (updates["name"] or "").strip()
            if not name:
                raise ValueError("Organization name cannot be empty")
            updates["name"] = name

        if "organization_type" in updates:
            org_type = (updates["organization_type"] or "").strip()
            if not org_type:
                raise ValueError("Organization type cannot be empty")
            updates["organization_type"] = org_type

        if "industry" in updates:
            updates["industry"] = (updates["industry"] or "").strip() or None

        if "timezone" in updates:
            timezone = (updates["timezone"] or "").strip()
            if not timezone:
                raise ValueError("Timezone cannot be empty")
            updates["timezone"] = timezone

        if "currency" in updates:
            currency = (updates["currency"] or "").strip().upper()
            if len(currency) != 3 or not currency.isalpha():
                raise ValueError("Currency must be a three-letter code (e.g., USD)")
            updates["currency"] = currency

        return updates

    async def get_profile(self, db: Session, user_id: int) -> OrganizationProfileResponse:
        user = self._get_organization_user(db, user_id)

        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            response = await call_downstream(
                client,
                "GET",
                f"{ORGANIZATION_ENDPOINT}/{user.organization_id}",
                "Tenant Service",
            )
            if response.status_code != status.HTTP_200_OK:
                raise bad_gateway("Tenant Service", status.HTTP_200_OK, response)

        return self._to_response(response.json(), tenant_id=user.tenant_id)

    async def update_profile(
        self, db: Session, user_id: int, data: OrganizationProfileUpdate
    ) -> OrganizationProfileResponse:
        user = self._get_organization_user(db, user_id)
        updates = self._validated_update(data)

        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            response = await call_downstream(
                client,
                "PATCH",
                f"{ORGANIZATION_ENDPOINT}/{user.organization_id}",
                "Tenant Service",
                updates,
            )
            if response.status_code != status.HTTP_200_OK:
                raise bad_gateway("Tenant Service", status.HTTP_200_OK, response)

        return self._to_response(response.json(), tenant_id=user.tenant_id)


organization_profile_service = OrganizationProfileService()
