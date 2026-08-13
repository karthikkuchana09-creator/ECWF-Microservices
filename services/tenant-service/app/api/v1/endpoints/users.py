import httpx
from fastapi import APIRouter, HTTPException, status
from app.core.config import settings
from app.core.internal_http import bad_gateway, call_downstream, http_timeout

router = APIRouter()


@router.get("")
async def list_users(tenant_id: int):
    auth_url = f"{settings.AUTH_SERVICE_URL}/api/v1/internal/v1/users/by-tenant/{tenant_id}"

    async with httpx.AsyncClient(timeout=http_timeout()) as client:
        response = await call_downstream(client, "GET", auth_url, "Auth Service")
        if response.status_code != status.HTTP_200_OK:
            raise bad_gateway("Auth Service", status.HTTP_200_OK, response)

        return {"users": response.json()}
