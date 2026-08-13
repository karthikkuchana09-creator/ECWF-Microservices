from fastapi import APIRouter

from app.core.enums import Role

router = APIRouter()


@router.get(
    "",
    summary="List Roles",
    description="Returns the list of roles available on the platform. Public informational endpoint.",
    openapi_extra={"security": []},
)
def list_roles():
    return {"roles": [role.value for role in Role]}
