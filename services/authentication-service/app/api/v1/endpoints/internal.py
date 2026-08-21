from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.dependencies.database import get_db
from app.dependencies.internal_auth import verify_internal_api_key
from app.schemas.internal import InternalCreateUserRequest, InternalCreateUserResponse, InternalUserResponse
from app.services.user_service import user_service
from app.services.token_service import token_service
from app.repositories.user_repository import user_repository

router = APIRouter()


@router.get("/users/by-email/{email}", response_model=InternalUserResponse)
def get_user_by_email(
    email: str,
    db: Session = Depends(get_db),
    _key: str = Depends(verify_internal_api_key),
):
    user = user_service.get_user_by_email(db, email)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return InternalUserResponse(id=user.id, email=user.email, full_name=user.full_name, status=user.status)


@router.get("/users/by-tenant/{tenant_id}", response_model=list[InternalUserResponse])
def list_users_by_tenant(
    tenant_id: int,
    db: Session = Depends(get_db),
    _key: str = Depends(verify_internal_api_key),
):
    users = user_repository.list_by_tenant(db, tenant_id)
    return [
        InternalUserResponse(id=user.id, email=user.email, full_name=user.full_name, status=user.status)
        for user in users
    ]


@router.post("/users", response_model=InternalCreateUserResponse)
def create_user(
    request: InternalCreateUserRequest,
    db: Session = Depends(get_db),
    _key: str = Depends(verify_internal_api_key),
):
    existing = user_service.get_user_by_email(db, request.email)
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User already exists")
    user = user_service.create_user(
        db,
        email=request.email,
        full_name=request.full_name,
        password=request.password,
        account_type=request.account_type,
        role=request.role,
        organization_id=request.organization_id,
        tenant_id=request.tenant_id,
    )
    return InternalCreateUserResponse(user_id=user.id, email=user.email, status=user.status)


@router.put("/users/{user_id}/password")
def update_password(
    user_id: int,
    request: dict,
    db: Session = Depends(get_db),
    _key: str = Depends(verify_internal_api_key),
):
    new_password = request.get("new_password")
    if not new_password:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="new_password required")
    success = user_service.update_password(db, user_id, new_password)
    if not success:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return {"message": "Password updated"}


@router.post("/users/{user_id}/revoke-sessions")
def revoke_sessions(
    user_id: int,
    db: Session = Depends(get_db),
    _key: str = Depends(verify_internal_api_key),
):
    count = token_service.revoke_all_user_tokens(db, user_id)
    return {"message": "Sessions revoked", "revoked_count": count}
