from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.dependencies.database import get_db
from app.dependencies.authentication import get_current_user_id
from app.schemas.user import ChangePasswordRequest, ProfileUpdateRequest, UserInfo, UserProfileResponse
from app.schemas.common import SuccessResponse
from app.services.auth_service import auth_service
from app.services.profile_service import profile_service

router = APIRouter()


@router.get("/me", response_model=UserInfo)
def get_current_user(user_id: int = Depends(get_current_user_id), db: Session = Depends(get_db)):
    try:
        return auth_service.get_current_user(db, user_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.get("/profile", response_model=UserProfileResponse)
def get_profile(user_id: int = Depends(get_current_user_id), db: Session = Depends(get_db)):
    try:
        return profile_service.get_profile(db, user_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.put("/profile", response_model=UserProfileResponse)
def update_profile(
    request: ProfileUpdateRequest,
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    try:
        return profile_service.update_profile(db, user_id, request)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.post("/change-password", response_model=SuccessResponse)
def change_password(
    request: ChangePasswordRequest,
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    try:
        profile_service.change_password(
            db, user_id, request.current_password, request.new_password, request.confirm_password
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    return SuccessResponse(message="Password changed successfully")
