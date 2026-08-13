from fastapi import APIRouter, Depends, HTTPException, Response, Request, status
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.cookie_store import cookie_params
from app.dependencies.database import get_db
from app.schemas.token import RefreshTokenRequest, TokenResponse
from app.services.auth_service import auth_service

router = APIRouter()

ACCESS_COOKIE_MAX_AGE = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
REFRESH_COOKIE_MAX_AGE = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400


@router.post("/refresh", response_model=TokenResponse, openapi_extra={"security": []})
def refresh_token(request: Request, body: RefreshTokenRequest, response: Response, db: Session = Depends(get_db)):
    refresh = body.refresh_token
    if not refresh:
        refresh = request.cookies.get(settings.COOKIE_NAME_REFRESH_TOKEN)
    if not refresh:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token not provided")
    try:
        result = auth_service.refresh_token(db, refresh)
        response.set_cookie(**cookie_params(settings.COOKIE_NAME_ACCESS_TOKEN, result["access_token"], ACCESS_COOKIE_MAX_AGE))
        response.set_cookie(**cookie_params(settings.COOKIE_NAME_REFRESH_TOKEN, result["refresh_token"], REFRESH_COOKIE_MAX_AGE))
        return TokenResponse(**result)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
