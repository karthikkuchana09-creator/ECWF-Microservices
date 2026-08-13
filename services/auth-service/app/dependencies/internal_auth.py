from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader
from app.core.config import settings
from shared.constants.headers import INTERNAL_API_KEY_HEADER

internal_api_key_header = APIKeyHeader(name=INTERNAL_API_KEY_HEADER, auto_error=False)


def verify_internal_api_key(api_key: str = Security(internal_api_key_header)) -> str:
    if not api_key or api_key != settings.INTERNAL_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid internal API key",
        )
    return api_key
