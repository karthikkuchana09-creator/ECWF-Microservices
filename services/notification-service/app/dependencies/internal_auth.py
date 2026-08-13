from fastapi import Depends, HTTPException, status
from fastapi.security import APIKeyHeader
from app.core.config import settings

INTERNAL_API_KEY_HEADER = "X-Internal-API-Key"

internal_api_key_header = APIKeyHeader(name=INTERNAL_API_KEY_HEADER, auto_error=False)


def verify_internal_api_key(api_key: str = Depends(internal_api_key_header)) -> str:
    if not api_key or api_key != settings.INTERNAL_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid internal API key",
        )
    return api_key
