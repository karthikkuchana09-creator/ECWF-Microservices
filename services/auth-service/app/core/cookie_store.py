import base64
import hashlib
import json

from cryptography.fernet import Fernet

from app.core.config import settings


def _get_fernet() -> Fernet:
    if settings.COOKIE_SECRET_KEY:
        key = settings.COOKIE_SECRET_KEY.encode()
    else:
        digest = hashlib.sha256(settings.JWT_SECRET_KEY.encode()).digest()
        key = base64.urlsafe_b64encode(digest)
    return Fernet(key)


_fernet = _get_fernet()


def encode_payload(payload: dict) -> str:
    return _fernet.encrypt(json.dumps(payload).encode()).decode()


def decode_payload(value: str) -> dict | None:
    if not value:
        return None
    try:
        raw = _fernet.decrypt(value.encode())
        return json.loads(raw)
    except Exception:
        return None


def cookie_params(name: str, value: str, max_age_seconds: int) -> dict:
    params = {
        "key": name,
        "value": value,
        "max_age": max_age_seconds,
        "path": settings.COOKIE_PATH,
        "secure": settings.COOKIE_SECURE,
        "httponly": True,
        "samesite": settings.COOKIE_SAMESITE,
    }
    if settings.COOKIE_DOMAIN:
        params["domain"] = settings.COOKIE_DOMAIN
    return params
