from app.core.config import settings
from shared.core.internal_http import (
    call_downstream as _call_downstream,
    bad_gateway,
    response_detail,
    http_timeout as _http_timeout,
)


def internal_headers() -> dict[str, str]:
    from shared.core.internal_http import internal_headers as _h
    return _h(settings.INTERNAL_API_KEY)


def http_timeout():
    return _http_timeout(settings.SERVICE_TIMEOUT)


async def call_downstream(client, method, url, service_label, data=None):
    return await _call_downstream(
        client, method, url, service_label, data,
        api_key=settings.INTERNAL_API_KEY,
        service_timeout=settings.SERVICE_TIMEOUT,
    )
