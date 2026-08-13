from fastapi import APIRouter
from app.api.v1.endpoints import notifications, templates, queue, internal

api_router = APIRouter()

api_router.include_router(notifications.router, prefix="/notifications", tags=["Notifications"])
api_router.include_router(templates.router, prefix="/templates", tags=["Templates"])
api_router.include_router(queue.router, prefix="/queue", tags=["Queue"])

internal_router = APIRouter()
internal_router.include_router(internal.router, prefix="/internal/v1", tags=["Internal Notifications"])
