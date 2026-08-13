from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine

from app.core.config import settings
from app.database.connection import Base
import app.models  # noqa: F401
from app.api.v1.router import api_router, internal_router
from app.middleware.correlation_id import CorrelationIdMiddleware


@asynccontextmanager
async def lifespan(_: FastAPI):
    engine = create_engine(settings.DATABASE_URL)
    Base.metadata.create_all(bind=engine)
    engine.dispose()
    yield


def create_app() -> FastAPI:
    application = FastAPI(
        title=settings.PROJECT_NAME,
        description="ECWF Tenant and Organization Management Microservice",
        version=settings.VERSION,
        openapi_url=f"{settings.API_V1_STR}/openapi.json",
        lifespan=lifespan,
    )

    application.add_middleware(CorrelationIdMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(api_router, prefix=settings.API_V1_STR)
    application.include_router(
        internal_router, prefix="/internal/v1"
    )

    @application.get("/health")
    def health_check():
        return {"service": "tenant-service", "status": "healthy"}

    return application


app = create_app()
