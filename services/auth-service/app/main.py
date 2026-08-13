from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from sqlalchemy import create_engine

from app.core.config import settings
from app.models.base import Base
import app.models  # noqa: F401
from app.api.v1.router import api_router
from app.middleware.correlation_id import CorrelationIdMiddleware
from app.middleware.request_logging import RequestLoggingMiddleware


@asynccontextmanager
async def lifespan(_: FastAPI):
    engine = create_engine(settings.DATABASE_URL)
    Base.metadata.create_all(bind=engine)
    engine.dispose()
    yield


def create_app() -> FastAPI:
    application = FastAPI(
        title=settings.PROJECT_NAME,
        description="ECWF Authentication and Registration Microservice",
        version=settings.VERSION,
        openapi_url=f"{settings.API_V1_STR}/openapi.json",
        lifespan=lifespan,
    )

    application.add_middleware(CorrelationIdMiddleware)
    application.add_middleware(RequestLoggingMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(api_router, prefix=settings.API_V1_STR)

    @application.get("/health", openapi_extra={"security": []})
    def health_check():
        return {"service": "auth-service", "status": "healthy"}

    def custom_openapi():
        if application.openapi_schema:
            return application.openapi_schema
        schema = get_openapi(
            title=settings.PROJECT_NAME,
            version=settings.VERSION,
            description=(
                "ECWF Authentication and Registration Microservice.\n\n"
                "Authentication is cookie-based: after a successful login the server sets an "
                "HTTP-only `access_token` cookie. Protected endpoints authenticate through that "
                "cookie (or an `authorization=Bearer <token>` query parameter). Swagger UI on a "
                "same-origin page automatically sends the cookie set by the login endpoint."
            ),
            routes=application.routes,
        )
        cookie_security = {"ECWFCookieAuth": []}
        for _path, methods in schema["paths"].items():
            for method in methods.values():
                if method.get("security") is None:
                    method["security"] = [cookie_security]
        schema["components"]["securitySchemes"]["ECWFCookieAuth"] = {
            "type": "apiKey",
            "in": "cookie",
            "name": settings.COOKIE_NAME_ACCESS_TOKEN,
        }
        application.openapi_schema = schema
        return schema

    application.openapi = custom_openapi

    return application


app = create_app()
