from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import structlog
from fastapi import APIRouter, FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from voiceguard.api.calls import router as calls_router
from voiceguard.api.health import router as health_router
from voiceguard.api.reports import router as reports_router
from voiceguard.config import Settings, get_settings
from voiceguard.logging import configure_logging
from voiceguard.storage.database import create_engine_and_sessionmaker

logger = structlog.get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Manage application startup and shutdown lifecycle."""
    settings: Settings = app.state.settings
    configure_logging(settings.LOG_LEVEL)

    engine, session_factory = create_engine_and_sessionmaker(
        database_url=str(settings.DATABASE_URL),
        pool_size=settings.DB_POOL_SIZE,
        max_overflow=settings.DB_MAX_OVERFLOW,
    )
    app.state.db_engine = engine
    app.state.db_session_factory = session_factory

    logger.info("application_started", env=settings.APP_ENV, version=settings.APP_VERSION)
    try:
        yield
    finally:
        await engine.dispose()
        logger.info("application_stopped")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    resolved_settings = settings or get_settings()

    app = FastAPI(
        title=resolved_settings.APP_NAME,
        version=resolved_settings.APP_VERSION,
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Request validation failed",
                    "details": exc.errors(),
                }
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled_exception", path=str(request.url.path))
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": {
                    "code": "INTERNAL_SERVER_ERROR",
                    "message": "An unexpected internal error occurred",
                }
            },
        )

    app.include_router(health_router)

    api_v1_router = APIRouter(prefix=resolved_settings.API_V1_PREFIX)
    api_v1_router.include_router(calls_router)
    api_v1_router.include_router(reports_router)
    app.include_router(api_v1_router)

    return app


def get_app() -> FastAPI:
    """Entrypoint factory for ASGI servers."""
    return create_app()
