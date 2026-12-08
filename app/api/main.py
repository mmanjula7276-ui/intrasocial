"""FastAPI application factory and exception handlers for IntraSocial."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.deps import AppServices
from app.api.routes_auth import router as auth_router
from app.api.routes_integrations import router as integrations_router
from app.api.routes_messages import router as messages_router
from app.api.routes_posts import router as posts_router
from app.api.routes_users import router as users_router
from app.core.security import AuthenticationError, AuthorizationError
from app.db.database import Database, get_database
from app.services.auth_service import AuthService
from app.services.feed_service import FeedService
from app.services.integration_service import IntegrationService
from app.services.message_service import MessageService


def create_app(
    db_path: Path | str | None = None,
    token_secret: str | None = None,
    seed_data: bool = True,
) -> FastAPI:
    """Create and configure the IntraSocial FastAPI application."""
    app = FastAPI(
        title="IntraSocial REST API",
        description="LAN-based internal social media platform with E2EE direct messaging.",
        version="1.0.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    if db_path is not None:
        db = Database(db_path)
        db.init_schema()
        if seed_data:
            db.seed_defaults()
    else:
        db = get_database()

    auth_service = AuthService(db, token_secret=token_secret)
    feed_service = FeedService(db)
    message_service = MessageService(db)
    integration_service = IntegrationService(db, feed_service)

    app.state.services = AppServices(
        db=db,
        auth=auth_service,
        feed=feed_service,
        messages=message_service,
        integrations=integration_service,
    )

    @app.exception_handler(AuthenticationError)
    async def auth_error_handler(_: Request, exc: AuthenticationError) -> JSONResponse:
        return JSONResponse(status_code=401, content={"detail": str(exc)})

    @app.exception_handler(AuthorizationError)
    async def authz_error_handler(_: Request, exc: AuthorizationError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    @app.exception_handler(LookupError)
    async def not_found_handler(_: Request, exc: LookupError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(ValueError)
    async def validation_handler(_: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    app.include_router(auth_router)
    app.include_router(users_router)
    app.include_router(posts_router)
    app.include_router(messages_router)
    app.include_router(integrations_router)

    return app


app = create_app()
