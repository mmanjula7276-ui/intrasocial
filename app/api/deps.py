"""FastAPI dependencies and shared service container."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, Header, Request

from app.core.security import AuthenticationError, verify_access_token
from app.db.database import Database
from app.models.domain import User
from app.services.auth_service import AuthService
from app.services.feed_service import FeedService
from app.services.integration_service import IntegrationService
from app.services.message_service import MessageService


@dataclass
class AppServices:
    """Container holding initialized application services."""

    db: Database
    auth: AuthService
    feed: FeedService
    messages: MessageService
    integrations: IntegrationService


def get_services(request: Request) -> AppServices:
    """Retrieve the AppServices container attached to FastAPI app.state."""
    return request.app.state.services


def get_current_user(
    authorization: str | None = Header(default=None),
    services: AppServices = Depends(get_services),
) -> User:
    """Validate Bearer token header and return the authenticated active User."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise AuthenticationError("Missing Bearer authentication token.")
    token = authorization.split(" ", 1)[1].strip()
    claims = verify_access_token(token, services.auth.token_secret)
    user = services.auth.get_user_by_id(claims["sub"])
    if user is None or not user.is_active:
        raise AuthenticationError("Authenticated user no longer exists or is inactive.")
    return user
