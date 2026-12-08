"""Authentication and E2EE key-bundle REST endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, status

from app.api.deps import AppServices, get_current_user, get_services
from app.models.domain import User
from app.models.schemas import LoginRequest, RegisterRequest

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Register a new internal user and return signed token plus E2EE key bundle."""
    user, token = services.auth.register_user(
        username=payload.username,
        password=payload.password,
        display_name=payload.display_name,
        department=payload.department,
        title=payload.title,
        bio=payload.bio,
        public_key=payload.public_key,
        encrypted_private_key=payload.encrypted_private_key,
        key_wrap_salt=payload.key_wrap_salt,
        key_wrap_nonce=payload.key_wrap_nonce,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user.to_public_dict(),
        "key_bundle": user.to_key_bundle(),
    }


@router.post("/login")
def login(
    payload: LoginRequest,
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Authenticate credentials and return signed token plus encrypted E2EE key bundle."""
    user, token = services.auth.login(payload.username, payload.password)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user.to_public_dict(),
        "key_bundle": user.to_key_bundle(),
    }


@router.get("/key-bundle")
def get_key_bundle(current_user: User = Depends(get_current_user)) -> dict[str, str]:
    """Return the current user's encrypted private key bundle for client unlock."""
    return current_user.to_key_bundle()
