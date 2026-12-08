"""User profile, LAN directory, and role administration endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query

from app.api.deps import AppServices, get_current_user, get_services
from app.models.domain import User
from app.models.schemas import ProfileUpdateRequest, RoleUpdateRequest

router = APIRouter(prefix="/api/v1/users", tags=["Users & Directory"])


@router.get("/me")
def read_me(current_user: User = Depends(get_current_user)) -> dict[str, Any]:
    """Return the authenticated user's public profile."""
    return current_user.to_public_dict()


@router.patch("/me")
def update_me(
    payload: ProfileUpdateRequest,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Update the authenticated user's profile fields."""
    updated = services.auth.update_own_profile(
        current_user=current_user,
        display_name=payload.display_name,
        department=payload.department,
        title=payload.title,
        bio=payload.bio,
    )
    return updated.to_public_dict()


@router.get("")
def list_users(
    search: str = Query(default="", max_length=64),
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> list[dict[str, Any]]:
    """List directory members with their public keys and verification fingerprints."""
    return services.auth.list_directory(current_user=current_user, search=search)


@router.get("/{user_id}")
def get_user(
    user_id: str,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Fetch a single member's public profile and E2EE public key."""
    _ = current_user
    user = services.auth.get_user_by_id(user_id)
    if not user:
        raise LookupError("User not found.")
    return user.to_public_dict()


@router.patch("/{user_id}/role")
def update_role(
    user_id: str,
    payload: RoleUpdateRequest,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Admin-only endpoint to update a user's role or active status."""
    updated = services.auth.update_user_role(
        target_user_id=user_id,
        role=payload.role,
        is_active=payload.is_active,
        current_user=current_user,
    )
    return updated.to_public_dict()
