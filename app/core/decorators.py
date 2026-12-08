"""Python decorators for authentication, RBAC access control, and security auditing."""

from __future__ import annotations

import functools
import inspect
import logging
from typing import Any, Callable

from app.core.security import AuthenticationError, AuthorizationError

logger = logging.getLogger("intrasocial.security")


def require_auth(func: Callable[..., Any]) -> Callable[..., Any]:
    """Enforce that an active, authenticated User is passed as `current_user`."""

    @functools.wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        user = kwargs.get("current_user")
        if user is None:
            raise AuthenticationError("Authentication required to perform this action.")
        if not getattr(user, "is_active", False):
            raise AuthenticationError("User account is deactivated.")
        return func(*args, **kwargs)

    @functools.wraps(func)
    async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
        user = kwargs.get("current_user")
        if user is None:
            raise AuthenticationError("Authentication required to perform this action.")
        if not getattr(user, "is_active", False):
            raise AuthenticationError("User account is deactivated.")
        return await func(*args, **kwargs)

    return async_wrapper if inspect.iscoroutinefunction(func) else sync_wrapper


def require_role(*allowed_roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Enforce role-based access control on `current_user`."""
    normalized = {str(r).lower() for r in allowed_roles}

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = kwargs.get("current_user")
            if user is None:
                raise AuthenticationError("Authentication required.")
            if not getattr(user, "is_active", False):
                raise AuthenticationError("User account is deactivated.")
            role_val = getattr(user.role, "value", str(user.role)).lower()
            if role_val not in normalized:
                raise AuthorizationError(
                    f"Access denied. Required role: {', '.join(sorted(normalized))}."
                )
            return func(*args, **kwargs)

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = kwargs.get("current_user")
            if user is None:
                raise AuthenticationError("Authentication required.")
            if not getattr(user, "is_active", False):
                raise AuthenticationError("User account is deactivated.")
            role_val = getattr(user.role, "value", str(user.role)).lower()
            if role_val not in normalized:
                raise AuthorizationError(
                    f"Access denied. Required role: {', '.join(sorted(normalized))}."
                )
            return await func(*args, **kwargs)

        return async_wrapper if inspect.iscoroutinefunction(func) else sync_wrapper

    return decorator


def require_owner_or_admin(owner_id_getter: Callable[..., str | None]) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Verify that `current_user` owns the target resource or holds admin/moderator role."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = kwargs.get("current_user")
            if user is None:
                raise AuthenticationError("Authentication required.")
            owner_id = owner_id_getter(*args, **kwargs)
            role_val = getattr(user.role, "value", str(user.role)).lower()
            if owner_id != user.user_id and role_val not in {"admin", "moderator"}:
                raise AuthorizationError("Only the owner or an administrator may perform this action.")
            return func(*args, **kwargs)

        return wrapper

    return decorator


def audit_action(action_name: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Record structured audit log entries for sensitive operations without logging secrets."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = kwargs.get("current_user")
            actor = getattr(user, "username", "anonymous")
            try:
                result = func(*args, **kwargs)
                logger.info("AUDIT action=%s actor=%s status=success", action_name, actor)
                return result
            except Exception as exc:
                logger.warning(
                    "AUDIT action=%s actor=%s status=failure reason=%s",
                    action_name,
                    actor,
                    type(exc).__name__,
                )
                raise

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = kwargs.get("current_user")
            actor = getattr(user, "username", "anonymous")
            try:
                result = await func(*args, **kwargs)
                logger.info("AUDIT action=%s actor=%s status=success", action_name, actor)
                return result
            except Exception as exc:
                logger.warning(
                    "AUDIT action=%s actor=%s status=failure reason=%s",
                    action_name,
                    actor,
                    type(exc).__name__,
                )
                raise

        return async_wrapper if inspect.iscoroutinefunction(func) else sync_wrapper

    return decorator
