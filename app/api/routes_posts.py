"""Social feed, post, like, and comment REST endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, status

from app.api.deps import AppServices, get_current_user, get_services
from app.models.domain import User
from app.models.schemas import (
    CommentCreateRequest,
    CommentUpdateRequest,
    PostCreateRequest,
    PostUpdateRequest,
)

router = APIRouter(prefix="/api/v1/posts", tags=["Feed & Posts"])


@router.get("")
def list_feed(
    cursor: int = Query(default=0, ge=0),
    limit: int = Query(default=10, ge=1, le=50),
    tag: str | None = Query(default=None),
    author_id: str | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Return a cursor-paginated feed slice backed by a Python generator."""
    return services.feed.get_feed_page(
        current_user=current_user,
        cursor=cursor,
        limit=limit,
        tag=tag,
        author_id=author_id,
    )


@router.post("", status_code=status.HTTP_201_CREATED)
def create_post(
    payload: PostCreateRequest,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Publish a new feed post."""
    post = services.feed.create_post(
        title=payload.title,
        content=payload.content,
        tags=payload.tags,
        pinned=payload.pinned,
        current_user=current_user,
    )
    return post.to_dict()


@router.patch("/{post_id}")
def update_post(
    post_id: str,
    payload: PostUpdateRequest,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Edit an existing post (post owner or administrator only)."""
    post = services.feed.update_post(
        post_id=post_id,
        title=payload.title,
        content=payload.content,
        tags=payload.tags,
        current_user=current_user,
    )
    return post.to_dict()


@router.delete("/{post_id}")
def delete_post(
    post_id: str,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, bool]:
    """Delete a post (enforces owner or moderator/admin via decorator)."""
    deleted = services.feed.delete_post(post_id, current_user=current_user)
    return {"deleted": deleted}


@router.post("/{post_id}/like")
def toggle_like(
    post_id: str,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Toggle like state for the authenticated user on a post."""
    return services.feed.toggle_like(post_id, current_user=current_user)


@router.get("/{post_id}/comments")
def list_comments(
    post_id: str,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> list[dict[str, Any]]:
    """Return comments for a post."""
    return services.feed.list_comments(post_id, current_user=current_user)


@router.post("/{post_id}/comments", status_code=status.HTTP_201_CREATED)
def add_comment(
    post_id: str,
    payload: CommentCreateRequest,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Add a new comment to a post."""
    comment = services.feed.add_comment(
        post_id,
        payload.content,
        current_user=current_user,
    )
    return comment.to_dict()


@router.patch("/{post_id}/comments/{comment_id}")
def update_comment(
    post_id: str,
    comment_id: str,
    payload: CommentUpdateRequest,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Edit an existing comment (comment author only)."""
    comment = services.feed.update_comment(
        post_id=post_id,
        comment_id=comment_id,
        content=payload.content,
        current_user=current_user,
    )
    return comment.to_dict()


@router.delete("/{post_id}/comments/{comment_id}")
def delete_comment(
    post_id: str,
    comment_id: str,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Delete a comment (comment author, moderator, or administrator)."""
    return services.feed.delete_comment(
        post_id=post_id,
        comment_id=comment_id,
        current_user=current_user,
    )
