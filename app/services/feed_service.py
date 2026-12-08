"""Generator-driven social feed, post, like, and comment services."""

from __future__ import annotations

import json
import uuid
from typing import Any, Iterator

from app.core.decorators import audit_action, require_auth, require_owner_or_admin
from app.core.security import AuthorizationError
from app.db.database import Database
from app.models.domain import Comment, Post, User, utc_now_iso


class FeedService:
    """Manages posts, comments, likes, and lazy generator-based feed pagination."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def stream_feed_batches(
        self,
        viewer_id: str,
        batch_size: int = 10,
        tag_filter: str | None = None,
        author_id: str | None = None,
    ) -> Iterator[list[Post]]:
        """Yield feed posts in fixed-size batches using lazy keyset/offset streaming."""
        size = max(1, min(batch_size, 50))
        offset = 0
        clean_tag = tag_filter.strip().lower().lstrip("#") if tag_filter else None

        while True:
            where_clauses: list[str] = []
            params: list[Any] = [viewer_id]

            if author_id:
                where_clauses.append("p.author_id = ?")
                params.append(author_id)
            if clean_tag:
                where_clauses.append("lower(p.tags) LIKE ?")
                params.append(f'%"{clean_tag}"%')

            where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
            params.extend([size, offset])

            sql = f"""
                SELECT
                    p.post_id,
                    p.author_id,
                    u.username AS author_username,
                    u.display_name AS author_name,
                    u.department AS author_department,
                    p.title,
                    p.content,
                    p.tags,
                    p.pinned,
                    p.created_at,
                    p.updated_at,
                    p.seq,
                    (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.post_id) AS likes_count,
                    EXISTS(
                        SELECT 1 FROM post_likes pl2
                        WHERE pl2.post_id = p.post_id AND pl2.user_id = ?
                    ) AS liked_by_me,
                    (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.post_id) AS comments_count
                FROM posts p
                JOIN users u ON u.user_id = p.author_id
                {where_sql}
                ORDER BY p.pinned DESC, p.seq DESC
                LIMIT ? OFFSET ?
            """
            with self.db.connection() as conn:
                rows = conn.execute(sql, params).fetchall()

            if not rows:
                break

            yield [Post.from_row(r) for r in rows]
            if len(rows) < size:
                break
            offset += size

    def iter_feed_posts(
        self,
        viewer_id: str,
        batch_size: int = 10,
        tag_filter: str | None = None,
        author_id: str | None = None,
    ) -> Iterator[Post]:
        """Yield individual Post objects lazily across feed batches."""
        for batch in self.stream_feed_batches(
            viewer_id=viewer_id,
            batch_size=batch_size,
            tag_filter=tag_filter,
            author_id=author_id,
        ):
            for post in batch:
                yield post

    @require_auth
    def get_feed_page(
        self,
        *,
        current_user: User,
        cursor: int = 0,
        limit: int = 10,
        tag: str | None = None,
        author_id: str | None = None,
    ) -> dict[str, Any]:
        """Return one paginated slice of the feed using the generator pipeline."""
        page_size = max(1, min(limit, 50))
        start_index = max(0, cursor)
        stream = self.iter_feed_posts(
            viewer_id=current_user.user_id,
            batch_size=page_size,
            tag_filter=tag,
            author_id=author_id,
        )

        # Advance lazily to cursor without materializing earlier pages.
        skipped = 0
        while skipped < start_index:
            if next(stream, None) is None:
                return {"items": [], "next_cursor": None, "has_more": False}
            skipped += 1

        items: list[dict[str, Any]] = []
        for _ in range(page_size):
            post = next(stream, None)
            if post is None:
                break
            items.append(post.to_dict())

        has_more = next(stream, None) is not None
        next_cursor = start_index + len(items) if has_more else None
        return {
            "items": items,
            "next_cursor": next_cursor,
            "has_more": has_more,
        }

    @require_auth
    @audit_action("post.create")
    def create_post(
        self,
        title: str,
        content: str,
        tags: list[str] | None = None,
        pinned: bool = False,
        *,
        current_user: User,
    ) -> Post:
        """Create a new feed post authored by the authenticated user."""
        allow_pin = pinned and current_user.can_moderate()
        now = utc_now_iso()
        post = Post(
            post_id=str(uuid.uuid4()),
            author_id=current_user.user_id,
            author_username=current_user.username,
            author_name=current_user.display_name,
            author_department=current_user.department,
            title=title,
            content=content,
            tags=tags or [],
            pinned=allow_pin,
            created_at=now,
        )

        with self.db.connection() as conn:
            next_seq = conn.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM posts").fetchone()[0]
            conn.execute(
                """
                INSERT INTO posts (post_id, author_id, title, content, tags, pinned, created_at, seq)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    post.post_id,
                    post.author_id,
                    post.title,
                    post.content,
                    json.dumps(post.tags),
                    1 if post.pinned else 0,
                    post.created_at,
                    next_seq,
                ),
            )
        return post

    def _fetch_post(self, post_id: str, viewer_id: str) -> Post:
        with self.db.connection() as conn:
            row = conn.execute(
                """
                SELECT
                    p.post_id,
                    p.author_id,
                    u.username AS author_username,
                    u.display_name AS author_name,
                    u.department AS author_department,
                    p.title,
                    p.content,
                    p.tags,
                    p.pinned,
                    p.created_at,
                    p.updated_at,
                    p.seq,
                    (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.post_id) AS likes_count,
                    EXISTS(
                        SELECT 1 FROM post_likes pl2
                        WHERE pl2.post_id = p.post_id AND pl2.user_id = ?
                    ) AS liked_by_me,
                    (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.post_id) AS comments_count
                FROM posts p
                JOIN users u ON u.user_id = p.author_id
                WHERE p.post_id = ?
                """,
                (viewer_id, post_id),
            ).fetchone()
            if row is None:
                raise LookupError("Post not found.")
            return Post.from_row(row)

    @require_auth
    @audit_action("post.update")
    def update_post(
        self,
        post_id: str,
        title: str,
        content: str,
        tags: list[str] | None = None,
        *,
        current_user: User,
    ) -> Post:
        """Update title, content, and tags of an existing post (owner or admin only)."""
        existing = self._fetch_post(post_id, current_user.user_id)
        if not existing.can_edit(current_user):
            raise AuthorizationError("Only the post owner or an administrator may edit this post.")

        updated_model = Post(
            post_id=existing.post_id,
            author_id=existing.author_id,
            author_username=existing.author_username,
            author_name=existing.author_name,
            author_department=existing.author_department,
            title=title,
            content=content,
            tags=tags if tags is not None else [],
            likes_count=existing.likes_count,
            liked_by_me=existing.liked_by_me,
            comments_count=existing.comments_count,
            pinned=existing.pinned,
            created_at=existing.created_at,
            updated_at=utc_now_iso(),
        )

        with self.db.connection() as conn:
            conn.execute(
                """
                UPDATE posts
                SET title = ?, content = ?, tags = ?, updated_at = ?
                WHERE post_id = ?
                """,
                (
                    updated_model.title,
                    updated_model.content,
                    json.dumps(updated_model.tags),
                    updated_model.updated_at,
                    post_id,
                ),
            )
        return self._fetch_post(post_id, current_user.user_id)

    def _get_post_owner(self, post_id: str, **_: Any) -> str | None:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT author_id FROM posts WHERE post_id = ?",
                (post_id,),
            ).fetchone()
            if row is None:
                raise LookupError("Post not found.")
            return row["author_id"]

    @require_auth
    @require_owner_or_admin(_get_post_owner)
    @audit_action("post.delete")
    def delete_post(self, post_id: str, *, current_user: User) -> bool:
        """Delete a post if current_user is the author or a moderator/admin."""
        with self.db.connection() as conn:
            cur = conn.execute("DELETE FROM posts WHERE post_id = ?", (post_id,))
            return cur.rowcount > 0

    @require_auth
    def toggle_like(self, post_id: str, *, current_user: User) -> dict[str, Any]:
        """Toggle a like on a post and return updated count and state."""
        with self.db.connection() as conn:
            exists = conn.execute(
                "SELECT 1 FROM posts WHERE post_id = ?",
                (post_id,),
            ).fetchone()
            if not exists:
                raise LookupError("Post not found.")

            liked = conn.execute(
                "SELECT 1 FROM post_likes WHERE post_id = ? AND user_id = ?",
                (post_id, current_user.user_id),
            ).fetchone()
            if liked:
                conn.execute(
                    "DELETE FROM post_likes WHERE post_id = ? AND user_id = ?",
                    (post_id, current_user.user_id),
                )
                now_liked = False
            else:
                conn.execute(
                    "INSERT INTO post_likes (post_id, user_id, created_at) VALUES (?, ?, ?)",
                    (post_id, current_user.user_id, utc_now_iso()),
                )
                now_liked = True

            total = conn.execute(
                "SELECT COUNT(*) FROM post_likes WHERE post_id = ?",
                (post_id,),
            ).fetchone()[0]
        return {"post_id": post_id, "likes_count": int(total), "liked_by_me": now_liked}

    @require_auth
    def list_comments(self, post_id: str, *, current_user: User) -> list[dict[str, Any]]:
        """List all comments on a post ordered chronologically."""
        with self.db.connection() as conn:
            exists = conn.execute(
                "SELECT 1 FROM posts WHERE post_id = ?",
                (post_id,),
            ).fetchone()
            if not exists:
                raise LookupError("Post not found.")

            rows = conn.execute(
                """
                SELECT
                    c.comment_id,
                    c.post_id,
                    c.author_id,
                    u.username AS author_username,
                    u.display_name AS author_name,
                    c.content,
                    c.created_at,
                    c.updated_at
                FROM comments c
                JOIN users u ON u.user_id = c.author_id
                WHERE c.post_id = ?
                ORDER BY c.created_at ASC
                """,
                (post_id,),
            ).fetchall()
        return [Comment.from_row(r).to_dict() for r in rows]

    @require_auth
    @audit_action("comment.create")
    def add_comment(self, post_id: str, content: str, *, current_user: User) -> Comment:
        """Add a comment to an existing post."""
        comment = Comment(
            comment_id=str(uuid.uuid4()),
            post_id=post_id,
            author_id=current_user.user_id,
            author_username=current_user.username,
            author_name=current_user.display_name,
            content=content,
            created_at=utc_now_iso(),
        )
        with self.db.connection() as conn:
            exists = conn.execute(
                "SELECT 1 FROM posts WHERE post_id = ?",
                (post_id,),
            ).fetchone()
            if not exists:
                raise LookupError("Post not found.")
            conn.execute(
                """
                INSERT INTO comments (comment_id, post_id, author_id, content, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    comment.comment_id,
                    comment.post_id,
                    comment.author_id,
                    comment.content,
                    comment.created_at,
                ),
            )
        return comment

    def _fetch_comment(self, post_id: str, comment_id: str) -> Comment:
        with self.db.connection() as conn:
            row = conn.execute(
                """
                SELECT
                    c.comment_id,
                    c.post_id,
                    c.author_id,
                    u.username AS author_username,
                    u.display_name AS author_name,
                    c.content,
                    c.created_at,
                    c.updated_at
                FROM comments c
                JOIN users u ON u.user_id = c.author_id
                WHERE c.comment_id = ? AND c.post_id = ?
                """,
                (comment_id, post_id),
            ).fetchone()
            if row is None:
                raise LookupError("Comment not found.")
            return Comment.from_row(row)

    @require_auth
    @audit_action("comment.update")
    def update_comment(
        self,
        post_id: str,
        comment_id: str,
        content: str,
        *,
        current_user: User,
    ) -> Comment:
        """Edit an existing comment (comment author only)."""
        existing = self._fetch_comment(post_id, comment_id)
        if not existing.can_edit(current_user):
            raise AuthorizationError("Only the comment author may edit this comment.")

        updated_at = utc_now_iso()
        updated_model = Comment(
            comment_id=existing.comment_id,
            post_id=existing.post_id,
            author_id=existing.author_id,
            author_username=existing.author_username,
            author_name=existing.author_name,
            content=content,
            created_at=existing.created_at,
            updated_at=updated_at,
        )
        with self.db.connection() as conn:
            conn.execute(
                """
                UPDATE comments
                SET content = ?, updated_at = ?
                WHERE comment_id = ? AND post_id = ?
                """,
                (updated_model.content, updated_model.updated_at, comment_id, post_id),
            )
        return self._fetch_comment(post_id, comment_id)

    def _get_comment_owner(self, post_id: str, comment_id: str, **_: Any) -> str | None:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT author_id FROM comments WHERE comment_id = ? AND post_id = ?",
                (comment_id, post_id),
            ).fetchone()
            if row is None:
                raise LookupError("Comment not found.")
            return row["author_id"]

    @require_auth
    @require_owner_or_admin(_get_comment_owner)
    @audit_action("comment.delete")
    def delete_comment(
        self,
        post_id: str,
        comment_id: str,
        *,
        current_user: User,
    ) -> dict[str, Any]:
        """Delete a comment (comment author, moderator, or administrator)."""
        with self.db.connection() as conn:
            cur = conn.execute(
                "DELETE FROM comments WHERE comment_id = ? AND post_id = ?",
                (comment_id, post_id),
            )
            remaining = conn.execute(
                "SELECT COUNT(*) FROM comments WHERE post_id = ?",
                (post_id,),
            ).fetchone()[0]
        return {
            "deleted": cur.rowcount > 0,
            "post_id": post_id,
            "comments_count": int(remaining),
        }
