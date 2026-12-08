"""OOP domain entities: User, Post, Comment, and Message."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from app.core.security import key_fingerprint, verify_password

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Role(str, Enum):
    """Access control roles for IntraSocial users."""

    MEMBER = "member"
    MODERATOR = "moderator"
    ADMIN = "admin"


@dataclass
class User:
    """Represents an internal social network member with E2EE identity keys."""

    user_id: str
    username: str
    display_name: str
    department: str
    title: str
    bio: str
    role: Role
    password_hash: str
    password_salt: str
    public_key: str
    encrypted_private_key: str
    key_wrap_salt: str
    key_wrap_nonce: str
    is_active: bool = True
    created_at: str = field(default_factory=utc_now_iso)
    last_seen: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.username = self.username.strip().lower()
        if not USERNAME_RE.match(self.username):
            raise ValueError(
                "Username must be 3-32 characters using letters, numbers, '.', '_', or '-'."
            )
        if not self.display_name.strip():
            raise ValueError("Display name cannot be empty.")
        if not isinstance(self.role, Role):
            self.role = Role(str(self.role).lower())

    def check_password(self, password: str) -> bool:
        """Verify candidate plaintext password against stored PBKDF2 hash."""
        return verify_password(password, self.password_hash, self.password_salt)

    def has_role(self, *roles: Role | str) -> bool:
        """Return True if the user holds any of the provided roles."""
        allowed = {r.value if isinstance(r, Role) else str(r).lower() for r in roles}
        return self.role.value in allowed

    def can_moderate(self) -> bool:
        """Return True for moderators and administrators."""
        return self.role in {Role.MODERATOR, Role.ADMIN}

    @property
    def fingerprint(self) -> str:
        """Short public key verification fingerprint."""
        return key_fingerprint(self.public_key)

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize public-safe profile fields (never exposes password or private key)."""
        return {
            "user_id": self.user_id,
            "username": self.username,
            "display_name": self.display_name,
            "department": self.department,
            "title": self.title,
            "bio": self.bio,
            "role": self.role.value,
            "public_key": self.public_key,
            "key_fingerprint": self.fingerprint,
            "is_active": self.is_active,
            "created_at": self.created_at,
            "last_seen": self.last_seen,
        }

    def to_key_bundle(self) -> dict[str, str]:
        """Return encrypted private key bundle for client-side unlock on login."""
        return {
            "public_key": self.public_key,
            "encrypted_private_key": self.encrypted_private_key,
            "key_wrap_salt": self.key_wrap_salt,
            "key_wrap_nonce": self.key_wrap_nonce,
        }

    @classmethod
    def from_row(cls, row: Any) -> User:
        """Hydrate a User entity from a SQLite row mapping."""
        return cls(
            user_id=row["user_id"],
            username=row["username"],
            display_name=row["display_name"],
            department=row["department"],
            title=row["title"],
            bio=row["bio"],
            role=Role(row["role"]),
            password_hash=row["password_hash"],
            password_salt=row["password_salt"],
            public_key=row["public_key"],
            encrypted_private_key=row["encrypted_private_key"],
            key_wrap_salt=row["key_wrap_salt"],
            key_wrap_nonce=row["key_wrap_nonce"],
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
            last_seen=row["last_seen"],
        )


@dataclass
class Post:
    """Represents an internal feed post authored by a User."""

    post_id: str
    author_id: str
    author_username: str
    author_name: str
    author_department: str
    title: str
    content: str
    tags: list[str] = field(default_factory=list)
    likes_count: int = 0
    liked_by_me: bool = False
    comments_count: int = 0
    pinned: bool = False
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str | None = None

    def __post_init__(self) -> None:
        self.title = self.title.strip()
        self.content = self.content.strip()
        if not self.title:
            raise ValueError("Post title cannot be empty.")
        if not self.content:
            raise ValueError("Post content cannot be empty.")
        cleaned_tags: list[str] = []
        for tag in self.tags:
            t = tag.strip().lower().lstrip("#")
            if t and t not in cleaned_tags:
                cleaned_tags.append(t)
        self.tags = cleaned_tags[:6]

    def can_edit(self, user: User) -> bool:
        """Return True if the given user is the post owner or an administrator."""
        return self.author_id == user.user_id or user.role == Role.ADMIN

    def can_delete(self, user: User) -> bool:
        """Return True if the given user is allowed to delete this post."""
        return self.author_id == user.user_id or user.can_moderate()

    def to_dict(self) -> dict[str, Any]:
        """Serialize post for API responses."""
        return {
            "post_id": self.post_id,
            "author_id": self.author_id,
            "author_username": self.author_username,
            "author_name": self.author_name,
            "author_department": self.author_department,
            "title": self.title,
            "content": self.content,
            "tags": self.tags,
            "likes_count": self.likes_count,
            "liked_by_me": self.liked_by_me,
            "comments_count": self.comments_count,
            "pinned": self.pinned,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_row(cls, row: Any) -> Post:
        """Hydrate a Post entity from a SQLite row mapping."""
        raw_tags = row["tags"] or "[]"
        tags = json.loads(raw_tags) if isinstance(raw_tags, str) else list(raw_tags)
        return cls(
            post_id=row["post_id"],
            author_id=row["author_id"],
            author_username=row["author_username"],
            author_name=row["author_name"],
            author_department=row["author_department"],
            title=row["title"],
            content=row["content"],
            tags=tags,
            likes_count=int(row["likes_count"]),
            liked_by_me=bool(row["liked_by_me"]) if "liked_by_me" in row.keys() else False,
            comments_count=int(row["comments_count"]),
            pinned=bool(row["pinned"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"] if "updated_at" in row.keys() else None,
        )


@dataclass
class Comment:
    """Represents a threaded reply on a Post."""

    comment_id: str
    post_id: str
    author_id: str
    author_username: str
    author_name: str
    content: str
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str | None = None

    def __post_init__(self) -> None:
        self.content = self.content.strip()
        if not self.content:
            raise ValueError("Comment content cannot be empty.")

    def can_edit(self, user: User) -> bool:
        """Return True only if the given user is the comment author."""
        return self.author_id == user.user_id

    def can_delete(self, user: User) -> bool:
        """Return True if the given user is allowed to delete this comment."""
        return self.author_id == user.user_id or user.can_moderate()

    def to_dict(self) -> dict[str, Any]:
        """Serialize comment for API responses."""
        return {
            "comment_id": self.comment_id,
            "post_id": self.post_id,
            "author_id": self.author_id,
            "author_username": self.author_username,
            "author_name": self.author_name,
            "content": self.content,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "is_edited": bool(self.updated_at),
        }

    @classmethod
    def from_row(cls, row: Any) -> Comment:
        """Hydrate a Comment entity from a SQLite row mapping."""
        return cls(
            comment_id=row["comment_id"],
            post_id=row["post_id"],
            author_id=row["author_id"],
            author_username=row["author_username"],
            author_name=row["author_name"],
            content=row["content"],
            created_at=row["created_at"],
            updated_at=row["updated_at"] if "updated_at" in row.keys() else None,
        )


@dataclass
class Message:
    """Represents an end-to-end encrypted direct message (ciphertext-only on server)."""

    message_id: str
    sender_id: str
    recipient_id: str
    ciphertext: str
    nonce: str
    sender_public_key: str
    created_at: str = field(default_factory=utc_now_iso)
    is_read: bool = False

    def __post_init__(self) -> None:
        if self.sender_id == self.recipient_id:
            raise ValueError("Sender and recipient must be different users.")
        if not self.ciphertext or not self.nonce:
            raise ValueError("Encrypted message requires ciphertext and nonce.")

    def involves(self, user_id: str) -> bool:
        """Return True if user_id is either sender or recipient."""
        return user_id in {self.sender_id, self.recipient_id}

    def to_dict(self) -> dict[str, Any]:
        """Serialize encrypted message envelope for API transport."""
        return {
            "message_id": self.message_id,
            "sender_id": self.sender_id,
            "recipient_id": self.recipient_id,
            "ciphertext": self.ciphertext,
            "nonce": self.nonce,
            "sender_public_key": self.sender_public_key,
            "created_at": self.created_at,
            "is_read": self.is_read,
        }

    @classmethod
    def from_row(cls, row: Any) -> Message:
        """Hydrate a Message entity from a SQLite row mapping."""
        return cls(
            message_id=row["message_id"],
            sender_id=row["sender_id"],
            recipient_id=row["recipient_id"],
            ciphertext=row["ciphertext"],
            nonce=row["nonce"],
            sender_public_key=row["sender_public_key"],
            created_at=row["created_at"],
            is_read=bool(row["is_read"]),
        )
