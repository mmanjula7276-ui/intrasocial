"""Authentication, user profile, and RBAC directory services."""

from __future__ import annotations

import uuid
from typing import Any

from app.config import TOKEN_TTL_SECONDS, get_token_secret
from app.core.decorators import audit_action, require_auth, require_role
from app.core.security import (
    AuthenticationError,
    create_access_token,
    encrypt_private_key,
    generate_e2ee_keypair,
    hash_password,
)
from app.db.database import Database
from app.models.domain import Role, User, utc_now_iso


class AuthService:
    """Manages user registration, credential verification, profiles, and roles."""

    def __init__(self, db: Database, token_secret: str | None = None) -> None:
        self.db = db
        self.token_secret = token_secret or get_token_secret()

    def register_user(
        self,
        username: str,
        password: str,
        display_name: str,
        department: str = "Engineering",
        title: str = "Team Member",
        bio: str = "",
        public_key: str | None = None,
        encrypted_private_key: str | None = None,
        key_wrap_salt: str | None = None,
        key_wrap_nonce: str | None = None,
    ) -> tuple[User, str]:
        """Create a new member account with E2EE keys and return (User, access_token)."""
        clean_username = username.strip().lower()
        pw_hash, pw_salt = hash_password(password)

        if not (public_key and encrypted_private_key and key_wrap_salt and key_wrap_nonce):
            pub_b64, priv_raw = generate_e2ee_keypair()
            wrapped = encrypt_private_key(priv_raw, password)
            public_key = pub_b64
            encrypted_private_key = wrapped["encrypted_private_key"]
            key_wrap_salt = wrapped["key_wrap_salt"]
            key_wrap_nonce = wrapped["key_wrap_nonce"]

        now = utc_now_iso()
        user = User(
            user_id=str(uuid.uuid4()),
            username=clean_username,
            display_name=display_name.strip(),
            department=department.strip() or "General",
            title=title.strip() or "Team Member",
            bio=bio.strip(),
            role=Role.MEMBER,
            password_hash=pw_hash,
            password_salt=pw_salt,
            public_key=public_key,
            encrypted_private_key=encrypted_private_key,
            key_wrap_salt=key_wrap_salt,
            key_wrap_nonce=key_wrap_nonce,
            is_active=True,
            created_at=now,
            last_seen=now,
        )

        with self.db.connection() as conn:
            existing = conn.execute(
                "SELECT 1 FROM users WHERE username = ?",
                (user.username,),
            ).fetchone()
            if existing:
                raise ValueError(f"Username '{user.username}' is already taken.")

            conn.execute(
                """
                INSERT INTO users (
                    user_id, username, display_name, department, title, bio, role,
                    password_hash, password_salt, public_key,
                    encrypted_private_key, key_wrap_salt, key_wrap_nonce,
                    is_active, created_at, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    user.user_id,
                    user.username,
                    user.display_name,
                    user.department,
                    user.title,
                    user.bio,
                    user.role.value,
                    user.password_hash,
                    user.password_salt,
                    user.public_key,
                    user.encrypted_private_key,
                    user.key_wrap_salt,
                    user.key_wrap_nonce,
                    user.created_at,
                    user.last_seen,
                ),
            )

        token = create_access_token(
            user_id=user.user_id,
            username=user.username,
            role=user.role.value,
            secret=self.token_secret,
            ttl_seconds=TOKEN_TTL_SECONDS,
        )
        return user, token

    def login(self, username: str, password: str) -> tuple[User, str]:
        """Authenticate username and password, returning (User, access_token)."""
        clean_username = username.strip().lower()
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (clean_username,),
            ).fetchone()
            if row is None:
                raise AuthenticationError("Invalid username or password.")
            user = User.from_row(row)
            if not user.is_active:
                raise AuthenticationError("Account has been deactivated by an administrator.")
            if not user.check_password(password):
                raise AuthenticationError("Invalid username or password.")

            now = utc_now_iso()
            conn.execute(
                "UPDATE users SET last_seen = ? WHERE user_id = ?",
                (now, user.user_id),
            )
            user.last_seen = now

        token = create_access_token(
            user_id=user.user_id,
            username=user.username,
            role=user.role.value,
            secret=self.token_secret,
            ttl_seconds=TOKEN_TTL_SECONDS,
        )
        return user, token

    def get_user_by_id(self, user_id: str) -> User | None:
        """Fetch a User entity by user_id."""
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            return User.from_row(row) if row else None

    @require_auth
    def list_directory(self, *, current_user: User, search: str = "") -> list[dict[str, Any]]:
        """List active directory members with public profiles and E2EE public keys."""
        term = f"%{search.strip().lower()}%"
        with self.db.connection() as conn:
            if search.strip():
                rows = conn.execute(
                    """
                    SELECT * FROM users
                    WHERE lower(username) LIKE ?
                       OR lower(display_name) LIKE ?
                       OR lower(department) LIKE ?
                    ORDER BY display_name ASC
                    """,
                    (term, term, term),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM users ORDER BY display_name ASC"
                ).fetchall()
        return [User.from_row(r).to_public_dict() for r in rows]

    @require_auth
    @audit_action("profile.update")
    def update_own_profile(
        self,
        *,
        current_user: User,
        display_name: str | None = None,
        department: str | None = None,
        title: str | None = None,
        bio: str | None = None,
    ) -> User:
        """Update profile attributes for the authenticated user."""
        new_name = display_name.strip() if display_name is not None else current_user.display_name
        new_dept = department.strip() if department is not None else current_user.department
        new_title = title.strip() if title is not None else current_user.title
        new_bio = bio.strip() if bio is not None else current_user.bio
        if not new_name:
            raise ValueError("Display name cannot be empty.")

        now = utc_now_iso()
        with self.db.connection() as conn:
            conn.execute(
                """
                UPDATE users
                SET display_name = ?, department = ?, title = ?, bio = ?, last_seen = ?
                WHERE user_id = ?
                """,
                (new_name, new_dept, new_title, new_bio, now, current_user.user_id),
            )
            row = conn.execute(
                "SELECT * FROM users WHERE user_id = ?",
                (current_user.user_id,),
            ).fetchone()
        return User.from_row(row)

    @require_auth
    @require_role("admin")
    @audit_action("admin.role_update")
    def update_user_role(
        self,
        target_user_id: str,
        role: str,
        is_active: bool,
        *,
        current_user: User,
    ) -> User:
        """Administrator-only update for user role and active status."""
        validated_role = Role(role.lower())
        if target_user_id == current_user.user_id and not is_active:
            raise ValueError("Administrators cannot deactivate their own account.")

        with self.db.connection() as conn:
            existing = conn.execute(
                "SELECT 1 FROM users WHERE user_id = ?",
                (target_user_id,),
            ).fetchone()
            if not existing:
                raise LookupError("Target user not found.")
            conn.execute(
                "UPDATE users SET role = ?, is_active = ? WHERE user_id = ?",
                (validated_role.value, 1 if is_active else 0, target_user_id),
            )
            row = conn.execute(
                "SELECT * FROM users WHERE user_id = ?",
                (target_user_id,),
            ).fetchone()
        return User.from_row(row)
