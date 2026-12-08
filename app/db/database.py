"""SQLite database management, schema initialization, and initial LAN seed data."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from app.config import DB_PATH, ensure_data_dir
from app.core.security import (
    encrypt_private_key,
    generate_e2ee_keypair,
    hash_password,
)
from app.models.domain import Role, utc_now_iso


class Database:
    """Thread-safe SQLite helper with WAL mode and schema bootstrapping."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else DB_PATH
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            ensure_data_dir()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a SQLite connection with row_factory and foreign keys enabled."""
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        """Create tables and indexes if they do not exist."""
        with self.connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    display_name TEXT NOT NULL,
                    department TEXT NOT NULL DEFAULT 'Engineering',
                    title TEXT NOT NULL DEFAULT 'Team Member',
                    bio TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT 'member',
                    password_hash TEXT NOT NULL,
                    password_salt TEXT NOT NULL,
                    public_key TEXT NOT NULL,
                    encrypted_private_key TEXT NOT NULL,
                    key_wrap_salt TEXT NOT NULL,
                    key_wrap_nonce TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS posts (
                    post_id TEXT PRIMARY KEY,
                    author_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tags TEXT NOT NULL DEFAULT '[]',
                    pinned INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT DEFAULT NULL,
                    seq INTEGER NOT NULL,
                    FOREIGN KEY (author_id) REFERENCES users(user_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_posts_seq ON posts(pinned DESC, seq DESC);

                CREATE TABLE IF NOT EXISTS post_likes (
                    post_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (post_id, user_id),
                    FOREIGN KEY (post_id) REFERENCES posts(post_id) ON DELETE CASCADE,
                    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS comments (
                    comment_id TEXT PRIMARY KEY,
                    post_id TEXT NOT NULL,
                    author_id TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT DEFAULT NULL,
                    FOREIGN KEY (post_id) REFERENCES posts(post_id) ON DELETE CASCADE,
                    FOREIGN KEY (author_id) REFERENCES users(user_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id, created_at ASC);

                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY,
                    sender_id TEXT NOT NULL,
                    recipient_id TEXT NOT NULL,
                    ciphertext TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    sender_public_key TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    is_read INTEGER NOT NULL DEFAULT 0,
                    seq INTEGER NOT NULL,
                    FOREIGN KEY (sender_id) REFERENCES users(user_id) ON DELETE CASCADE,
                    FOREIGN KEY (recipient_id) REFERENCES users(user_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_id, recipient_id, seq ASC);

                CREATE TABLE IF NOT EXISTS integrations (
                    integration_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    endpoint_url TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'json_feed',
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    log_id TEXT PRIMARY KEY,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            self._ensure_column(conn, "posts", "updated_at", "TEXT DEFAULT NULL")
            self._ensure_column(conn, "comments", "updated_at", "TEXT DEFAULT NULL")

    @staticmethod
    def _ensure_column(
        conn: sqlite3.Connection,
        table: str,
        column: str,
        definition: str,
    ) -> None:
        """Idempotently add a column to an existing table without touching existing rows."""
        cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def seed_defaults(self) -> None:
        """Seed initial demo accounts and onboarding posts if the database is empty."""
        with self.connection() as conn:
            count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if count > 0:
                return

            now = utc_now_iso()
            demo_users = [
                (
                    "admin",
                    "AdminPass123!",
                    "Avery Lin",
                    "IT & Security",
                    "Platform Administrator",
                    "Managing internal LAN communications and security operations.",
                    Role.ADMIN.value,
                ),
                (
                    "alex",
                    "AlexPass123!",
                    "Alex Mercer",
                    "Engineering",
                    "Senior Backend Engineer",
                    "Working on distributed systems and async Python services.",
                    Role.MEMBER.value,
                ),
                (
                    "priya",
                    "PriyaPass123!",
                    "Priya Nair",
                    "Product",
                    "Product Lead",
                    "Coordinating quarterly roadmap and internal releases.",
                    Role.MODERATOR.value,
                ),
            ]

            created_ids: dict[str, str] = {}
            for username, raw_pw, display_name, dept, title, bio, role in demo_users:
                uid = str(uuid.uuid4())
                created_ids[username] = uid
                pw_hash, pw_salt = hash_password(raw_pw)
                pub_b64, priv_raw = generate_e2ee_keypair()
                wrapped = encrypt_private_key(priv_raw, raw_pw)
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
                        uid,
                        username,
                        display_name,
                        dept,
                        title,
                        bio,
                        role,
                        pw_hash,
                        pw_salt,
                        pub_b64,
                        wrapped["encrypted_private_key"],
                        wrapped["key_wrap_salt"],
                        wrapped["key_wrap_nonce"],
                        now,
                        now,
                    ),
                )

            seed_posts = [
                (
                    created_ids["admin"],
                    "Welcome to IntraSocial LAN Platform",
                    (
                        "IntraSocial is now live on the local network. Share team updates, "
                        "collaborate across departments, and send end-to-end encrypted direct "
                        "messages verified with X25519 + AES-256-GCM."
                    ),
                    ["announcement", "security", "lan"],
                    1,
                    1,
                ),
                (
                    created_ids["priya"],
                    "Q4 Internal Engineering Sync Schedule",
                    (
                        "Weekly product and engineering alignment starts Wednesday at 10:00 AM. "
                        "Please post sprint highlights with the #engineering tag before Tuesday EOD."
                    ),
                    ["product", "engineering"],
                    0,
                    2,
                ),
                (
                    created_ids["alex"],
                    "Async Feed & REST API Integration Notes",
                    (
                        "External webhooks and JSON feeds can now be ingested concurrently under "
                        "the Integrations tab or via POST /api/v1/integrations/webhook."
                    ),
                    ["engineering", "api"],
                    0,
                    3,
                ),
            ]
            for author_id, title, content, tags, pinned, seq in seed_posts:
                conn.execute(
                    """
                    INSERT INTO posts (post_id, author_id, title, content, tags, pinned, created_at, seq)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        author_id,
                        title,
                        content,
                        json.dumps(tags),
                        pinned,
                        now,
                        seq,
                    ),
                )


_default_db: Database | None = None


def get_database(db_path: Path | str | None = None) -> Database:
    """Return an initialized Database instance (singleton for default path)."""
    global _default_db
    if db_path is not None:
        db = Database(db_path)
        db.init_schema()
        return db
    if _default_db is None:
        _default_db = Database()
        _default_db.init_schema()
        _default_db.seed_defaults()
    return _default_db
