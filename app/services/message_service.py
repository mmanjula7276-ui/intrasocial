"""End-to-end encrypted direct messaging service (ciphertext-only persistence)."""

from __future__ import annotations

import uuid
from typing import Any, Iterator

from app.core.decorators import audit_action, require_auth
from app.db.database import Database
from app.models.domain import Message, User, utc_now_iso


class MessageService:
    """Stores and streams encrypted DM envelopes without ever handling plaintext."""

    def __init__(self, db: Database) -> None:
        self.db = db

    @require_auth
    @audit_action("message.send")
    def send_encrypted_message(
        self,
        recipient_id: str,
        ciphertext: str,
        nonce: str,
        *,
        current_user: User,
    ) -> Message:
        """Persist an already client-encrypted direct message envelope."""
        with self.db.connection() as conn:
            recipient = conn.execute(
                "SELECT user_id, is_active FROM users WHERE user_id = ?",
                (recipient_id,),
            ).fetchone()
            if not recipient or not bool(recipient["is_active"]):
                raise LookupError("Recipient user not found or inactive.")

            msg = Message(
                message_id=str(uuid.uuid4()),
                sender_id=current_user.user_id,
                recipient_id=recipient_id,
                ciphertext=ciphertext,
                nonce=nonce,
                sender_public_key=current_user.public_key,
                created_at=utc_now_iso(),
                is_read=False,
            )
            next_seq = conn.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM messages").fetchone()[0]
            conn.execute(
                """
                INSERT INTO messages (
                    message_id, sender_id, recipient_id, ciphertext, nonce,
                    sender_public_key, created_at, is_read, seq
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    msg.message_id,
                    msg.sender_id,
                    msg.recipient_id,
                    msg.ciphertext,
                    msg.nonce,
                    msg.sender_public_key,
                    msg.created_at,
                    next_seq,
                ),
            )
        return msg

    def stream_thread_batches(
        self,
        user_id: str,
        peer_id: str,
        batch_size: int = 25,
    ) -> Iterator[list[Message]]:
        """Generator yielding encrypted message batches between two peers."""
        size = max(1, min(batch_size, 100))
        offset = 0
        while True:
            with self.db.connection() as conn:
                rows = conn.execute(
                    """
                    SELECT * FROM messages
                    WHERE (sender_id = ? AND recipient_id = ?)
                       OR (sender_id = ? AND recipient_id = ?)
                    ORDER BY seq ASC
                    LIMIT ? OFFSET ?
                    """,
                    (user_id, peer_id, peer_id, user_id, size, offset),
                ).fetchall()
            if not rows:
                break
            yield [Message.from_row(r) for r in rows]
            if len(rows) < size:
                break
            offset += size

    @require_auth
    def get_thread(
        self,
        peer_id: str,
        *,
        current_user: User,
        mark_read: bool = True,
    ) -> list[dict[str, Any]]:
        """Retrieve all encrypted messages in a conversation and mark incoming ones read."""
        messages: list[dict[str, Any]] = []
        for batch in self.stream_thread_batches(current_user.user_id, peer_id):
            for msg in batch:
                messages.append(msg.to_dict())

        if mark_read and messages:
            with self.db.connection() as conn:
                conn.execute(
                    """
                    UPDATE messages SET is_read = 1
                    WHERE sender_id = ? AND recipient_id = ? AND is_read = 0
                    """,
                    (peer_id, current_user.user_id),
                )
        return messages

    @require_auth
    def get_unread_summary(self, *, current_user: User) -> dict[str, Any]:
        """Return total unread messages and per-sender unread counts."""
        with self.db.connection() as conn:
            rows = conn.execute(
                """
                SELECT sender_id, COUNT(*) AS unread_count
                FROM messages
                WHERE recipient_id = ? AND is_read = 0
                GROUP BY sender_id
                """,
                (current_user.user_id,),
            ).fetchall()
        by_sender = {r["sender_id"]: int(r["unread_count"]) for r in rows}
        return {
            "total_unread": sum(by_sender.values()),
            "by_sender": by_sender,
        }
