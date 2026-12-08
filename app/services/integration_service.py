"""Async I/O external integration service using httpx.AsyncClient and asyncio.gather."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any
from urllib.parse import urlparse

import httpx

from app.core.decorators import audit_action, require_auth, require_role
from app.db.database import Database
from app.models.domain import User, utc_now_iso
from app.services.feed_service import FeedService


class IntegrationService:
    """Manages external JSON/webhook integrations with concurrent async fetching."""

    def __init__(self, db: Database, feed_service: FeedService) -> None:
        self.db = db
        self.feed_service = feed_service

    @staticmethod
    def _validate_url(url: str) -> str:
        parsed = urlparse(url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("Endpoint URL must be a valid http:// or https:// address.")
        return url.strip()

    @require_auth
    @require_role("admin", "moderator")
    @audit_action("integration.register")
    def register_integration(
        self,
        name: str,
        endpoint_url: str,
        kind: str = "json_feed",
        *,
        current_user: User,
    ) -> dict[str, Any]:
        """Register an external LAN/HTTP integration endpoint."""
        clean_url = self._validate_url(endpoint_url)
        item = {
            "integration_id": str(uuid.uuid4()),
            "name": name.strip(),
            "endpoint_url": clean_url,
            "kind": kind,
            "created_by": current_user.user_id,
            "created_at": utc_now_iso(),
        }
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO integrations (
                    integration_id, name, endpoint_url, kind, created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    item["integration_id"],
                    item["name"],
                    item["endpoint_url"],
                    item["kind"],
                    item["created_by"],
                    item["created_at"],
                ),
            )
        return item

    @require_auth
    def list_integrations(self, *, current_user: User) -> list[dict[str, Any]]:
        """List configured external integrations."""
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM integrations ORDER BY created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    @require_auth
    @require_role("admin", "moderator")
    def delete_integration(self, integration_id: str, *, current_user: User) -> bool:
        """Delete a configured integration."""
        with self.db.connection() as conn:
            cur = conn.execute(
                "DELETE FROM integrations WHERE integration_id = ?",
                (integration_id,),
            )
            return cur.rowcount > 0

    async def _fetch_single_source(
        self,
        client: httpx.AsyncClient,
        integration: dict[str, Any],
    ) -> dict[str, Any]:
        url = integration["endpoint_url"]
        try:
            resp = await client.get(url, timeout=4.0)
            resp.raise_for_status()
            data = resp.json()
            preview = data if isinstance(data, (dict, list)) else {"raw": str(data)[:300]}
            return {
                "integration_id": integration["integration_id"],
                "name": integration["name"],
                "endpoint_url": url,
                "status": "ok",
                "http_status": resp.status_code,
                "payload": preview,
            }
        except Exception as exc:
            return {
                "integration_id": integration["integration_id"],
                "name": integration["name"],
                "endpoint_url": url,
                "status": "unreachable",
                "error": str(exc),
                "payload": None,
            }

    @require_auth
    async def fetch_all_concurrently(
        self,
        *,
        current_user: User,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch all configured external endpoints concurrently using asyncio.gather."""
        integrations = self.list_integrations(current_user=current_user)
        if not integrations:
            return []

        async with httpx.AsyncClient(transport=transport) as client:
            tasks = [self._fetch_single_source(client, item) for item in integrations]
            results = await asyncio.gather(*tasks)
        return list(results)

    @require_auth
    @audit_action("integration.webhook_ingest")
    def ingest_webhook(
        self,
        source: str,
        title: str,
        content: str,
        tags: list[str] | None = None,
        *,
        current_user: User,
    ) -> dict[str, Any]:
        """Publish an incoming external integration payload as a feed post."""
        merged_tags = ["integration", *(tags or [])]
        post = self.feed_service.create_post(
            title=f"[{source.strip()}] {title.strip()}",
            content=content,
            tags=merged_tags,
            pinned=False,
            current_user=current_user,
        )
        return post.to_dict()
