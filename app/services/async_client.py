"""Async HTTP client for concurrent Streamlit UI and external REST API operations."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx


class IntraSocialAsyncClient:
    """Fetches multiple REST API resources concurrently via asyncio.gather."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def _get_json(self, client: httpx.AsyncClient, path: str, params: dict[str, Any] | None = None) -> Any:
        resp = await client.get(
            f"{self.base_url}{path}",
            headers=self._headers(),
            params=params,
            timeout=8.0,
        )
        resp.raise_for_status()
        return resp.json()

    async def fetch_dashboard_bundle(
        self,
        cursor: int = 0,
        limit: int = 8,
        tag: str | None = None,
    ) -> dict[str, Any]:
        """Concurrently fetch profile, directory, feed, unread DM counts, and health."""
        feed_params: dict[str, Any] = {"cursor": cursor, "limit": limit}
        if tag:
            feed_params["tag"] = tag

        async with httpx.AsyncClient(transport=self.transport) as client:
            me, directory, feed, unread, health = await asyncio.gather(
                self._get_json(client, "/api/v1/users/me"),
                self._get_json(client, "/api/v1/users"),
                self._get_json(client, "/api/v1/posts", params=feed_params),
                self._get_json(client, "/api/v1/messages/unread"),
                self._get_json(client, "/api/v1/health"),
            )

        return {
            "me": me,
            "directory": directory,
            "feed": feed,
            "unread": unread,
            "health": health,
        }


def run_async(coro: Any) -> Any:
    """Safely execute a coroutine from synchronous Streamlit callbacks."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        new_loop = asyncio.new_event_loop()
        try:
            return new_loop.run_until_complete(coro)
        finally:
            new_loop.close()
    return asyncio.run(coro)
