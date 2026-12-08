"""Tests for generator-based feed loading and asyncio concurrent fetching."""

from __future__ import annotations

import asyncio
import inspect
from pathlib import Path

import httpx

from app.db.database import Database
from app.services.async_client import IntraSocialAsyncClient
from app.services.auth_service import AuthService
from app.services.feed_service import FeedService
from app.services.integration_service import IntegrationService


def test_generator_feed_streaming_and_pagination(tmp_path: Path) -> None:
    db = Database(tmp_path / "gen.db")
    db.init_schema()
    auth = AuthService(db, token_secret="test-secret-012345678901234567890123")
    feed = FeedService(db)
    user, _ = auth.register_user("alex", "AlexPass123!", "Alex Mercer")

    for idx in range(7):
        feed.create_post(
            title=f"Post {idx}",
            content=f"Body content {idx}",
            tags=["batch"] if idx % 2 == 0 else ["other"],
            current_user=user,
        )

    batch_gen = feed.stream_feed_batches(viewer_id=user.user_id, batch_size=3)
    assert inspect.isgenerator(batch_gen)
    batch_sizes = [len(batch) for batch in batch_gen]
    assert batch_sizes == [3, 3, 1]

    page1 = feed.get_feed_page(current_user=user, cursor=0, limit=3)
    assert len(page1["items"]) == 3
    assert page1["has_more"] is True
    assert page1["next_cursor"] == 3

    page2 = feed.get_feed_page(current_user=user, cursor=page1["next_cursor"], limit=3)
    assert len(page2["items"]) == 3
    assert page2["has_more"] is True

    page3 = feed.get_feed_page(current_user=user, cursor=page2["next_cursor"], limit=3)
    assert len(page3["items"]) == 1
    assert page3["has_more"] is False
    assert page3["next_cursor"] is None


def test_async_concurrent_integration_and_dashboard_fetch(tmp_path: Path) -> None:
    db = Database(tmp_path / "async.db")
    db.init_schema()
    auth = AuthService(db, token_secret="test-secret-012345678901234567890123")
    feed = FeedService(db)
    integrations = IntegrationService(db, feed)

    admin, _ = auth.register_user("admin", "AdminPass123!", "Admin User")
    # Promote to admin directly in DB for test setup
    with db.connection() as conn:
        conn.execute("UPDATE users SET role = 'admin' WHERE user_id = ?", (admin.user_id,))
    admin = auth.get_user_by_id(admin.user_id)
    assert admin is not None

    integrations.register_integration(
        name="Status-Node-A",
        endpoint_url="http://lan-node-a.local/status.json",
        current_user=admin,
    )
    integrations.register_integration(
        name="Status-Node-B",
        endpoint_url="http://lan-node-b.local/status.json",
        current_user=admin,
    )

    def mock_handler(request: httpx.Request) -> httpx.Response:
        if "lan-node-a" in str(request.url):
            return httpx.Response(200, json={"node": "A", "ok": True})
        if "lan-node-b" in str(request.url):
            return httpx.Response(200, json={"node": "B", "ok": True})
        if str(request.url).endswith("/api/v1/users/me"):
            return httpx.Response(200, json={"username": "admin"})
        if str(request.url).endswith("/api/v1/users"):
            return httpx.Response(200, json=[{"username": "admin"}])
        if "/api/v1/posts" in str(request.url):
            return httpx.Response(200, json={"items": [], "next_cursor": None, "has_more": False})
        if str(request.url).endswith("/api/v1/messages/unread"):
            return httpx.Response(200, json={"total_unread": 0, "by_sender": {}})
        if str(request.url).endswith("/api/v1/health"):
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(404)

    transport = httpx.MockTransport(mock_handler)

    async def run_checks() -> None:
        ext_results = await integrations.fetch_all_concurrently(
            current_user=admin,
            transport=transport,
        )
        assert len(ext_results) == 2
        assert all(r["status"] == "ok" for r in ext_results)

        client = IntraSocialAsyncClient("http://testserver", token="tok", transport=transport)
        bundle = await client.fetch_dashboard_bundle()
        assert bundle["me"]["username"] == "admin"
        assert bundle["health"]["status"] == "ok"

    asyncio.run(run_checks())
