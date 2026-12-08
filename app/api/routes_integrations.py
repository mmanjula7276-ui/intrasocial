"""External integration, webhook ingestion, and LAN health REST endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, status

from app.api.deps import AppServices, get_current_user, get_services
from app.config import UI_PORT, get_lan_ip
from app.models.domain import User
from app.models.schemas import IntegrationConfigRequest, WebhookIngestRequest

router = APIRouter(prefix="/api/v1", tags=["Integrations & Health"])


@router.get("/health")
def health() -> dict[str, Any]:
    """Return service status and detected LAN URLs."""
    lan_ip = get_lan_ip()
    return {
        "status": "ok",
        "service": "IntraSocial",
        "lan_ip": lan_ip,
        "ui_lan_url": f"http://{lan_ip}:{UI_PORT}",
        "e2ee": "X25519 + HKDF-SHA256 + AES-256-GCM",
    }


@router.get("/integrations/sample-status")
def sample_external_status() -> dict[str, Any]:
    """Built-in LAN status endpoint useful for testing concurrent async integration fetch."""
    return {
        "source": "LAN-Core-Monitor",
        "uptime": "99.98%",
        "active_nodes": 12,
        "advisories": [
            "All internal services operating normally.",
            "End-to-end encryption enabled for direct messaging.",
        ],
    }


@router.get("/integrations")
def list_integrations(
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> list[dict[str, Any]]:
    """List configured external integrations."""
    return services.integrations.list_integrations(current_user=current_user)


@router.post("/integrations", status_code=status.HTTP_201_CREATED)
def register_integration(
    payload: IntegrationConfigRequest,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Register a new external JSON feed or webhook source (moderator/admin)."""
    return services.integrations.register_integration(
        name=payload.name,
        endpoint_url=payload.endpoint_url,
        kind=payload.kind,
        current_user=current_user,
    )


@router.delete("/integrations/{integration_id}")
def delete_integration(
    integration_id: str,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, bool]:
    """Remove an external integration configuration (moderator/admin)."""
    deleted = services.integrations.delete_integration(
        integration_id,
        current_user=current_user,
    )
    return {"deleted": deleted}


@router.post("/integrations/fetch")
async def fetch_integrations(
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Concurrently fetch all configured external endpoints using asyncio.gather."""
    results = await services.integrations.fetch_all_concurrently(current_user=current_user)
    return {"count": len(results), "results": results}


@router.post("/integrations/webhook", status_code=status.HTTP_201_CREATED)
def ingest_webhook(
    payload: WebhookIngestRequest,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Ingest an external system event as a formatted feed post."""
    return services.integrations.ingest_webhook(
        source=payload.source,
        title=payload.title,
        content=payload.content,
        tags=payload.tags,
        current_user=current_user,
    )
