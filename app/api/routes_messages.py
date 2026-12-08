"""End-to-end encrypted direct messaging REST endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, status

from app.api.deps import AppServices, get_current_user, get_services
from app.models.domain import User
from app.models.schemas import EncryptedMessageCreateRequest

router = APIRouter(prefix="/api/v1/messages", tags=["Encrypted Direct Messages"])


@router.post("", status_code=status.HTTP_201_CREATED)
def send_message(
    payload: EncryptedMessageCreateRequest,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Store a client-encrypted direct message envelope."""
    msg = services.messages.send_encrypted_message(
        recipient_id=payload.recipient_id,
        ciphertext=payload.ciphertext,
        nonce=payload.nonce,
        current_user=current_user,
    )
    return msg.to_dict()


@router.get("/unread")
def unread_summary(
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> dict[str, Any]:
    """Return unread direct message counts for the current user."""
    return services.messages.get_unread_summary(current_user=current_user)


@router.get("/thread/{peer_id}")
def get_thread(
    peer_id: str,
    current_user: User = Depends(get_current_user),
    services: AppServices = Depends(get_services),
) -> list[dict[str, Any]]:
    """Return encrypted messages exchanged with peer_id."""
    return services.messages.get_thread(peer_id, current_user=current_user)
