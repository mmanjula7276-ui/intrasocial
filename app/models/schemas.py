"""Pydantic request and response schemas for the IntraSocial REST API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=6, max_length=128)
    display_name: str = Field(..., min_length=1, max_length=80)
    department: str = Field(default="Engineering", max_length=60)
    title: str = Field(default="Team Member", max_length=80)
    bio: str = Field(default="", max_length=300)
    public_key: str | None = None
    encrypted_private_key: str | None = None
    key_wrap_salt: str | None = None
    key_wrap_nonce: str | None = None


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=1, max_length=128)


class ProfileUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=80)
    department: str | None = Field(default=None, min_length=1, max_length=60)
    title: str | None = Field(default=None, min_length=1, max_length=80)
    bio: str | None = Field(default=None, max_length=300)


class RoleUpdateRequest(BaseModel):
    role: Literal["member", "moderator", "admin"]
    is_active: bool = True


class PostCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=140)
    content: str = Field(..., min_length=1, max_length=4000)
    tags: list[str] = Field(default_factory=list)
    pinned: bool = False


class PostUpdateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=140)
    content: str = Field(..., min_length=1, max_length=4000)
    tags: list[str] = Field(default_factory=list)


class CommentCreateRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=1500)


class CommentUpdateRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=1500)


class EncryptedMessageCreateRequest(BaseModel):
    recipient_id: str = Field(..., min_length=1)
    ciphertext: str = Field(..., min_length=4)
    nonce: str = Field(..., min_length=4)


class IntegrationConfigRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=60)
    endpoint_url: str = Field(..., min_length=8, max_length=500)
    kind: Literal["json_feed", "webhook"] = "json_feed"


class WebhookIngestRequest(BaseModel):
    source: str = Field(default="External-LAN-System", max_length=60)
    title: str = Field(..., min_length=1, max_length=140)
    content: str = Field(..., min_length=1, max_length=2000)
    tags: list[str] = Field(default_factory=lambda: ["integration"])
