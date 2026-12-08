"""Authentication, token signing, and X25519 + AES-256-GCM E2EE utilities."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PBKDF2_ITERATIONS = 310_000
E2EE_HKDF_SALT = b"IntraSocial-E2EE-v1"
E2EE_HKDF_INFO = b"direct-message-aes256gcm"


class SecurityError(Exception):
    """Base exception for authentication and cryptographic failures."""


class AuthenticationError(SecurityError):
    """Raised when credentials or session tokens are invalid or expired."""


class AuthorizationError(SecurityError):
    """Raised when an authenticated user lacks required permissions."""


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    """Hash a password using PBKDF2-HMAC-SHA256 and return (hash_b64, salt_b64)."""
    if not password or len(password) < 6:
        raise ValueError("Password must be at least 6 characters long.")
    raw_salt = salt if salt is not None else os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        raw_salt,
        PBKDF2_ITERATIONS,
    )
    return base64.b64encode(digest).decode("ascii"), base64.b64encode(raw_salt).decode("ascii")


def verify_password(password: str, stored_hash_b64: str, stored_salt_b64: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2 hash and salt."""
    try:
        salt = base64.b64decode(stored_salt_b64.encode("ascii"))
        expected = base64.b64decode(stored_hash_b64.encode("ascii"))
    except Exception:
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return hmac.compare_digest(candidate, expected)


def create_access_token(
    user_id: str,
    username: str,
    role: str,
    secret: str,
    ttl_seconds: int = 86400,
) -> str:
    """Issue a signed HMAC-SHA256 bearer token with expiration."""
    now = int(time.time())
    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_part = _b64u_encode(payload_bytes)
    sig = hmac.new(secret.encode("utf-8"), payload_part.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_part}.{_b64u_encode(sig)}"


def verify_access_token(token: str, secret: str) -> dict[str, Any]:
    """Validate token signature and expiry, returning decoded claims."""
    if not token or "." not in token:
        raise AuthenticationError("Malformed authentication token.")
    parts = token.split(".")
    if len(parts) != 2:
        raise AuthenticationError("Malformed authentication token.")

    payload_part, sig_part = parts
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        payload_part.encode("ascii"),
        hashlib.sha256,
    ).digest()
    try:
        actual_sig = _b64u_decode(sig_part)
    except Exception as exc:
        raise AuthenticationError("Invalid token encoding.") from exc

    if not hmac.compare_digest(actual_sig, expected_sig):
        raise AuthenticationError("Invalid token signature.")

    try:
        claims = json.loads(_b64u_decode(payload_part).decode("utf-8"))
    except Exception as exc:
        raise AuthenticationError("Corrupted token payload.") from exc

    if int(claims.get("exp", 0)) < int(time.time()):
        raise AuthenticationError("Session token has expired. Please sign in again.")
    if not claims.get("sub"):
        raise AuthenticationError("Token missing subject claim.")
    return claims


def generate_e2ee_keypair() -> tuple[str, bytes]:
    """Generate an X25519 key pair, returning (public_key_b64, raw_private_bytes)."""
    priv = X25519PrivateKey.generate()
    raw_priv = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw_pub).decode("ascii"), raw_priv


def encrypt_private_key(private_key_raw: bytes, password: str) -> dict[str, str]:
    """Encrypt an X25519 private key client-side using password-derived AES-256-GCM."""
    wrap_salt = os.urandom(16)
    wrap_nonce = os.urandom(12)
    kek = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        wrap_salt,
        PBKDF2_ITERATIONS,
    )
    aesgcm = AESGCM(kek)
    encrypted = aesgcm.encrypt(wrap_nonce, private_key_raw, b"IntraSocial-KeyWrap-v1")
    return {
        "encrypted_private_key": base64.b64encode(encrypted).decode("ascii"),
        "key_wrap_salt": base64.b64encode(wrap_salt).decode("ascii"),
        "key_wrap_nonce": base64.b64encode(wrap_nonce).decode("ascii"),
    }


def decrypt_private_key(bundle: dict[str, str], password: str) -> bytes:
    """Decrypt the user's X25519 private key in memory using their login password."""
    try:
        wrap_salt = base64.b64decode(bundle["key_wrap_salt"].encode("ascii"))
        wrap_nonce = base64.b64decode(bundle["key_wrap_nonce"].encode("ascii"))
        encrypted = base64.b64decode(bundle["encrypted_private_key"].encode("ascii"))
        kek = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            wrap_salt,
            PBKDF2_ITERATIONS,
        )
        return AESGCM(kek).decrypt(wrap_nonce, encrypted, b"IntraSocial-KeyWrap-v1")
    except Exception as exc:
        raise AuthenticationError("Unable to unlock E2EE private key bundle.") from exc


def key_fingerprint(public_key_b64: str) -> str:
    """Compute a short human-verifiable SHA-256 fingerprint for a public key."""
    raw = base64.b64decode(public_key_b64.encode("ascii"))
    digest = hashlib.sha256(raw).hexdigest().upper()[:24]
    return "-".join(digest[i : i + 4] for i in range(0, len(digest), 4))


def _conversation_aad(user_a: str, user_b: str) -> bytes:
    ordered = sorted([user_a, user_b])
    return f"IntraSocial-DM:{ordered[0]}:{ordered[1]}".encode("utf-8")


def derive_shared_aes_key(own_private_raw: bytes, peer_public_b64: str) -> bytes:
    """Derive a 256-bit AES key from X25519 ECDH shared secret via HKDF-SHA256."""
    priv = X25519PrivateKey.from_private_bytes(own_private_raw)
    peer_pub_bytes = base64.b64decode(peer_public_b64.encode("ascii"))
    peer_pub = X25519PublicKey.from_public_bytes(peer_pub_bytes)
    shared_secret = priv.exchange(peer_pub)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=E2EE_HKDF_SALT,
        info=E2EE_HKDF_INFO,
    )
    return hkdf.derive(shared_secret)


def encrypt_message(
    plaintext: str,
    own_private_raw: bytes,
    peer_public_b64: str,
    sender_id: str,
    recipient_id: str,
) -> tuple[str, str]:
    """Encrypt a direct message with AES-256-GCM; returns (ciphertext_b64, nonce_b64)."""
    if not plaintext or not plaintext.strip():
        raise ValueError("Message content cannot be empty.")
    aes_key = derive_shared_aes_key(own_private_raw, peer_public_b64)
    nonce = os.urandom(12)
    aad = _conversation_aad(sender_id, recipient_id)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return (
        base64.b64encode(ciphertext).decode("ascii"),
        base64.b64encode(nonce).decode("ascii"),
    )


def decrypt_message(
    ciphertext_b64: str,
    nonce_b64: str,
    own_private_raw: bytes,
    peer_public_b64: str,
    sender_id: str,
    recipient_id: str,
) -> str:
    """Decrypt and authenticate an AES-256-GCM encrypted direct message."""
    aes_key = derive_shared_aes_key(own_private_raw, peer_public_b64)
    ciphertext = base64.b64decode(ciphertext_b64.encode("ascii"))
    nonce = base64.b64decode(nonce_b64.encode("ascii"))
    aad = _conversation_aad(sender_id, recipient_id)
    plaintext_bytes = AESGCM(aes_key).decrypt(nonce, ciphertext, aad)
    return plaintext_bytes.decode("utf-8")
