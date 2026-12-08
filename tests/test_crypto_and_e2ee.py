"""Tests for PBKDF2 passwords, HMAC tokens, and X25519 + AES-256-GCM E2EE."""

from __future__ import annotations

import time

import pytest

from app.core.security import (
    AuthenticationError,
    create_access_token,
    decrypt_message,
    decrypt_private_key,
    encrypt_message,
    encrypt_private_key,
    generate_e2ee_keypair,
    verify_access_token,
)


def test_token_signing_and_expiry() -> None:
    secret = "super-secret-lan-signing-key-32bytes"
    token = create_access_token("u-1", "alex", "member", secret=secret, ttl_seconds=60)
    claims = verify_access_token(token, secret=secret)
    assert claims["sub"] == "u-1"
    assert claims["username"] == "alex"

    with pytest.raises(AuthenticationError):
        verify_access_token(token + "tamper", secret=secret)

    expired = create_access_token("u-1", "alex", "member", secret=secret, ttl_seconds=-5)
    with pytest.raises(AuthenticationError):
        verify_access_token(expired, secret=secret)


def test_e2ee_key_wrap_and_message_roundtrip() -> None:
    alice_pub, alice_priv = generate_e2ee_keypair()
    bob_pub, bob_priv = generate_e2ee_keypair()
    eve_pub, eve_priv = generate_e2ee_keypair()

    # Private key wrap and unlock with password
    wrapped = encrypt_private_key(alice_priv, "AliceStrongPassword!")
    unlocked_priv = decrypt_private_key(wrapped, "AliceStrongPassword!")
    assert unlocked_priv == alice_priv

    with pytest.raises(AuthenticationError):
        decrypt_private_key(wrapped, "WrongPassword!")

    # Alice encrypts message for Bob
    secret_text = "Confidential LAN deployment key rotation at 18:00."
    ciphertext, nonce = encrypt_message(
        plaintext=secret_text,
        own_private_raw=alice_priv,
        peer_public_b64=bob_pub,
        sender_id="alice-id",
        recipient_id="bob-id",
    )
    assert secret_text not in ciphertext

    # Bob decrypts with his private key and Alice's public key
    decrypted_by_bob = decrypt_message(
        ciphertext_b64=ciphertext,
        nonce_b64=nonce,
        own_private_raw=bob_priv,
        peer_public_b64=alice_pub,
        sender_id="alice-id",
        recipient_id="bob-id",
    )
    assert decrypted_by_bob == secret_text

    # Alice can also decrypt her own sent message using Bob's public key
    decrypted_by_alice = decrypt_message(
        ciphertext_b64=ciphertext,
        nonce_b64=nonce,
        own_private_raw=alice_priv,
        peer_public_b64=bob_pub,
        sender_id="alice-id",
        recipient_id="bob-id",
    )
    assert decrypted_by_alice == secret_text

    # Eve (or server) cannot decrypt the message
    with pytest.raises(Exception):
        decrypt_message(
            ciphertext_b64=ciphertext,
            nonce_b64=nonce,
            own_private_raw=eve_priv,
            peer_public_b64=alice_pub,
            sender_id="alice-id",
            recipient_id="bob-id",
        )
