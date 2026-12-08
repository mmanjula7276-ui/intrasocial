"""End-to-end REST API integration tests using FastAPI TestClient."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.core.security import (
    decrypt_message,
    decrypt_private_key,
    encrypt_message,
    encrypt_private_key,
    generate_e2ee_keypair,
)


def test_full_end_to_end_api_workflow(tmp_path: Path) -> None:
    db_file = tmp_path / "e2e.db"
    app = create_app(
        db_path=db_file,
        token_secret="e2e-signing-secret-must-be-long-enough",
        seed_data=True,
    )
    client = TestClient(app)

    # 1. Health check
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # 2. Unauthorized access rejected
    assert client.get("/api/v1/posts").status_code == 401

    # 3. Register Alice with client-side E2EE keys
    alice_pub, alice_priv = generate_e2ee_keypair()
    alice_wrap = encrypt_private_key(alice_priv, "AlicePass123!")
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "username": "alice_dev",
            "password": "AlicePass123!",
            "display_name": "Alice Dev",
            "department": "Engineering",
            "title": "Security Engineer",
            "bio": "Building E2EE tools.",
            "public_key": alice_pub,
            **alice_wrap,
        },
    )
    assert reg_res.status_code == 201
    alice_data = reg_res.json()
    alice_token = alice_data["access_token"]
    alice_id = alice_data["user"]["user_id"]
    alice_headers = {"Authorization": f"Bearer {alice_token}"}

    # 4. Login seeded user Alex and unlock his E2EE key bundle
    alex_login = client.post(
        "/api/v1/auth/login",
        json={"username": "alex", "password": "AlexPass123!"},
    )
    assert alex_login.status_code == 200
    alex_data = alex_login.json()
    alex_token = alex_data["access_token"]
    alex_id = alex_data["user"]["user_id"]
    alex_pub = alex_data["user"]["public_key"]
    alex_priv = decrypt_private_key(alex_data["key_bundle"], "AlexPass123!")
    alex_headers = {"Authorization": f"Bearer {alex_token}"}

    # 5. Create post, like, comment, and enforce owner-only delete
    post_res = client.post(
        "/api/v1/posts",
        json={
            "title": "LAN Security Audit Complete",
            "content": "Verified X25519 key exchange across all nodes.",
            "tags": ["security", "audit"],
        },
        headers=alice_headers,
    )
    assert post_res.status_code == 201
    post_id = post_res.json()["post_id"]

    like_res = client.post(f"/api/v1/posts/{post_id}/like", headers=alex_headers)
    assert like_res.status_code == 200
    assert like_res.json()["likes_count"] == 1

    comment_res = client.post(
        f"/api/v1/posts/{post_id}/comments",
        json={"content": "Confirmed on my workstation."},
        headers=alex_headers,
    )
    assert comment_res.status_code == 201

    # Member Alex cannot delete Alice's post
    forbidden_del = client.delete(f"/api/v1/posts/{post_id}", headers=alex_headers)
    assert forbidden_del.status_code == 403

    # 6. End-to-End Encrypted Direct Messaging: Alice -> Alex
    secret_dm = "Meet at server rack B at 15:30."
    ciphertext, nonce = encrypt_message(
        plaintext=secret_dm,
        own_private_raw=alice_priv,
        peer_public_b64=alex_pub,
        sender_id=alice_id,
        recipient_id=alex_id,
    )
    dm_send = client.post(
        "/api/v1/messages",
        json={"recipient_id": alex_id, "ciphertext": ciphertext, "nonce": nonce},
        headers=alice_headers,
    )
    assert dm_send.status_code == 201

    # Verify DB only stores ciphertext, never plaintext
    with app.state.services.db.connection() as conn:
        row = conn.execute(
            "SELECT ciphertext FROM messages WHERE message_id = ?",
            (dm_send.json()["message_id"],),
        ).fetchone()
        assert row is not None
        assert secret_dm not in row["ciphertext"]

    # Alex checks unread count and fetches + decrypts thread
    unread = client.get("/api/v1/messages/unread", headers=alex_headers).json()
    assert unread["total_unread"] == 1

    thread = client.get(f"/api/v1/messages/thread/{alice_id}", headers=alex_headers).json()
    assert len(thread) == 1
    decrypted = decrypt_message(
        thread[0]["ciphertext"],
        thread[0]["nonce"],
        alex_priv,
        alice_pub,
        thread[0]["sender_id"],
        thread[0]["recipient_id"],
    )
    assert decrypted == secret_dm

    # 7. Webhook ingestion + role enforcement
    wh_res = client.post(
        "/api/v1/integrations/webhook",
        json={
            "source": "Monitoring",
            "title": "Backup Completed",
            "content": "Nightly snapshot verified.",
        },
        headers=alice_headers,
    )
    assert wh_res.status_code == 201
    assert wh_res.json()["title"] == "[Monitoring] Backup Completed"


def test_post_edit_and_comment_edit_delete_persistence(tmp_path: Path) -> None:
    db_file = tmp_path / "edit_e2e.db"
    secret = "persist-signing-secret-must-be-long-enough"
    app = create_app(db_path=db_file, token_secret=secret, seed_data=True)
    client = TestClient(app)

    admin_login = client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass123!"}).json()
    alex_login = client.post("/api/v1/auth/login", json={"username": "alex", "password": "AlexPass123!"}).json()
    priya_login = client.post("/api/v1/auth/login", json={"username": "priya", "password": "PriyaPass123!"}).json()

    admin_h = {"Authorization": f"Bearer {admin_login['access_token']}"}
    alex_h = {"Authorization": f"Bearer {alex_login['access_token']}"}
    priya_h = {"Authorization": f"Bearer {priya_login['access_token']}"}

    # 1. Alex creates a post
    created = client.post(
        "/api/v1/posts",
        json={
            "title": "Initial Title",
            "content": "Initial body content.",
            "tags": ["lan", "initial"],
        },
        headers=alex_h,
    )
    assert created.status_code == 201
    post_data = created.json()
    post_id = post_data["post_id"]
    orig_created_at = post_data["created_at"]
    assert post_data["updated_at"] is None

    # Add like and two comments before editing post
    assert client.post(f"/api/v1/posts/{post_id}/like", headers=priya_h).status_code == 200
    c_alex = client.post(
        f"/api/v1/posts/{post_id}/comments",
        json={"content": "Alex initial comment"},
        headers=alex_h,
    ).json()
    c_priya = client.post(
        f"/api/v1/posts/{post_id}/comments",
        json={"content": "Priya initial comment"},
        headers=priya_h,
    ).json()
    assert c_alex["updated_at"] is None
    assert c_alex["is_edited"] is False

    # 2. Priya (moderator, not owner/admin) cannot edit Alex's post -> 403
    forbidden_post_edit = client.patch(
        f"/api/v1/posts/{post_id}",
        json={"title": "Hacked", "content": "Nope", "tags": []},
        headers=priya_h,
    )
    assert forbidden_post_edit.status_code == 403

    # 3. Missing post -> 404, invalid empty title -> 422
    assert client.patch(
        "/api/v1/posts/nonexistent-id",
        json={"title": "T", "content": "C", "tags": []},
        headers=alex_h,
    ).status_code == 404
    assert client.patch(
        f"/api/v1/posts/{post_id}",
        json={"title": "", "content": "C", "tags": []},
        headers=alex_h,
    ).status_code == 422

    # 4. Alex edits his own post; original id, author, created_at, likes, comments preserved
    edited_post = client.patch(
        f"/api/v1/posts/{post_id}",
        json={
            "title": "Updated Post Title",
            "content": "Updated body content.",
            "tags": ["lan", "updated"],
        },
        headers=alex_h,
    )
    assert edited_post.status_code == 200
    ep = edited_post.json()
    assert ep["post_id"] == post_id
    assert ep["author_id"] == alex_login["user"]["user_id"]
    assert ep["created_at"] == orig_created_at
    assert ep["updated_at"] is not None
    assert ep["title"] == "Updated Post Title"
    assert ep["content"] == "Updated body content."
    assert ep["tags"] == ["lan", "updated"]
    assert ep["likes_count"] == 1
    assert ep["comments_count"] == 2

    # Admin can also edit Alex's post
    admin_edit_post = client.patch(
        f"/api/v1/posts/{post_id}",
        json={
            "title": "Admin Refined Title",
            "content": "Updated body content.",
            "tags": ["lan", "verified"],
        },
        headers=admin_h,
    )
    assert admin_edit_post.status_code == 200
    assert admin_edit_post.json()["title"] == "Admin Refined Title"

    # 5. Comment editing: only comment owner can edit (even admin gets 403)
    assert client.patch(
        f"/api/v1/posts/{post_id}/comments/{c_alex['comment_id']}",
        json={"content": "Priya trying to edit"},
        headers=priya_h,
    ).status_code == 403
    assert client.patch(
        f"/api/v1/posts/{post_id}/comments/{c_alex['comment_id']}",
        json={"content": "Admin trying to edit"},
        headers=admin_h,
    ).status_code == 403

    # Alex edits his own comment
    edited_c = client.patch(
        f"/api/v1/posts/{post_id}/comments/{c_alex['comment_id']}",
        json={"content": "Alex updated comment"},
        headers=alex_h,
    )
    assert edited_c.status_code == 200
    ec = edited_c.json()
    assert ec["content"] == "Alex updated comment"
    assert ec["author_id"] == alex_login["user"]["user_id"]
    assert ec["created_at"] == c_alex["created_at"]
    assert ec["updated_at"] is not None
    assert ec["is_edited"] is True

    # 6. Comment deletion authorization + count update
    # Register a separate member who cannot delete Alex's or Priya's comment
    from app.core.security import encrypt_private_key, generate_e2ee_keypair

    bob_pub, bob_priv = generate_e2ee_keypair()
    bob_wrap = encrypt_private_key(bob_priv, "BobPass123!")
    bob_reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "bob_member",
            "password": "BobPass123!",
            "display_name": "Bob Member",
            "public_key": bob_pub,
            **bob_wrap,
        },
    ).json()
    bob_h = {"Authorization": f"Bearer {bob_reg['access_token']}"}
    assert client.delete(
        f"/api/v1/posts/{post_id}/comments/{c_alex['comment_id']}",
        headers=bob_h,
    ).status_code == 403

    # Alex deletes his own comment -> count becomes 1
    del_own_c = client.delete(
        f"/api/v1/posts/{post_id}/comments/{c_alex['comment_id']}",
        headers=alex_h,
    )
    assert del_own_c.status_code == 200
    assert del_own_c.json() == {"deleted": True, "post_id": post_id, "comments_count": 1}

    # Admin moderates (deletes) Priya's comment -> count becomes 0
    del_mod_c = client.delete(
        f"/api/v1/posts/{post_id}/comments/{c_priya['comment_id']}",
        headers=admin_h,
    )
    assert del_mod_c.status_code == 200
    assert del_mod_c.json() == {"deleted": True, "post_id": post_id, "comments_count": 0}

    # 7. Simulate full app restart against same SQLite DB file and verify persistence
    restarted_app = create_app(db_path=db_file, token_secret=secret, seed_data=False)
    restarted_client = TestClient(restarted_app)
    feed = restarted_client.get("/api/v1/posts", headers=alex_h).json()
    matching = [p for p in feed["items"] if p["post_id"] == post_id]
    assert len(matching) == 1
    assert matching[0]["title"] == "Admin Refined Title"
    assert matching[0]["updated_at"] is not None
    assert matching[0]["likes_count"] == 1
    assert matching[0]["comments_count"] == 0

    # Finally Alex deletes his post
    assert restarted_client.delete(f"/api/v1/posts/{post_id}", headers=alex_h).status_code == 200
    assert restarted_client.get(f"/api/v1/posts/{post_id}/comments", headers=alex_h).status_code == 404
