"""End-to-end Streamlit UI tests using streamlit.testing.v1.AppTest against a live FastAPI server."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import httpx
import uvicorn
from streamlit.testing.v1 import AppTest

from app.api.main import create_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_streamlit_post_and_comment_edit_delete_ui(tmp_path: Path, monkeypatch) -> None:
    port = _free_port()
    db_file = tmp_path / "ui_e2e.db"
    fastapi_app = create_app(
        db_path=db_file,
        token_secret="ui-test-signing-secret-long-enough-1234",
        seed_data=True,
    )
    config = uvicorn.Config(fastapi_app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    for _ in range(40):
        try:
            if httpx.get(f"{base_url}/api/v1/health", timeout=1.0).status_code == 200:
                break
        except Exception:
            time.sleep(0.1)

    monkeypatch.setenv("INTRASOCIAL_API_URL", base_url)
    import app.config as cfg_mod
    import app.ui.streamlit_app as ui_mod

    monkeypatch.setattr(cfg_mod, "API_BASE_URL", base_url)
    monkeypatch.setattr(ui_mod, "API_BASE_URL", base_url)

    app_script = Path(__file__).resolve().parent.parent / "app" / "ui" / "streamlit_app.py"

    try:
        at = AppTest.from_file(app_script, default_timeout=20)
        at.run()

        # 1. Sign in as alex
        at.text_input[0].set_value("alex")
        at.text_input[1].set_value("AlexPass123!")
        at.button[0].click().run()  # login form submit button
        assert at.session_state["user"]["username"] == "alex"

        # Verify alex does NOT see Edit/Delete buttons for admin's post
        button_keys = [b.key for b in at.button if b.key]
        admin_post = next(
            p for p in at.session_state["feed_items"] if p["author_username"] == "admin"
        )
        assert f"edit_{admin_post['post_id']}" not in button_keys
        assert f"del_{admin_post['post_id']}" not in button_keys

        # 2. Create a post via Compose New Post form
        create_title_input = next(t for t in at.text_input if t.label == "Title")
        create_body_input = next(t for t in at.text_area if t.label == "Update")
        create_tags_input = next(
            t for t in at.text_input if t.label == "Tags (comma separated)"
        )
        create_title_input.input("UI Test Post")
        create_body_input.input("Original UI body")
        create_tags_input.input("ui, testing")
        publish_btn = next(b for b in at.button if b.label == "Publish Post")
        publish_btn.click().run()

        created_post = next(
            p for p in at.session_state["feed_items"] if p["title"] == "UI Test Post"
        )
        pid = created_post["post_id"]

        # 3. Click Edit on created post, then Cancel
        next(b for b in at.button if b.key == f"edit_{pid}").click().run()
        assert at.session_state["editing_post_id"] == pid
        cancel_post_btn = next(b for b in at.button if b.label == "Cancel")
        cancel_post_btn.click().run()
        assert at.session_state["editing_post_id"] is None
        unchanged = next(p for p in at.session_state["feed_items"] if p["post_id"] == pid)
        assert unchanged["title"] == "UI Test Post"

        # 4. Click Edit again, modify fields, Save Changes
        next(b for b in at.button if b.key == f"edit_{pid}").click().run()
        next(t for t in at.text_input if t.key == f"edit_title_{pid}").set_value("UI Edited Title")
        next(t for t in at.text_area if t.key == f"edit_content_{pid}").set_value("Updated UI body")
        next(t for t in at.text_input if t.key == f"edit_tags_{pid}").set_value("ui, verified")
        next(b for b in at.button if b.label == "Save Changes").click().run()

        assert any("Post updated successfully." in s.value for s in at.success)
        updated_post = next(p for p in at.session_state["feed_items"] if p["post_id"] == pid)
        assert updated_post["title"] == "UI Edited Title"
        assert updated_post["content"] == "Updated UI body"
        assert updated_post["tags"] == ["ui", "verified"]
        assert updated_post["updated_at"] is not None

        # 5. Add a comment
        next(t for t in at.text_input if t.key == f"c_input_{pid}").set_value("First UI comment")
        # Find the Post Comment button inside this post's expander
        post_idx = [p["post_id"] for p in at.session_state["feed_items"]].index(pid)
        post_comment_btns = [b for b in at.button if b.label == "Post Comment"]
        post_comment_btns[post_idx].click().run()

        after_comment = next(p for p in at.session_state["feed_items"] if p["post_id"] == pid)
        assert after_comment["comments_count"] == 1

        # 6. Edit comment -> Cancel -> Edit -> Save
        comments = httpx.get(
            f"{base_url}/api/v1/posts/{pid}/comments",
            headers={"Authorization": f"Bearer {at.session_state['token']}"},
        ).json()
        cid = comments[0]["comment_id"]

        next(b for b in at.button if b.key == f"edit_c_{cid}").click().run()
        assert at.session_state["editing_comment_id"] == cid
        next(b for b in at.button if b.label == "Cancel").click().run()
        assert at.session_state["editing_comment_id"] is None

        next(b for b in at.button if b.key == f"edit_c_{cid}").click().run()
        next(t for t in at.text_area if t.key == f"edit_c_input_{cid}").set_value("Edited UI comment")
        next(b for b in at.button if b.label == "Save").click().run()

        assert any("Comment updated successfully." in s.value for s in at.success)
        refreshed_comments = httpx.get(
            f"{base_url}/api/v1/posts/{pid}/comments",
            headers={"Authorization": f"Bearer {at.session_state['token']}"},
        ).json()
        assert refreshed_comments[0]["content"] == "Edited UI comment"
        assert refreshed_comments[0]["is_edited"] is True

        # 7. Delete comment with confirmation -> verify count decrements to 0
        next(b for b in at.button if b.key == f"del_c_{cid}").click().run()
        assert at.session_state["confirm_delete_comment_id"] == cid
        assert any("Confirm deletion" in w.value for w in at.warning)
        next(b for b in at.button if b.key == f"confirm_del_c_{cid}").click().run()

        assert any("Comment deleted successfully." in s.value for s in at.success)
        after_del_c = next(p for p in at.session_state["feed_items"] if p["post_id"] == pid)
        assert after_del_c["comments_count"] == 0

        # 8. Delete the test post via UI
        next(b for b in at.button if b.key == f"del_{pid}").click().run()
        assert all(p["post_id"] != pid for p in at.session_state["feed_items"])
    finally:
        server.should_exit = True
        thread.join(timeout=5)
