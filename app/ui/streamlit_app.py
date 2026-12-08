"""IntraSocial mobile-friendly, emoji-free Streamlit web application."""

from __future__ import annotations

import html
import sys
from pathlib import Path
from typing import Any

import httpx
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import API_BASE_URL, UI_PORT, get_lan_ip  # noqa: E402
from app.core.security import (  # noqa: E402
    decrypt_message,
    decrypt_private_key,
    encrypt_message,
    encrypt_private_key,
    generate_e2ee_keypair,
    key_fingerprint,
)
from app.services.async_client import IntraSocialAsyncClient, run_async  # noqa: E402
from app.ui.styles import MOBILE_FRIENDLY_CSS  # noqa: E402


def _api_request(
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    token: str | None = None,
) -> Any:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with httpx.Client(timeout=10.0) as client:
        resp = client.request(
            method,
            f"{API_BASE_URL}{path}",
            json=json_body,
            params=params,
            headers=headers,
        )
    if resp.status_code >= 400:
        try:
            detail = resp.json().get("detail", resp.text)
        except Exception:
            detail = resp.text
        raise RuntimeError(f"{detail}")
    return resp.json()


def _init_session() -> None:
    defaults: dict[str, Any] = {
        "token": None,
        "user": None,
        "private_key_raw": None,
        "active_nav": "Feed",
        "feed_items": [],
        "feed_next_cursor": None,
        "feed_has_more": False,
        "feed_tag": "",
        "selected_peer_id": None,
        "bundle_cache": None,
        "editing_post_id": None,
        "editing_comment_id": None,
        "confirm_delete_comment_id": None,
        "expanded_comments_post_id": None,
        "feed_flash_success": None,
        "feed_flash_error": None,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


def _clear_session() -> None:
    for key in [
        "token",
        "user",
        "private_key_raw",
        "feed_items",
        "feed_next_cursor",
        "feed_has_more",
        "bundle_cache",
        "selected_peer_id",
        "editing_post_id",
        "editing_comment_id",
        "confirm_delete_comment_id",
        "expanded_comments_post_id",
        "feed_flash_success",
        "feed_flash_error",
    ]:
        st.session_state[key] = [] if key == "feed_items" else None
    st.session_state["feed_has_more"] = False


def _refresh_dashboard(reset_feed: bool = True) -> dict[str, Any]:
    token = st.session_state["token"]
    client = IntraSocialAsyncClient(API_BASE_URL, token=token)
    tag = st.session_state.get("feed_tag") or None
    bundle = run_async(client.fetch_dashboard_bundle(cursor=0, limit=8, tag=tag))
    st.session_state["user"] = bundle["me"]
    st.session_state["bundle_cache"] = bundle
    if reset_feed:
        st.session_state["feed_items"] = bundle["feed"]["items"]
        st.session_state["feed_next_cursor"] = bundle["feed"]["next_cursor"]
        st.session_state["feed_has_more"] = bundle["feed"]["has_more"]
    return bundle


def _render_auth_screen() -> None:
    lan_ip = get_lan_ip()
    lan_url = f"http://{lan_ip}:{UI_PORT}"

    st.markdown(
        f"""
        <div class="is-header">
            <div class="is-brand">IntraSocial</div>
            <div class="is-subtitle">
                LAN Internal Social Platform | End-to-End Encrypted Direct Messaging
            </div>
            <div style="margin-top:0.55rem;">
                <span class="is-badge is-badge-verified">E2EE: X25519 + AES-256-GCM</span>
                <span class="is-badge">LAN URL: {html.escape(lan_url)}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_login, tab_register = st.tabs(["Sign In", "Create Account"])

    with tab_login:
        with st.form("login_form"):
            username = st.text_input("Username", placeholder="e.g. alex")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign In", type="primary", use_container_width=True)

        if submitted:
            try:
                res = _api_request(
                    "POST",
                    "/api/v1/auth/login",
                    json_body={"username": username, "password": password},
                )
                priv_raw = decrypt_private_key(res["key_bundle"], password)
                st.session_state["token"] = res["access_token"]
                st.session_state["user"] = res["user"]
                st.session_state["private_key_raw"] = priv_raw
                _refresh_dashboard(reset_feed=True)
                st.rerun()
            except Exception as exc:
                st.error(f"Sign in failed: {exc}")

        with st.expander("Demo LAN Accounts"):
            st.markdown(
                """
                - **admin** / `AdminPass123!` (Administrator - IT & Security)
                - **priya** / `PriyaPass123!` (Moderator - Product)
                - **alex** / `AlexPass123!` (Member - Engineering)
                """
            )

    with tab_register:
        with st.form("register_form"):
            reg_username = st.text_input("Username", placeholder="letters, numbers, . _ -")
            reg_name = st.text_input("Full Name", placeholder="Jordan Patel")
            col1, col2 = st.columns(2)
            with col1:
                reg_dept = st.text_input("Department", value="Engineering")
            with col2:
                reg_title = st.text_input("Job Title", value="Team Member")
            reg_bio = st.text_area("Short Bio", height=80, placeholder="Role and focus area")
            reg_password = st.text_input("Password (min 6 chars)", type="password")
            reg_submit = st.form_submit_button(
                "Create Account & Generate E2EE Keys",
                type="primary",
                use_container_width=True,
            )

        if reg_submit:
            try:
                pub_b64, priv_raw = generate_e2ee_keypair()
                wrapped = encrypt_private_key(priv_raw, reg_password)
                res = _api_request(
                    "POST",
                    "/api/v1/auth/register",
                    json_body={
                        "username": reg_username,
                        "password": reg_password,
                        "display_name": reg_name,
                        "department": reg_dept,
                        "title": reg_title,
                        "bio": reg_bio,
                        "public_key": pub_b64,
                        **wrapped,
                    },
                )
                st.session_state["token"] = res["access_token"]
                st.session_state["user"] = res["user"]
                st.session_state["private_key_raw"] = priv_raw
                _refresh_dashboard(reset_feed=True)
                st.rerun()
            except Exception as exc:
                st.error(f"Registration failed: {exc}")


def _render_feed_view(bundle: dict[str, Any]) -> None:
    user = st.session_state["user"]
    token = st.session_state["token"]

    flash_ok = st.session_state.pop("feed_flash_success", None)
    if flash_ok:
        st.success(flash_ok)
    flash_err = st.session_state.pop("feed_flash_error", None)
    if flash_err:
        st.error(flash_err)

    with st.expander("Compose New Post", expanded=False):
        with st.form("create_post_form", clear_on_submit=True):
            post_title = st.text_input("Title", placeholder="Clear subject line")
            post_body = st.text_area("Update", height=110, placeholder="Share an update with your LAN team")
            post_tags = st.text_input("Tags (comma separated)", placeholder="engineering, release, security")
            can_pin = user["role"] in {"admin", "moderator"}
            pin_post = st.checkbox("Pin announcement to top", value=False) if can_pin else False
            create_btn = st.form_submit_button("Publish Post", type="primary", use_container_width=True)

        if create_btn:
            try:
                tags = [t.strip() for t in post_tags.split(",") if t.strip()]
                _api_request(
                    "POST",
                    "/api/v1/posts",
                    json_body={
                        "title": post_title,
                        "content": post_body,
                        "tags": tags,
                        "pinned": pin_post,
                    },
                    token=token,
                )
                _refresh_dashboard(reset_feed=True)
                st.rerun()
            except Exception as exc:
                st.error(f"Unable to publish post: {exc}")

    fcol1, fcol2, fcol3 = st.columns([3, 1, 1])
    with fcol1:
        new_tag = st.text_input(
            "Filter by tag",
            value=st.session_state.get("feed_tag", ""),
            placeholder="Filter feed by tag (e.g. engineering)",
            label_visibility="collapsed",
        )
    with fcol2:
        if st.button("Apply Filter", use_container_width=True):
            st.session_state["feed_tag"] = new_tag.strip().lower().lstrip("#")
            _refresh_dashboard(reset_feed=True)
            st.rerun()
    with fcol3:
        if st.button("Refresh", use_container_width=True):
            _refresh_dashboard(reset_feed=True)
            st.rerun()

    posts = st.session_state.get("feed_items") or []
    if not posts:
        st.info("No posts match the current filter.")
        return

    for post in posts:
        pid = post["post_id"]
        tags_html = "".join(
            f'<span class="is-tag">#{html.escape(tag)}</span>' for tag in post.get("tags", [])
        )
        pinned_badge = '<span class="is-badge">Pinned</span>' if post.get("pinned") else ""
        edited_meta = (
            f" | Edited {html.escape(post['updated_at'])}"
            if post.get("updated_at")
            else ""
        )
        st.markdown(
            f"""
            <div class="is-card">
                <div>{pinned_badge}<span class="is-badge">{html.escape(post['author_department'])}</span></div>
                <div class="is-card-title">{html.escape(post['title'])}</div>
                <div class="is-meta">
                    {html.escape(post['author_name'])} (@{html.escape(post['author_username'])})
                    | {html.escape(post['created_at'])}{edited_meta}
                </div>
                <div style="white-space:pre-wrap; color:#1e293b; line-height:1.5;">{html.escape(post['content'])}</div>
                <div style="margin-top:0.5rem;">{tags_html}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        can_edit_post = post["author_id"] == user["user_id"] or user["role"] == "admin"
        can_delete_post = post["author_id"] == user["user_id"] or user["role"] in {"admin", "moderator"}

        act1, act2, act3, act4 = st.columns([1.3, 2.5, 1.1, 1.1])
        with act1:
            like_label = f"Unlike ({post['likes_count']})" if post["liked_by_me"] else f"Like ({post['likes_count']})"
            if st.button(like_label, key=f"like_{pid}", use_container_width=True):
                _api_request("POST", f"/api/v1/posts/{pid}/like", token=token)
                _refresh_dashboard(reset_feed=True)
                st.rerun()
        with act3:
            if can_edit_post and st.button("Edit", key=f"edit_{pid}", use_container_width=True):
                st.session_state["editing_post_id"] = pid
                st.rerun()
        with act4:
            if can_delete_post and st.button("Delete", key=f"del_{pid}", use_container_width=True):
                try:
                    _api_request("DELETE", f"/api/v1/posts/{pid}", token=token)
                    if st.session_state.get("editing_post_id") == pid:
                        st.session_state["editing_post_id"] = None
                    st.session_state["feed_flash_success"] = "Post deleted successfully."
                    _refresh_dashboard(reset_feed=True)
                    st.rerun()
                except Exception as exc:
                    st.error(f"Unable to delete post: {exc}")

        if st.session_state.get("editing_post_id") == pid and can_edit_post:
            with st.form(f"edit_post_form_{pid}"):
                st.markdown("**Edit Post**")
                edit_title = st.text_input("Title", value=post["title"], key=f"edit_title_{pid}")
                edit_content = st.text_area(
                    "Content",
                    value=post["content"],
                    height=110,
                    key=f"edit_content_{pid}",
                )
                edit_tags_raw = st.text_input(
                    "Tags (comma separated)",
                    value=", ".join(post.get("tags", [])),
                    key=f"edit_tags_{pid}",
                )
                save_col, cancel_col = st.columns(2)
                with save_col:
                    save_post_btn = st.form_submit_button(
                        "Save Changes",
                        type="primary",
                        use_container_width=True,
                    )
                with cancel_col:
                    cancel_post_btn = st.form_submit_button(
                        "Cancel",
                        use_container_width=True,
                    )

            if save_post_btn:
                try:
                    parsed_tags = [t.strip() for t in edit_tags_raw.split(",") if t.strip()]
                    _api_request(
                        "PATCH",
                        f"/api/v1/posts/{pid}",
                        json_body={
                            "title": edit_title,
                            "content": edit_content,
                            "tags": parsed_tags,
                        },
                        token=token,
                    )
                    st.session_state["editing_post_id"] = None
                    st.session_state["feed_flash_success"] = "Post updated successfully."
                    _refresh_dashboard(reset_feed=True)
                    st.rerun()
                except Exception as exc:
                    st.error(f"Unable to update post: {exc}")
            elif cancel_post_btn:
                st.session_state["editing_post_id"] = None
                st.rerun()

        keep_open = st.session_state.get("expanded_comments_post_id") == pid
        with st.expander(f"Comments ({post['comments_count']})", expanded=keep_open):
            try:
                comments = _api_request("GET", f"/api/v1/posts/{pid}/comments", token=token)
            except Exception as exc:
                st.error(f"Could not load comments: {exc}")
                comments = []

            for c in comments:
                cid = c["comment_id"]
                is_edited_c = bool(c.get("updated_at") or c.get("is_edited"))
                edited_tag = (
                    " <span class='is-badge' style='margin-left:0.35rem;'>Edited</span>"
                    if is_edited_c
                    else ""
                )
                st.markdown(
                    f"**{html.escape(c['author_name'])}** (@{html.escape(c['author_username'])}) "
                    f"<span style='color:#64748b;font-size:0.78rem;'>{html.escape(c['created_at'])}</span>"
                    f"{edited_tag}<br/>"
                    f"{html.escape(c['content'])}",
                    unsafe_allow_html=True,
                )

                can_edit_comment = c["author_id"] == user["user_id"]
                can_delete_comment = c["author_id"] == user["user_id"] or user["role"] in {"admin", "moderator"}

                if st.session_state.get("editing_comment_id") == cid and can_edit_comment:
                    with st.form(f"edit_comment_form_{cid}"):
                        edited_comment_text = st.text_area(
                            "Edit Comment",
                            value=c["content"],
                            height=80,
                            key=f"edit_c_input_{cid}",
                        )
                        c_save_col, c_cancel_col = st.columns(2)
                        with c_save_col:
                            c_save_btn = st.form_submit_button(
                                "Save",
                                type="primary",
                                use_container_width=True,
                            )
                        with c_cancel_col:
                            c_cancel_btn = st.form_submit_button(
                                "Cancel",
                                use_container_width=True,
                            )
                    if c_save_btn:
                        try:
                            _api_request(
                                "PATCH",
                                f"/api/v1/posts/{pid}/comments/{cid}",
                                json_body={"content": edited_comment_text},
                                token=token,
                            )
                            st.session_state["editing_comment_id"] = None
                            st.session_state["expanded_comments_post_id"] = pid
                            st.session_state["feed_flash_success"] = "Comment updated successfully."
                            _refresh_dashboard(reset_feed=True)
                            st.rerun()
                        except Exception as exc:
                            st.error(f"Unable to update comment: {exc}")
                    elif c_cancel_btn:
                        st.session_state["editing_comment_id"] = None
                        st.session_state["expanded_comments_post_id"] = pid
                        st.rerun()
                elif st.session_state.get("confirm_delete_comment_id") == cid and can_delete_comment:
                    st.warning("Confirm deletion of this comment? This action cannot be undone.")
                    cd_col1, cd_col2 = st.columns(2)
                    with cd_col1:
                        if st.button("Confirm Delete", key=f"confirm_del_c_{cid}", type="primary", use_container_width=True):
                            try:
                                _api_request(
                                    "DELETE",
                                    f"/api/v1/posts/{pid}/comments/{cid}",
                                    token=token,
                                )
                                st.session_state["confirm_delete_comment_id"] = None
                                st.session_state["expanded_comments_post_id"] = pid
                                st.session_state["feed_flash_success"] = "Comment deleted successfully."
                                _refresh_dashboard(reset_feed=True)
                                st.rerun()
                            except Exception as exc:
                                st.error(f"Unable to delete comment: {exc}")
                    with cd_col2:
                        if st.button("Cancel", key=f"cancel_del_c_{cid}", use_container_width=True):
                            st.session_state["confirm_delete_comment_id"] = None
                            st.session_state["expanded_comments_post_id"] = pid
                            st.rerun()
                elif can_edit_comment or can_delete_comment:
                    c_act1, c_act2, _ = st.columns([1, 1, 3])
                    with c_act1:
                        if can_edit_comment and st.button("Edit", key=f"edit_c_{cid}", use_container_width=True):
                            st.session_state["editing_comment_id"] = cid
                            st.session_state["confirm_delete_comment_id"] = None
                            st.session_state["expanded_comments_post_id"] = pid
                            st.rerun()
                    with c_act2:
                        if can_delete_comment and st.button("Delete", key=f"del_c_{cid}", use_container_width=True):
                            st.session_state["confirm_delete_comment_id"] = cid
                            st.session_state["editing_comment_id"] = None
                            st.session_state["expanded_comments_post_id"] = pid
                            st.rerun()

                st.divider()

            with st.form(f"comment_form_{pid}", clear_on_submit=True):
                c_text = st.text_input("Add comment", key=f"c_input_{pid}", placeholder="Write a reply...")
                c_btn = st.form_submit_button("Post Comment")
            if c_btn and c_text.strip():
                try:
                    _api_request(
                        "POST",
                        f"/api/v1/posts/{pid}/comments",
                        json_body={"content": c_text},
                        token=token,
                    )
                    st.session_state["expanded_comments_post_id"] = pid
                    st.session_state["feed_flash_success"] = "Comment added successfully."
                    _refresh_dashboard(reset_feed=True)
                    st.rerun()
                except Exception as exc:
                    st.error(f"Comment error: {exc}")

    if st.session_state.get("feed_has_more"):
        next_cursor = st.session_state.get("feed_next_cursor")
        if st.button("Load More Posts", use_container_width=True, type="secondary"):
            params: dict[str, Any] = {"cursor": next_cursor, "limit": 8}
            if st.session_state.get("feed_tag"):
                params["tag"] = st.session_state["feed_tag"]
            more = _api_request("GET", "/api/v1/posts", params=params, token=token)
            st.session_state["feed_items"].extend(more["items"])
            st.session_state["feed_next_cursor"] = more["next_cursor"]
            st.session_state["feed_has_more"] = more["has_more"]
            st.rerun()


def _render_messages_view(bundle: dict[str, Any]) -> None:
    user = st.session_state["user"]
    token = st.session_state["token"]
    priv_raw = st.session_state.get("private_key_raw")
    directory = [u for u in bundle["directory"] if u["user_id"] != user["user_id"] and u["is_active"]]
    unread_by_sender = bundle["unread"].get("by_sender", {})

    if not directory:
        st.info("No other active members found in the directory yet.")
        return

    if not priv_raw:
        st.warning("Your E2EE private key is locked. Please sign out and sign back in to unlock messaging.")
        return

    peer_map = {u["user_id"]: u for u in directory}
    default_id = st.session_state.get("selected_peer_id")
    peer_ids = list(peer_map.keys())
    default_idx = peer_ids.index(default_id) if default_id in peer_ids else 0

    selected_id = st.selectbox(
        "Select Colleague",
        options=peer_ids,
        index=default_idx,
        format_func=lambda uid: (
            f"{peer_map[uid]['display_name']} (@{peer_map[uid]['username']} - {peer_map[uid]['department']})"
            + (f" [{unread_by_sender[uid]} unread]" if unread_by_sender.get(uid) else "")
        ),
    )
    st.session_state["selected_peer_id"] = selected_id
    peer = peer_map[selected_id]

    st.markdown(
        f"""
        <div class="is-card">
            <span class="is-badge is-badge-verified">E2EE Active</span>
            <strong>{html.escape(peer['display_name'])}</strong> (@{html.escape(peer['username'])})
            <div class="is-meta" style="margin-top:0.35rem;">
                Peer Key Fingerprint: <span class="is-mono">{html.escape(peer['key_fingerprint'])}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    try:
        thread = _api_request("GET", f"/api/v1/messages/thread/{selected_id}", token=token)
    except Exception as exc:
        st.error(f"Could not fetch thread: {exc}")
        thread = []

    if not thread:
        st.caption("No messages in this encrypted conversation yet.")
    else:
        for msg in thread:
            is_self = msg["sender_id"] == user["user_id"]
            try:
                plaintext = decrypt_message(
                    msg["ciphertext"],
                    msg["nonce"],
                    priv_raw,
                    peer["public_key"],
                    msg["sender_id"],
                    msg["recipient_id"],
                )
            except Exception:
                plaintext = "[Unable to decrypt message with current key]"

            css_cls = "is-msg-self" if is_self else "is-msg-peer"
            sender_label = "You" if is_self else peer["display_name"]
            st.markdown(
                f"""
                <div class="{css_cls}">
                    <div class="is-meta" style="margin-bottom:0.2rem;">
                        <strong>{html.escape(sender_label)}</strong> | {html.escape(msg['created_at'])}
                    </div>
                    <div style="white-space:pre-wrap;">{html.escape(plaintext)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        with st.expander("Inspect Server Ciphertext (Zero-Plaintext Verification)"):
            st.caption("Raw payloads stored in SQLite and returned by the REST API:")
            st.json(
                [
                    {
                        "message_id": m["message_id"],
                        "ciphertext": m["ciphertext"],
                        "nonce": m["nonce"],
                    }
                    for m in thread[-3:]
                ]
            )

    with st.form("send_dm_form", clear_on_submit=True):
        draft = st.text_area("Encrypted Message", height=90, placeholder="Encrypted locally before sending...")
        send_col1, send_col2 = st.columns([3, 1])
        with send_col1:
            send_btn = st.form_submit_button("Encrypt & Send", type="primary", use_container_width=True)
        with send_col2:
            refresh_btn = st.form_submit_button("Check New", use_container_width=True)

    if send_btn and draft.strip():
        try:
            ciphertext, nonce = encrypt_message(
                draft.strip(),
                priv_raw,
                peer["public_key"],
                user["user_id"],
                peer["user_id"],
            )
            _api_request(
                "POST",
                "/api/v1/messages",
                json_body={
                    "recipient_id": peer["user_id"],
                    "ciphertext": ciphertext,
                    "nonce": nonce,
                },
                token=token,
            )
            _refresh_dashboard(reset_feed=False)
            st.rerun()
        except Exception as exc:
            st.error(f"Message failed: {exc}")
    elif refresh_btn:
        _refresh_dashboard(reset_feed=False)
        st.rerun()


def _render_directory_view(bundle: dict[str, Any]) -> None:
    user = st.session_state["user"]
    token = st.session_state["token"]
    search_term = st.text_input("Search Directory", placeholder="Search by name, username, or department")
    members = bundle["directory"]
    if search_term.strip():
        q = search_term.strip().lower()
        members = [
            m
            for m in members
            if q in m["username"].lower() or q in m["display_name"].lower() or q in m["department"].lower()
        ]

    for m in members:
        status_label = "Active" if m["is_active"] else "Inactive"
        st.markdown(
            f"""
            <div class="is-card">
                <span class="is-badge">{html.escape(m['role'])}</span>
                <span class="is-badge">{html.escape(m['department'])}</span>
                <span class="is-badge">{status_label}</span>
                <div class="is-card-title">{html.escape(m['display_name'])} (@{html.escape(m['username'])})</div>
                <div class="is-meta">{html.escape(m['title'])} | Last seen: {html.escape(m['last_seen'])}</div>
                <div>{html.escape(m['bio'] or 'No bio added yet.')}</div>
                <div class="is-meta" style="margin-top:0.45rem;">
                    Public Key Fingerprint: <span class="is-mono">{html.escape(m['key_fingerprint'])}</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if m["user_id"] != user["user_id"] and m["is_active"]:
            if st.button(f"Message {m['display_name']}", key=f"dm_jump_{m['user_id']}"):
                st.session_state["selected_peer_id"] = m["user_id"]
                st.session_state["active_nav"] = "Messages"
                st.rerun()

    if user["role"] == "admin":
        st.subheader("Administrator Access Control")
        others = [m for m in bundle["directory"] if m["user_id"] != user["user_id"]]
        if others:
            target_map = {m["user_id"]: m for m in others}
            target_id = st.selectbox(
                "Target Member",
                options=list(target_map.keys()),
                format_func=lambda uid: f"{target_map[uid]['display_name']} (@{target_map[uid]['username']})",
            )
            current_target = target_map[target_id]
            new_role = st.selectbox(
                "Assigned Role",
                options=["member", "moderator", "admin"],
                index=["member", "moderator", "admin"].index(current_target["role"]),
            )
            new_active = st.checkbox("Account Active", value=current_target["is_active"])
            if st.button("Update Member Access", type="primary"):
                try:
                    _api_request(
                        "PATCH",
                        f"/api/v1/users/{target_id}/role",
                        json_body={"role": new_role, "is_active": new_active},
                        token=token,
                    )
                    _refresh_dashboard(reset_feed=False)
                    st.success("Member access updated.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Update failed: {exc}")


def _render_integrations_view() -> None:
    user = st.session_state["user"]
    token = st.session_state["token"]

    st.subheader("External Integrations & Async Feeds")
    st.caption(
        "Fetch multiple configured HTTP/JSON endpoints concurrently using asyncio.gather, "
        "or publish external system webhooks into the internal feed."
    )

    try:
        integrations = _api_request("GET", "/api/v1/integrations", token=token)
    except Exception as exc:
        st.error(f"Could not list integrations: {exc}")
        integrations = []

    if user["role"] in {"admin", "moderator"}:
        with st.expander("Register External Endpoint", expanded=not integrations):
            with st.form("add_integration_form", clear_on_submit=True):
                int_name = st.text_input("Integration Name", value="LAN-Core-Monitor")
                int_url = st.text_input(
                    "Endpoint URL",
                    value=f"{API_BASE_URL}/api/v1/integrations/sample-status",
                )
                add_int = st.form_submit_button("Register Endpoint", type="primary")
            if add_int:
                try:
                    _api_request(
                        "POST",
                        "/api/v1/integrations",
                        json_body={"name": int_name, "endpoint_url": int_url, "kind": "json_feed"},
                        token=token,
                    )
                    st.success("Integration registered.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Registration failed: {exc}")

    if integrations:
        for item in integrations:
            col_a, col_b = st.columns([4, 1])
            with col_a:
                st.markdown(
                    f"**{html.escape(item['name'])}** — `{html.escape(item['endpoint_url'])}`"
                )
            with col_b:
                if user["role"] in {"admin", "moderator"} and st.button(
                    "Remove", key=f"rm_int_{item['integration_id']}"
                ):
                    _api_request(
                        "DELETE",
                        f"/api/v1/integrations/{item['integration_id']}",
                        token=token,
                    )
                    st.rerun()

        if st.button("Fetch All Endpoints Concurrently (Async I/O)", type="primary"):
            try:
                res = _api_request("POST", "/api/v1/integrations/fetch", token=token)
                st.json(res)
            except Exception as exc:
                st.error(f"Concurrent fetch failed: {exc}")
    else:
        st.info("No external endpoints registered yet.")

    st.divider()
    st.subheader("Inbound Webhook Publisher")
    with st.form("webhook_form", clear_on_submit=True):
        wh_source = st.text_input("Source System", value="CI-CD-Runner")
        wh_title = st.text_input("Event Title", placeholder="Build #412 Deployed to Staging")
        wh_content = st.text_area("Event Details", height=85, placeholder="Summary of external event")
        wh_submit = st.form_submit_button("Publish Webhook to Feed", use_container_width=True)

    if wh_submit:
        try:
            _api_request(
                "POST",
                "/api/v1/integrations/webhook",
                json_body={
                    "source": wh_source,
                    "title": wh_title,
                    "content": wh_content,
                    "tags": ["integration", "webhook"],
                },
                token=token,
            )
            _refresh_dashboard(reset_feed=True)
            st.success("Webhook event published to the feed.")
        except Exception as exc:
            st.error(f"Webhook publish failed: {exc}")


def _render_profile_view(bundle: dict[str, Any]) -> None:
    user = st.session_state["user"]
    token = st.session_state["token"]
    health = bundle["health"]

    st.subheader("My Profile")
    with st.form("profile_form"):
        p_name = st.text_input("Display Name", value=user["display_name"])
        p_dept = st.text_input("Department", value=user["department"])
        p_title = st.text_input("Job Title", value=user["title"])
        p_bio = st.text_area("Bio", value=user["bio"], height=90)
        save_btn = st.form_submit_button("Save Profile", type="primary", use_container_width=True)

    if save_btn:
        try:
            updated = _api_request(
                "PATCH",
                "/api/v1/users/me",
                json_body={
                    "display_name": p_name,
                    "department": p_dept,
                    "title": p_title,
                    "bio": p_bio,
                },
                token=token,
            )
            st.session_state["user"] = updated
            _refresh_dashboard(reset_feed=False)
            st.success("Profile updated.")
        except Exception as exc:
            st.error(f"Update failed: {exc}")

    st.subheader("Security & LAN Session Details")
    st.markdown(
        f"""
        <div class="is-card">
            <div><strong>LAN Web URL:</strong> <span class="is-mono">{html.escape(health['ui_lan_url'])}</span></div>
            <div><strong>E2EE Protocol:</strong> {html.escape(health['e2ee'])}</div>
            <div><strong>Your Public Key Fingerprint:</strong> <span class="is-mono">{html.escape(key_fingerprint(user['public_key']))}</span></div>
            <div><strong>Private Key Unlocked in Session:</strong> {"Yes" if st.session_state.get("private_key_raw") else "No"}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def main() -> None:
    st.set_page_config(
        page_title="IntraSocial - LAN Internal Social Platform",
        layout="centered",
        initial_sidebar_state="collapsed",
    )
    st.markdown(MOBILE_FRIENDLY_CSS, unsafe_allow_html=True)
    _init_session()

    if not st.session_state.get("token"):
        _render_auth_screen()
        return

    try:
        bundle = st.session_state.get("bundle_cache") or _refresh_dashboard(reset_feed=True)
    except Exception as exc:
        st.error(f"Session expired or API unreachable: {exc}")
        _clear_session()
        if st.button("Return to Sign In"):
            st.rerun()
        return

    user = st.session_state["user"]
    unread_total = bundle["unread"].get("total_unread", 0)
    health = bundle["health"]

    top_left, top_right = st.columns([4, 1.3])
    with top_left:
        st.markdown(
            f"""
            <div class="is-header" style="margin-bottom:0.5rem;">
                <div class="is-brand">IntraSocial</div>
                <div class="is-subtitle">
                    {html.escape(user['display_name'])} (@{html.escape(user['username'])})
                    | {html.escape(user['department'])}
                    | Role: {html.escape(user['role'].upper())}
                    | Unread DMs: {unread_total}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with top_right:
        st.write("")
        if st.button("Sign Out", use_container_width=True):
            _clear_session()
            st.rerun()

    with st.sidebar:
        st.subheader("LAN Access")
        st.code(health["ui_lan_url"], language=None)
        st.caption(f"REST API Docs: http://{health['lan_ip']}:8000/docs")
        st.divider()
        st.subheader("Encryption")
        st.caption(health["e2ee"])
        st.caption(f"Fingerprint: {user['key_fingerprint']}")

    nav_options = ["Feed", "Messages", "Directory", "Integrations", "Profile"]
    current_nav = st.session_state.get("active_nav", "Feed")
    selected_nav = st.radio(
        "Navigation",
        options=nav_options,
        index=nav_options.index(current_nav) if current_nav in nav_options else 0,
        horizontal=True,
        label_visibility="collapsed",
    )
    st.session_state["active_nav"] = selected_nav

    if selected_nav == "Feed":
        _render_feed_view(bundle)
    elif selected_nav == "Messages":
        _render_messages_view(bundle)
    elif selected_nav == "Directory":
        _render_directory_view(bundle)
    elif selected_nav == "Integrations":
        _render_integrations_view()
    elif selected_nav == "Profile":
        _render_profile_view(bundle)


if __name__ == "__main__":
    main()
