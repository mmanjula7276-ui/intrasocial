"""Unit tests for OOP domain models and access-control decorators."""

from __future__ import annotations

import pytest

from app.core.decorators import audit_action, require_auth, require_owner_or_admin, require_role
from app.core.security import AuthenticationError, AuthorizationError, hash_password
from app.models.domain import Comment, Message, Post, Role, User


def _make_user(user_id: str, username: str, role: Role, is_active: bool = True) -> User:
    pw_hash, pw_salt = hash_password("Secret123!")
    return User(
        user_id=user_id,
        username=username,
        display_name=username.title(),
        department="Engineering",
        title="Engineer",
        bio="Test bio",
        role=role,
        password_hash=pw_hash,
        password_salt=pw_salt,
        public_key="AAAA",
        encrypted_private_key="BBBB",
        key_wrap_salt="CCCC",
        key_wrap_nonce="DDDD",
        is_active=is_active,
    )


def test_oop_models_validation_and_methods() -> None:
    admin = _make_user("u1", "admin_user", Role.ADMIN)
    member = _make_user("u2", "member_user", Role.MEMBER)

    assert admin.check_password("Secret123!") is True
    assert admin.check_password("WrongPass") is False
    assert admin.can_moderate() is True
    assert member.can_moderate() is False
    assert "password_hash" not in admin.to_public_dict()

    post = Post(
        post_id="p1",
        author_id="u2",
        author_username="member_user",
        author_name="Member",
        author_department="Engineering",
        title="Release Update",
        content="All systems go.",
        tags=["#Release", "engineering", "release"],
    )
    assert post.tags == ["release", "engineering"]
    assert post.can_edit(member) is True
    assert post.can_edit(admin) is True
    assert post.can_delete(member) is True
    assert post.can_delete(admin) is True

    moderator = _make_user("u4", "mod_user", Role.MODERATOR)
    other = _make_user("u3", "other_user", Role.MEMBER)
    assert post.can_edit(other) is False
    assert post.can_edit(moderator) is False
    assert post.can_delete(other) is False

    comment = Comment(
        comment_id="c1",
        post_id="p1",
        author_id="u3",
        author_username="other_user",
        author_name="Other",
        content="Looks great.",
    )
    assert comment.can_edit(other) is True
    assert comment.can_edit(member) is False
    assert comment.can_edit(admin) is False
    assert comment.can_delete(other) is True
    assert comment.can_delete(admin) is True
    assert comment.can_delete(moderator) is True
    assert comment.can_delete(member) is False

    msg = Message(
        message_id="m1",
        sender_id="u1",
        recipient_id="u2",
        ciphertext="cipher",
        nonce="nonce",
        sender_public_key="pub",
    )
    assert msg.involves("u1") is True
    assert msg.involves("u3") is False

    with pytest.raises(ValueError):
        Message(
            message_id="m2",
            sender_id="u1",
            recipient_id="u1",
            ciphertext="cipher",
            nonce="nonce",
            sender_public_key="pub",
        )


def test_decorators_enforce_auth_and_rbac() -> None:
    admin = _make_user("u1", "admin_one", Role.ADMIN)
    member = _make_user("u2", "member_one", Role.MEMBER)
    inactive = _make_user("u3", "disabled", Role.ADMIN, is_active=False)

    @require_auth
    @require_role("admin")
    @audit_action("test.admin_action")
    def admin_only(*, current_user: User) -> str:
        return f"ok:{current_user.username}"

    assert admin_only(current_user=admin) == "ok:admin_one"

    with pytest.raises(AuthenticationError):
        admin_only(current_user=None)  # type: ignore[arg-type]

    with pytest.raises(AuthenticationError):
        admin_only(current_user=inactive)

    with pytest.raises(AuthorizationError):
        admin_only(current_user=member)

    @require_auth
    @require_owner_or_admin(lambda owner_id, **_: owner_id)
    def delete_item(owner_id: str, *, current_user: User) -> str:
        return f"deleted:{owner_id}"

    assert delete_item("u2", current_user=member) == "deleted:u2"
    assert delete_item("u2", current_user=admin) == "deleted:u2"
    with pytest.raises(AuthorizationError):
        delete_item("u1", current_user=member)
