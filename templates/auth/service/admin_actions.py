"""What the admin does to accounts and sessions."""

from __future__ import annotations

from sqlalchemy import delete, update
from sqlmodel import Session, col, select

from ...utils.logging import get_logger
from .. import merge_hooks
from ..models import AuthLinkToken, AuthSession, AuthUser, AuthUserEmail, now
from .accounts import _is_admin_account, _require_admin
from .audit_log import audit
from .sessions import _revoke_where

log = get_logger(__name__)

# Admin actions. Each one checks that its actor is the admin account
# (``_require_admin``), in addition to ``auth=is_admin`` on the event handlers
# that call them; the remaining checks protect the data.


class AdminActionError(Exception):
    """An admin action that is refused; the message is shown to the admin."""


def revoke_session(db: Session, session_id: int, *, actor_user_id: int) -> None:
    _require_admin(db, actor_user_id)
    row = db.get(AuthSession, session_id)
    if row is None:
        raise AdminActionError("That session no longer exists.")
    _revoke_where(db, col(AuthSession.id) == session_id)
    audit(
        db,
        "admin.session_revoked",
        actor_user_id=actor_user_id,
        subject_user_id=row.user_id,
        detail=f"session={session_id}",
    )
    db.commit()


def set_blocked(db: Session, user_id: int, blocked: bool, *, actor_user_id: int) -> None:
    _require_admin(db, actor_user_id)
    user = db.get(AuthUser, user_id)
    if user is None:
        raise AdminActionError("That account no longer exists.")
    if _is_admin_account(db, user_id):
        raise AdminActionError("The admin account cannot be blocked.")
    user.blocked_at = now() if blocked else None
    db.add(user)
    count = _revoke_where(db, col(AuthSession.user_id) == user_id) if blocked else 0
    audit(
        db,
        "admin.user_blocked" if blocked else "admin.user_unblocked",
        actor_user_id=actor_user_id,
        subject_user_id=user_id,
        detail=f"sessions={count}" if blocked else "",
    )
    db.commit()


def merge_users(db: Session, source_id: int, target_id: int, *, actor_user_id: int) -> None:
    """Fold ``source`` into ``target``: its addresses move over, app data is
    re-pointed by ``merge_hooks``, every session of both accounts ends, and the
    source account is deleted. All in one transaction."""
    _require_admin(db, actor_user_id)
    if source_id == target_id:
        raise AdminActionError("Pick two different accounts.")
    source, target = db.get(AuthUser, source_id), db.get(AuthUser, target_id)
    if source is None or target is None:
        raise AdminActionError("One of the accounts no longer exists.")
    if _is_admin_account(db, source_id) or _is_admin_account(db, target_id):
        raise AdminActionError("The admin account cannot be merged.")
    if source.blocked_at is not None or target.blocked_at is not None:
        raise AdminActionError("Unblock both accounts before merging them.")

    moved = list(db.exec(select(AuthUserEmail).where(AuthUserEmail.user_id == source_id)).all())
    for row in moved:
        row.user_id = target_id
        db.add(row)
    revoked = _revoke_where(db, col(AuthSession.user_id).in_([source_id, target_id]))
    # Sessions keep their history but now point at the surviving account.
    db.exec(
        update(AuthSession).where(col(AuthSession.user_id) == source_id).values(user_id=target_id)
    )
    for hook in merge_hooks.MERGE_HOOKS:
        hook(db, source_id, target_id)
    db.flush()
    db.delete(source)
    audit(
        db,
        "admin.users_merged",
        actor_user_id=actor_user_id,
        subject_user_id=target_id,
        detail=f"source={source_id} emails={len(moved)} sessions={revoked}",
    )
    db.commit()


def delete_user(db: Session, user_id: int, new_owner_id: int, *, actor_user_id: int) -> None:
    """Delete an account: ``merge_hooks.HAND_OVER_HOOKS`` give its app data to
    ``new_owner_id``, then its addresses, sessions and links go. All in one
    transaction; the audit log keeps the bare id."""
    _require_admin(db, actor_user_id)
    if user_id == actor_user_id:
        raise AdminActionError("You cannot delete your own account.")
    if user_id == new_owner_id:
        raise AdminActionError("Pick another account as the new owner.")
    user, owner = db.get(AuthUser, user_id), db.get(AuthUser, new_owner_id)
    if user is None or owner is None:
        raise AdminActionError("One of the accounts no longer exists.")
    if _is_admin_account(db, user_id) or _is_admin_account(db, new_owner_id):
        raise AdminActionError("The admin account cannot be deleted or take over data.")
    if owner.blocked_at is not None:
        raise AdminActionError("Unblock the new owner first.")

    emails = list(db.exec(select(AuthUserEmail.email).where(AuthUserEmail.user_id == user_id)))
    for hook in merge_hooks.HAND_OVER_HOOKS:
        hook(db, user_id, new_owner_id)
    db.exec(delete(AuthLinkToken).where(col(AuthLinkToken.email).in_(emails)))
    ended = db.exec(delete(AuthSession).where(col(AuthSession.user_id) == user_id)).rowcount
    db.exec(delete(AuthUserEmail).where(col(AuthUserEmail.user_id) == user_id))
    db.flush()
    db.delete(user)
    audit(
        db,
        "admin.user_deleted",
        actor_user_id=actor_user_id,
        subject_user_id=user_id,
        detail=f"new_owner={new_owner_id} emails={len(emails)} sessions={ended}",
    )
    db.commit()
    log.info("user.delete", user_id=user_id, new_owner_id=new_owner_id)
