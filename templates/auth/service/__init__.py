"""Every auth database operation, as plain functions over a ``Session``.

No Reflex state and no HTTP in here: endpoints, the middleware and the admin
state call these, and tests call them against a throwaway database. Each
function commits its own work.

Outcomes that the outside world must not be able to tell apart (unknown
address, foreign domain, blocked account, rate limit) are distinguished here
for the audit log only — callers show the same message for all of them.

A package of one module per area; everything public is re-exported here, so
callers write ``from ..auth import service`` and ``service.request_link(...)``.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, delete, func, or_, update
from sqlmodel import Session, col, select

from ...utils.logging import get_logger
from .. import merge_hooks, settings
from ..models import (
    AuthAuditEvent,
    AuthLinkToken,
    AuthLoginAttempt,
    AuthSession,
    AuthUser,
    AuthUserEmail,
    now,
    utc,
)
from .accounts import (
    NotAdmin,
    _is_admin_account,
    _require_admin,
    admin_user_id,
)
from .admin_password import (
    AdminOutcome,
    admin_login,
)
from .audit_log import (
    audit,
)
from .links import (
    LINK_FLOOD,
    LINK_REQUESTED,
    LinkOutcome,
    peek_link,
    redeem_link,
    request_link,
)
from .sessions import (
    ADMIN_CREDENTIAL,
    Identity,
    _revoke_where,
    check_admin_credential,
    logout,
    resolve_session,
)

log = get_logger(__name__)


class AdminActionError(Exception):
    """An admin action that is refused; the message is shown to the admin."""


# --------------------------------------------------------------------------
# Admin actions. Each one checks that its actor is the admin account
# (``_require_admin``), in addition to ``auth=is_admin`` on the event handlers
# that call them; the remaining checks protect the data.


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


# --------------------------------------------------------------------------
# Housekeeping


def purge_expired(db: Session, older_than: timedelta) -> dict[str, int]:
    """Delete auth rows that can no longer matter, once they are older than
    ``older_than``: spent or expired links, ended or expired sessions, and
    admin login attempts (the lockout window is far shorter). Audit events
    go after ``AUDIT_RETENTION`` (``auth.*``) or ``ADMIN_AUDIT_RETENTION``
    (``admin.*``), except the newest ``admin.credential`` row, which
    ``check_admin_credential`` compares with. Accounts are never touched.
    Returns the deleted counts per table."""
    cutoff = now() - older_than
    event, created = col(AuthAuditEvent.event), col(AuthAuditEvent.created_at)
    credential = db.exec(select(func.max(AuthAuditEvent.id)).where(event == ADMIN_CREDENTIAL)).one()
    results = {
        "links": db.exec(
            delete(AuthLinkToken).where(
                col(AuthLinkToken.created_at) < cutoff,
                or_(col(AuthLinkToken.used_at).is_not(None), col(AuthLinkToken.expires_at) < now()),
            )
        ),
        "sessions": db.exec(
            delete(AuthSession).where(
                or_(col(AuthSession.revoked_at) < cutoff, col(AuthSession.expires_at) < cutoff)
            )
        ),
        "login_attempts": db.exec(
            delete(AuthLoginAttempt).where(col(AuthLoginAttempt.created_at) < cutoff)
        ),
        "audit": db.exec(
            delete(AuthAuditEvent).where(
                col(AuthAuditEvent.id) != (credential or 0),
                or_(
                    event.startswith("auth.") & (created < now() - settings.AUDIT_RETENTION),
                    event.startswith("admin.") & (created < now() - settings.ADMIN_AUDIT_RETENTION),
                ),
            )
        ),
    }
    db.commit()
    counts = {name: int(result.rowcount) for name, result in results.items()}
    log.info("auth.purge", **counts)
    return counts


# --------------------------------------------------------------------------
# Admin listings


@dataclasses.dataclass(frozen=True)
class UserRow:
    id: int
    emails: str
    created_at: str
    last_login_at: str
    blocked: bool
    active_sessions: int
    is_admin: bool


@dataclasses.dataclass(frozen=True)
class SessionRow:
    id: int
    user_id: int
    email: str
    is_admin: bool
    client_ip: str
    user_agent: str
    created_at: str
    expires_at: str


@dataclasses.dataclass(frozen=True)
class AuditRow:
    id: int
    created_at: str
    event: str
    actor: str
    subject: str
    client_ip: str
    detail: str


def _fmt(value: datetime | None) -> str:
    return utc(value).strftime("%Y-%m-%d %H:%M UTC") if value else "—"


def _emails_by_user(db: Session) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {}
    for row in db.exec(select(AuthUserEmail).order_by(col(AuthUserEmail.email))).all():
        out.setdefault(row.user_id, []).append(row.email)
    return out


def _live_session_filter() -> list[ColumnElement[bool]]:
    return [col(AuthSession.revoked_at).is_(None), col(AuthSession.expires_at) > now()]


def list_users(db: Session, *, actor_user_id: int) -> list[UserRow]:
    _require_admin(db, actor_user_id)
    emails = _emails_by_user(db)
    admin_id = admin_user_id(db)
    counts = dict(
        db.exec(
            select(AuthSession.user_id, func.count())
            .where(*_live_session_filter())
            .group_by(col(AuthSession.user_id))
        ).all()
    )
    return [
        UserRow(
            id=u.id,
            emails=", ".join(emails.get(u.id, [])),
            created_at=_fmt(u.created_at),
            last_login_at=_fmt(u.last_login_at),
            blocked=u.blocked_at is not None,
            active_sessions=int(counts.get(u.id, 0)),
            is_admin=u.id == admin_id,
        )
        for u in db.exec(select(AuthUser).order_by(col(AuthUser.id))).all()
        if u.id is not None
    ]


def list_sessions(db: Session, *, actor_user_id: int) -> list[SessionRow]:
    _require_admin(db, actor_user_id)
    rows = db.exec(
        select(AuthSession)
        .where(*_live_session_filter())
        .order_by(col(AuthSession.created_at).desc())
    ).all()
    return [
        SessionRow(
            id=s.id,
            user_id=s.user_id,
            email=s.email,
            is_admin=s.is_admin,
            client_ip=s.client_ip,
            user_agent=s.user_agent,
            created_at=_fmt(s.created_at),
            expires_at=_fmt(s.expires_at),
        )
        for s in rows
        if s.id is not None
    ]


def list_audit(db: Session, *, actor_user_id: int, limit: int = 200) -> list[AuditRow]:
    _require_admin(db, actor_user_id)
    emails = _emails_by_user(db)

    def who(user_id: int | None) -> str:
        if user_id is None:
            return "—"
        return ", ".join(emails.get(user_id, [])) or f"#{user_id} (deleted)"

    rows = db.exec(
        select(AuthAuditEvent).order_by(col(AuthAuditEvent.id).desc()).limit(limit)
    ).all()
    return [
        AuditRow(
            id=r.id,
            created_at=_fmt(r.created_at),
            event=r.event,
            actor=who(r.actor_user_id),
            subject=who(r.subject_user_id)
            if r.subject_user_id
            else (f"hash {r.email_hash}" if r.email_hash else "—"),
            client_ip=r.client_ip or "—",
            detail=r.detail,
        )
        for r in rows
        if r.id is not None
    ]


@dataclasses.dataclass(frozen=True)
class AdminCounts:
    users: int
    live_sessions: int
    audit_last_week: int


def admin_counts(db: Session, *, actor_user_id: int) -> AdminCounts:
    """The three numbers on the admin dashboard."""
    _require_admin(db, actor_user_id)

    def count(table: type, *where: ColumnElement[bool]) -> int:
        return int(db.exec(select(func.count()).select_from(table).where(*where)).one())

    week_ago = now() - timedelta(days=7)
    return AdminCounts(
        users=count(AuthUser),
        live_sessions=count(AuthSession, *_live_session_filter()),
        audit_last_week=count(AuthAuditEvent, col(AuthAuditEvent.created_at) >= week_ago),
    )


__all__ = [
    "ADMIN_CREDENTIAL",
    "LINK_FLOOD",
    "LINK_REQUESTED",
    "AdminActionError",
    "AdminCounts",
    "AdminOutcome",
    "AuditRow",
    "Identity",
    "LinkOutcome",
    "NotAdmin",
    "SessionRow",
    "UserRow",
    "admin_counts",
    "admin_login",
    "admin_user_id",
    "audit",
    "check_admin_credential",
    "delete_user",
    "list_audit",
    "list_sessions",
    "list_users",
    "logout",
    "merge_users",
    "peek_link",
    "purge_expired",
    "redeem_link",
    "request_link",
    "resolve_session",
    "revoke_session",
    "set_blocked",
]
