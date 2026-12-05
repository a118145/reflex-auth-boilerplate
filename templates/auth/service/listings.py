"""What the admin area lists and counts."""

from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, func
from sqlmodel import Session, col, select

from ..models import AuthAuditEvent, AuthSession, AuthUser, AuthUserEmail, now, utc
from .accounts import _require_admin, admin_user_id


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
