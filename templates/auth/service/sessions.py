"""Sessions: created at sign-in, resolved on every request, ended at sign-out."""

from __future__ import annotations

import dataclasses
import hashlib

from sqlalchemy import ColumnElement, update
from sqlmodel import Session, col, select

from ...utils.logging import get_logger
from .. import security, settings
from ..models import AuthAuditEvent, AuthSession, AuthUser, now, utc
from .audit_log import audit

log = get_logger(__name__)


@dataclasses.dataclass(frozen=True)
class Identity:
    """Who a valid session belongs to. Never sent to the client as a whole."""

    session_id: int
    user_id: int
    email: str
    is_admin: bool


def _create_session(
    db: Session,
    user: AuthUser,
    email: str,
    *,
    is_admin: bool,
    client_ip: str,
    user_agent: str,
) -> str:
    assert user.id is not None
    token = security.new_token()
    db.add(
        AuthSession(
            user_id=user.id,
            token_hash=security.token_hash(token),
            email=email,
            is_admin=is_admin,
            client_ip=client_ip,
            user_agent=user_agent[:300],
            expires_at=now()
            + (settings.ADMIN_SESSION_EXPIRATION if is_admin else settings.SESSION_EXPIRATION),
        )
    )
    user.last_login_at = now()
    db.add(user)
    return token


def resolve_session(db: Session, token_hash: str) -> Identity | None:
    """The identity behind a session-token digest, if the session is live and
    its account is not blocked. An admin session ends once ``ADMIN_EMAIL``
    names another address."""
    if not token_hash:
        return None
    row = db.exec(select(AuthSession).where(AuthSession.token_hash == token_hash)).first()
    if row is None or row.id is None or row.revoked_at is not None or utc(row.expires_at) <= now():
        return None
    user = db.get(AuthUser, row.user_id)
    if user is None or user.blocked_at is not None:
        return None
    if row.is_admin and row.email != settings.ADMIN_EMAIL:
        return None
    return Identity(session_id=row.id, user_id=row.user_id, email=row.email, is_admin=row.is_admin)


def _revoke_where(db: Session, *conditions: ColumnElement[bool]) -> int:
    result = db.exec(
        update(AuthSession)
        .where(col(AuthSession.revoked_at).is_(None), *conditions)
        .values(revoked_at=now())
    )
    return int(result.rowcount)


def logout(db: Session, token_hash: str, *, everywhere: bool, client_ip: str) -> None:
    identity = resolve_session(db, token_hash)
    if identity is None:
        return
    if everywhere:
        count = _revoke_where(db, col(AuthSession.user_id) == identity.user_id)
    else:
        count = _revoke_where(db, col(AuthSession.id) == identity.session_id)
    audit(
        db,
        "auth.logout_everywhere" if everywhere else "auth.logout",
        actor_user_id=identity.user_id,
        subject_user_id=identity.user_id,
        client_ip=client_ip,
        detail=f"sessions={count}",
    )
    db.commit()


ADMIN_CREDENTIAL = "admin.credential"


def check_admin_credential(db: Session) -> int:
    """End every admin session when ``ADMIN_EMAIL`` or ``ADMIN_PASSWORD_HASH``
    changed since the last check, or none was recorded. The audit row keeps a
    SHA-256 fingerprint of both, never the hash. Returns the sessions ended."""
    credential = f"{settings.ADMIN_EMAIL or ''}\n{settings.ADMIN_PASSWORD_HASH or ''}"
    fingerprint = hashlib.sha256(credential.encode()).hexdigest()
    last = db.exec(
        select(AuthAuditEvent.detail)
        .where(col(AuthAuditEvent.event) == ADMIN_CREDENTIAL)
        .order_by(col(AuthAuditEvent.id).desc())
    ).first()
    if last == fingerprint:
        return 0
    count = _revoke_where(db, col(AuthSession.is_admin).is_(True))
    audit(db, ADMIN_CREDENTIAL, detail=fingerprint)
    db.commit()
    log.info("auth.admin_sessions_revoked", sessions=count)
    return count
