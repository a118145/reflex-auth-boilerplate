"""Deleting auth rows that can no longer matter; ``housekeeping`` runs it daily."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import delete, func, or_
from sqlmodel import Session, col, select

from ...utils.logging import get_logger
from .. import settings
from ..models import AuthAuditEvent, AuthLinkToken, AuthLoginAttempt, AuthSession, now
from .sessions import ADMIN_CREDENTIAL

log = get_logger(__name__)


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
