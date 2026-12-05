"""The audit log, and what one client IP's rate bucket has done recently."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import ColumnElement, func
from sqlalchemy.orm import Mapped
from sqlmodel import Session, col, select

from ...utils.logging import get_logger
from .. import security, settings
from ..models import AuthAuditEvent, now

log = get_logger(__name__)


def audit(
    db: Session,
    event: str,
    *,
    actor_user_id: int | None = None,
    subject_user_id: int | None = None,
    email: str | None = None,
    client_ip: str = "",
    detail: str = "",
) -> None:
    """Record a security event in the database and the structured log.

    Addresses are only ever stored and logged as a digest. The caller commits.
    """
    digest = security.email_hash(email) if email else ""
    db.add(
        AuthAuditEvent(
            event=event,
            actor_user_id=actor_user_id,
            subject_user_id=subject_user_id,
            email_hash=digest,
            client_ip=client_ip,
            detail=detail,
        )
    )
    log.info(
        event,
        actor_user_id=actor_user_id,
        subject_user_id=subject_user_id,
        email_hash=digest or None,
        client_ip=client_ip or None,
        detail=detail or None,
    )


def _from_ip(db: Session, column: Mapped[str], client_ip: str, *where: ColumnElement[bool]) -> int:
    """How many rows matching ``where`` came from ``client_ip``'s rate bucket
    (``security.rate_key``): the address itself, or for IPv6 its whole /64.
    Rows keep the full address; only counting groups them."""
    key = security.rate_key(client_ip)
    query = select(column, func.count()).where(*where).group_by(column)
    if key == client_ip:
        query = query.where(column == client_ip)
    return sum(n for ip, n in db.exec(query).all() if security.rate_key(ip) == key)


def _audited(
    db: Session,
    event: str,
    client_ip: str,
    *,
    detail: str | None = None,
    window: timedelta | None = None,
) -> int:
    """How often ``event`` (with ``detail``, if given) was audited for this IP
    bucket in ``window``, by default the link rate window."""
    where = [
        col(AuthAuditEvent.event) == event,
        col(AuthAuditEvent.created_at) >= now() - (window or settings.LINK_RATE_WINDOW),
    ]
    if detail is not None:
        where.append(col(AuthAuditEvent.detail) == detail)
    return _from_ip(db, col(AuthAuditEvent.client_ip), client_ip, *where)
