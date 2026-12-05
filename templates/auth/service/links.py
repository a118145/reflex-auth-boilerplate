"""Magic links: requested by anyone on an allowed domain, redeemed once."""

from __future__ import annotations

from typing import Literal

from sqlalchemy import func, update
from sqlmodel import Session, col, select

from .. import security, settings
from ..models import AuthLinkToken, AuthUser, AuthUserEmail, now, utc
from .accounts import _is_admin_address, _user_for_email
from .audit_log import _audited, _from_ip, audit
from .sessions import _create_session

LinkOutcome = Literal[
    "sent",
    "invalid_address",
    "domain_not_allowed",
    "admin_address",
    "blocked",
    "rate_limited",
    "ip_flooding",
]

LINK_REQUESTED = "auth.link_requested"
LINK_FLOOD = "auth.link_flood"


def request_link(
    db: Session, raw_email: str, *, client_ip: str, redirect_to: str
) -> tuple[str | None, LinkOutcome]:
    """Issue a single-use link token, or say (for the audit log) why not.

    Returns the plaintext token only when one was issued; it is never stored.
    """
    if _audited(db, LINK_REQUESTED, client_ip) >= settings.LINK_REQUESTS_PER_IP:
        # The form is public and every request below writes an audit row, so
        # one client could grow that table without end. Past the limit a
        # request is dropped before any other work, and noted once per window.
        if not _audited(db, LINK_FLOOD, client_ip):
            audit(db, LINK_FLOOD, client_ip=client_ip)
            db.commit()
        return None, "ip_flooding"

    email = security.normalize_email(raw_email)
    user = _user_for_email(db, email) if email else None
    outcome: LinkOutcome
    token: str | None = None
    if email is None:
        outcome = "invalid_address"
    elif not security.domain_allowed(email):
        outcome = "domain_not_allowed"
    elif _is_admin_address(db, email, user):
        outcome = "admin_address"
    elif user is not None and user.blocked_at is not None:
        outcome = "blocked"
    elif _recent_links(db, email=email) >= settings.LINK_RATE_LIMIT or (
        _recent_links(db, client_ip=client_ip) >= settings.LINK_RATE_LIMIT_PER_IP
    ):
        outcome = "rate_limited"
    else:
        # Earlier links stay valid. Expiring them here would let anyone who
        # knows an address keep its owner from ever signing in, by requesting
        # link after link. How many can be live is bounded by the rate limit.
        token = security.new_token()
        db.add(
            AuthLinkToken(
                email=email,
                token_hash=security.token_hash(token),
                redirect_to=redirect_to,
                client_ip=client_ip,
                expires_at=now() + settings.LINK_EXPIRATION,
            )
        )
        outcome = "sent"

    audit(
        db,
        LINK_REQUESTED,
        subject_user_id=user.id if user else None,
        email=email or raw_email,
        client_ip=client_ip,
        detail=outcome,
    )
    db.commit()
    return token, outcome


def _recent_links(db: Session, *, email: str | None = None, client_ip: str | None = None) -> int:
    since = now() - settings.LINK_RATE_WINDOW
    if client_ip is not None:
        return _from_ip(
            db, col(AuthLinkToken.client_ip), client_ip, col(AuthLinkToken.created_at) >= since
        )
    query = (
        select(func.count())
        .select_from(AuthLinkToken)
        .where(col(AuthLinkToken.created_at) >= since, col(AuthLinkToken.email) == email)
    )
    return int(db.exec(query).one())


def peek_link(db: Session, token: str) -> bool:
    """Whether a link is still redeemable. Read-only: mail scanners that
    prefetch the link must not be able to use it up."""
    row = db.exec(
        select(AuthLinkToken).where(AuthLinkToken.token_hash == security.token_hash(token))
    ).first()
    return row is not None and row.used_at is None and utc(row.expires_at) > now()


def redeem_link(
    db: Session, token: str, *, client_ip: str, user_agent: str
) -> tuple[str, str] | None:
    """Spend a link token. Returns ``(session_token, redirect_to)`` or ``None``.

    The account is created here, on first successful sign-in — requesting a
    link never creates one. Domain, admin and block checks are repeated
    because they may have changed since the link was sent.
    """
    row = db.exec(
        select(AuthLinkToken).where(AuthLinkToken.token_hash == security.token_hash(token))
    ).first()
    if row is None or row.used_at is not None or utc(row.expires_at) <= now():
        # Anyone can post made-up tokens: noted once per IP and window, like
        # LINK_FLOOD, so they cannot grow the audit table without end.
        if not _audited(db, "auth.login_failed", client_ip, detail="link_invalid"):
            audit(db, "auth.login_failed", client_ip=client_ip, detail="link_invalid")
            db.commit()
        return None

    # Atomic single use: two concurrent requests cannot both win this update.
    spent = db.exec(
        update(AuthLinkToken)
        .where(col(AuthLinkToken.id) == row.id, col(AuthLinkToken.used_at).is_(None))
        .values(used_at=now())
    )
    if spent.rowcount != 1:
        db.rollback()
        return None

    email = row.email
    user = _user_for_email(db, email)
    refused: str | None = None
    if not security.domain_allowed(email):
        refused = "domain_not_allowed"
    elif _is_admin_address(db, email, user):
        refused = "admin_address"
    elif user is not None and user.blocked_at is not None:
        refused = "blocked"
    if refused:
        audit(db, "auth.login_failed", email=email, client_ip=client_ip, detail=refused)
        db.commit()
        return None

    if user is None:
        user = AuthUser()
        db.add(user)
        db.flush()
        assert user.id is not None
        db.add(AuthUserEmail(user_id=user.id, email=email))
        audit(db, "auth.account_created", subject_user_id=user.id, email=email, client_ip=client_ip)

    session_token = _create_session(
        db, user, email, is_admin=False, client_ip=client_ip, user_agent=user_agent
    )
    audit(db, "auth.login", subject_user_id=user.id, client_ip=client_ip, detail="magic_link")
    db.commit()
    return session_token, row.redirect_to
