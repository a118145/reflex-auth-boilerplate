"""Every auth database operation, as plain functions over a ``Session``.

No Reflex state and no HTTP in here: endpoints, the middleware and the admin
state call these, and tests call them against a throwaway database. Each
function commits its own work.

Outcomes that the outside world must not be able to tell apart (unknown
address, foreign domain, blocked account, rate limit) are distinguished here
for the audit log only — callers show the same message for all of them.
"""

from __future__ import annotations

import dataclasses
import hashlib
import threading
from datetime import datetime, timedelta
from typing import Literal

from sqlalchemy import ColumnElement, delete, func, or_, update
from sqlalchemy.orm import Mapped
from sqlmodel import Session, col, select

from ..utils.logging import get_logger
from . import merge_hooks, security, settings
from .models import (
    AuthAuditEvent,
    AuthLinkToken,
    AuthLoginAttempt,
    AuthSession,
    AuthUser,
    AuthUserEmail,
    now,
    utc,
)

log = get_logger(__name__)


@dataclasses.dataclass(frozen=True)
class Identity:
    """Who a valid session belongs to. Never sent to the client as a whole."""

    session_id: int
    user_id: int
    email: str
    is_admin: bool


class AdminActionError(Exception):
    """An admin action that is refused; the message is shown to the admin."""


class NotAdmin(PermissionError):
    """The acting user is not the admin account: the call is refused."""


# --------------------------------------------------------------------------
# Audit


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


# --------------------------------------------------------------------------
# Lookups


def _user_for_email(db: Session, email: str) -> AuthUser | None:
    row = db.exec(select(AuthUserEmail).where(AuthUserEmail.email == email)).first()
    return db.get(AuthUser, row.user_id) if row else None


def admin_user_id(db: Session) -> int | None:
    """The account that owns ``ADMIN_EMAIL``, once the admin has signed in."""
    if settings.ADMIN_EMAIL is None:
        return None
    user = _user_for_email(db, settings.ADMIN_EMAIL)
    return user.id if user else None


def _is_admin_account(db: Session, user_id: int) -> bool:
    return user_id == admin_user_id(db)


def _require_admin(db: Session, actor_user_id: int) -> None:
    """Refuse unless ``actor_user_id`` is the account that owns ``ADMIN_EMAIL``."""
    if not _is_admin_account(db, actor_user_id):
        raise NotAdmin("Only the admin may do this.")


def _is_admin_address(db: Session, email: str, user: AuthUser | None) -> bool:
    """The admin signs in with a password only — no address of the admin
    account ever receives a magic link."""
    return email == settings.ADMIN_EMAIL or (
        user is not None and user.id is not None and _is_admin_account(db, user.id)
    )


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


# --------------------------------------------------------------------------
# Magic links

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


# --------------------------------------------------------------------------
# Admin password login

AdminOutcome = Literal["ok", "invalid", "locked", "disabled"]

# Each password check is a 128 MiB scrypt. At most two run at once; a login
# arriving while both are busy is answered as locked, without hashing.
_ADMIN_HASHING = threading.BoundedSemaphore(2)


def _admin_locked(db: Session, client_ip: str, detail: str) -> tuple[None, AdminOutcome]:
    # Noted once per IP and lockout window, however often it retries.
    if not _audited(db, "auth.admin_locked", client_ip, window=settings.ADMIN_LOCKOUT):
        audit(db, "auth.admin_locked", client_ip=client_ip, detail=detail)
        db.commit()
    return None, "locked"


def admin_login(
    db: Session, raw_email: str, password: str, *, client_ip: str, user_agent: str
) -> tuple[str | None, AdminOutcome]:
    if settings.ADMIN_EMAIL is None or settings.ADMIN_PASSWORD_HASH is None:
        return None, "disabled"

    # Failures are limited per client IP. The count over all IPs never locks
    # anyone out by itself — twenty wrong guesses from anywhere would then
    # lock the admin out, for free and as often as wanted. Reaching it means
    # someone is guessing from many addresses: every IP is then allowed a
    # single failure per window. With scrypt and a long password, one guess
    # per address per window gets nowhere.
    failed = [
        col(AuthLoginAttempt.created_at) >= now() - settings.ADMIN_LOCKOUT,
        col(AuthLoginAttempt.success).is_(False),
    ]
    per_ip = _from_ip(db, col(AuthLoginAttempt.client_ip), client_ip, *failed)
    overall = int(db.exec(select(func.count()).select_from(AuthLoginAttempt).where(*failed)).one())
    under_attack = overall >= settings.ADMIN_MAX_FAILURES_GLOBAL
    if per_ip >= (1 if under_attack else settings.ADMIN_MAX_FAILURES_PER_IP):
        return _admin_locked(db, client_ip, f"ip={per_ip} global={overall}")
    if not _ADMIN_HASHING.acquire(blocking=False):
        return _admin_locked(db, client_ip, "busy")
    try:
        # Counted as a failure before the hash is paid for, so attempts in
        # flight already count against the limit; a correct password flips it.
        attempt = AuthLoginAttempt(client_ip=client_ip, success=False)
        db.add(attempt)
        db.commit()
        email = security.normalize_email(raw_email)
        if email == settings.ADMIN_EMAIL:
            ok = security.verify_password(password, settings.ADMIN_PASSWORD_HASH)
        else:
            security.verify_password(password, security.dummy_password_hash())
            ok = False
    finally:
        _ADMIN_HASHING.release()

    if not ok:
        if overall + 1 == settings.ADMIN_MAX_FAILURES_GLOBAL:  # once, on crossing it
            audit(
                db, "auth.admin_under_attack", client_ip=client_ip, detail=f"global={overall + 1}"
            )
        audit(
            db, "auth.login_failed", email=raw_email, client_ip=client_ip, detail="admin_password"
        )
        db.commit()
        return None, "invalid"

    assert email is not None
    attempt.success = True
    db.add(attempt)
    user = _user_for_email(db, email)
    if user is None:
        user = AuthUser()
        db.add(user)
        db.flush()
        assert user.id is not None
        db.add(AuthUserEmail(user_id=user.id, email=email))
    token = _create_session(
        db, user, email, is_admin=True, client_ip=client_ip, user_agent=user_agent
    )
    audit(db, "auth.login", subject_user_id=user.id, client_ip=client_ip, detail="admin_password")
    db.commit()
    return token, "ok"


# --------------------------------------------------------------------------
# Sessions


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
