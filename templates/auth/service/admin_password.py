"""The admin's password login, limited per client IP and in concurrency."""

from __future__ import annotations

import threading
from typing import Literal

from sqlalchemy import func
from sqlmodel import Session, col, select

from .. import security, settings
from ..models import AuthLoginAttempt, AuthUser, AuthUserEmail, now
from .accounts import _user_for_email
from .audit_log import _audited, _from_ip, audit
from .sessions import _create_session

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
