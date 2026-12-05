"""Accounts by address, and whether one is the admin's."""

from __future__ import annotations

from sqlmodel import Session, select

from .. import settings
from ..models import AuthUser, AuthUserEmail


class NotAdmin(PermissionError):
    """The acting user is not the admin account: the call is refused."""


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
