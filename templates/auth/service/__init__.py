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

from .accounts import NotAdmin, admin_user_id
from .admin_actions import (
    AdminActionError,
    delete_user,
    merge_users,
    revoke_session,
    set_blocked,
)
from .admin_password import AdminOutcome, admin_login
from .audit_log import audit
from .links import (
    LINK_FLOOD,
    LINK_REQUESTED,
    LinkOutcome,
    peek_link,
    redeem_link,
    request_link,
)
from .listings import (
    AdminCounts,
    AuditRow,
    SessionRow,
    UserRow,
    admin_counts,
    list_audit,
    list_sessions,
    list_users,
)
from .purge import purge_expired
from .sessions import (
    ADMIN_CREDENTIAL,
    Identity,
    check_admin_credential,
    logout,
    resolve_session,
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
