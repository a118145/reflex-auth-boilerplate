"""Whether a long background task may go on.

The middleware checks the session once, when a background task starts; the
task then runs without it. A task that loops (polling a worker, waiting for
a job) asks ``still_signed_in`` on each round, so a revoked session or a
blocked account stops it as soon as the middleware would stop an event::

    @admin_task
    async def watch(self):
        while True:
            async with self:
                if not await still_signed_in(self):
                    return
            ...  # the round's work, outside the lock
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .middleware import AuthMiddleware
from .state import AuthState

if TYPE_CHECKING:
    from reflex.state import BaseState

_GATE = AuthMiddleware()


async def still_signed_in(state: BaseState) -> bool:
    """Re-resolve the session the way the middleware does — against the
    database (off the event loop) at most every ``AUTH_SESSION_RECHECK_SECONDS``
    — and say whether someone is still signed in. When not, the state is
    signed out and every app state reset, as for an event. Call it inside
    ``async with self``."""
    root = state._get_root_state()  # private Reflex API, see reflex_auth_facts.md
    auth = await root.get_state(AuthState)
    await _GATE._sync_identity(root, auth, None, force=False)
    return auth._identity() is not None
