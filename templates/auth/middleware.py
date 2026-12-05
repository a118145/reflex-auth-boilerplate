"""The gate in front of every event.

Registered at index 0 with ``app.add_middleware(AuthMiddleware(), index=0)``,
so it runs before Reflex computes any delta. For each event it:

1. **Takes the session cookie out of the router data.** Reflex copies the
   WebSocket handshake headers — ``cookie`` included — into ``State.router``,
   where any backend code reading ``self.router.headers.cookie`` or
   ``raw_headers`` would see the full cookie string. Since Reflex 0.10 the
   ``cookie`` and ``authorization`` headers are no longer serialised to the
   browser, but every other handshake header still is. The cookie is removed
   here before any handler runs; only its digest is kept, in a private var.
   **Only an event that arrived on a socket says anything about the cookie**
   — see ``event_origin``. The Reflex client token that selects the state is
   not a credential: it sits in ``sessionStorage`` and in the socket URL.
2. **Resolves the session** against the database when the cookie changed,
   on every page load, and otherwise at most every
   ``AUTH_SESSION_RECHECK_SECONDS`` (60), so a revoked session or a blocked
   account stops working within that time.
3. **Resets every app state when the signed-in user changes**, so one
   user's data cannot be shown to the next on the same browser tab.
4. **Applies ``auth.policy``** — page loads by route, handlers by their
   ``auth_event`` policy (login required unless opted out).
"""

from __future__ import annotations

import hmac
import secrets
import time
import urllib.parse
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Literal

import reflex as rx
from reflex.event import Event
from reflex.istate.data import RouterData
from reflex.middleware.middleware import Middleware
from reflex.state import OnLoadInternalState, State, StateUpdate
from reflex_base.event.context import EventContext
from starlette.concurrency import run_in_threadpool

from ..components.toast import notify_error
from ..navigation import routes
from ..utils.logging import get_logger
from . import security, service, settings, upload_gate
from .context import AuthContext
from .cookie import COOKIE_NAME
from .policy import PUBLIC_ROUTES, ROUTE_CHECKS, handler_policy, run_check
from .state import AuthState

if TYPE_CHECKING:
    from reflex.app import App
    from reflex.state import BaseState

log = get_logger(__name__)

_PAGE_LOAD_EVENT = f"{OnLoadInternalState.get_full_name()}.on_load_internal"

# What opens a page. A client-side navigation sends ``on_load_internal``. The
# first load of a page (and every reconnect) sends ``hydrate_and_load``, which
# queues ``on_load_internal`` only if the page has on_load handlers — a page
# without any would otherwise be shown to a signed-out visitor, and no state
# snapshot is owed to someone who is about to be sent away. ``hydrate`` is the
# older form of the same event.
_PAGE_OPENING_EVENTS = frozenset({
    _PAGE_LOAD_EVENT,
    f"{State.get_full_name()}.hydrate_and_load",
    f"{State.get_full_name()}.hydrate",
})


# Where an event came from decides what it may say about who is signed in.
# Verified against Reflex 0.11.0 (``tests/test_auth_event_origin.py`` drives
# the real event processor):
#
# * ``socket``   — sent by a browser. Reflex overwrites ``headers`` and ``sid``
#   in its router data with the handshake's, on every event, so the cookie it
#   carries (or lacks) is the truth about that connection.
# * ``chained``  — queued on the backend by a handler (a page's ``on_load``
#   handlers, a handler's returned events). Its own router data is empty; its
#   context inherits the router data of the socket event that started the
#   chain. It says nothing about the cookie: the identity stands.
# * ``detached`` — neither: built from an HTTP request (``POST /_upload``),
#   with no socket behind it. It says nothing about the cookie either, and it
#   reaches an app handler only with a grant from ``upload_gate``.
EventOrigin = Literal["socket", "chained", "detached"]


def event_origin(event: Event) -> EventOrigin:
    if isinstance(event.router_data.get("headers"), dict):
        return "socket"
    try:
        ctx = EventContext.get()
    except LookupError:
        return "detached"
    inherited = isinstance(ctx.router_data.get("headers"), dict)
    return "chained" if ctx.parent_txid is not None and inherited else "detached"


# Set on a socket event's router data once its cookie was taken out, so that
# seeing the same dict again does not read as "no cookie: signed out". The
# value is a per-process secret: router data is a dict the browser can add
# keys to, and a flag the browser could set would let a cookie-less connection
# keep whatever identity the state behind its client token still holds.
_STRIPPED = "_auth_cookie_stripped"
_STRIPPED_MARK = secrets.token_hex(16)


def _already_stripped(router_data: dict[str, Any]) -> bool:
    mark = router_data.get(_STRIPPED)
    return isinstance(mark, str) and hmac.compare_digest(mark, _STRIPPED_MARK)


def take_session_cookie(router_data: dict[str, Any]) -> str | None:
    """Remove the session cookie from ``router_data`` in place; return its value.

    ``None`` means this router data says nothing about the cookie (no handshake
    headers, or this very dict was stripped before), so the previous identity
    stands. ``""`` means the browser sent no session cookie: signed out.
    """
    headers = router_data.get("headers")
    if not isinstance(headers, dict) or _already_stripped(router_data):
        return None
    kept: list[str] = []
    value = ""
    for part in str(headers.get("cookie", "")).split(";"):
        name, sep, raw = part.strip().partition("=")
        if not sep:
            continue
        if name == COOKIE_NAME:
            value = raw
        else:
            kept.append(f"{name}={raw}")
    headers["cookie"] = "; ".join(kept)
    router_data[_STRIPPED] = _STRIPPED_MARK
    return value


def lookup_session(token_hash: str) -> service.Identity | None:
    """The database read behind every session check (tests replace it)."""
    with rx.session() as db:
        return service.resolve_session(db, token_hash)


def _is_framework_state(cls: type[BaseState]) -> bool:
    return cls.__module__.split(".")[0] in ("reflex", "reflex_base")


def _app_state_classes(root: type[BaseState]) -> list[type[BaseState]]:
    found: list[type[BaseState]] = []
    pending = list(root.get_substates())
    while pending:
        cls = pending.pop()
        pending.extend(cls.get_substates())
        if not _is_framework_state(cls) and cls is not AuthState:
            found.append(cls)
    return found


class AuthMiddleware(Middleware):
    async def preprocess(self, app: App, state: BaseState, event: Event) -> StateUpdate | None:
        raw = take_session_cookie(event.router_data)
        if raw is not None:
            # The headers dict was edited in place; rebuild the derived router
            # object so the cookie is gone from what gets serialised.
            state.router = RouterData.from_router_data(state.router_data)

        auth = await state.get_state(AuthState)
        opens_page = event.name in _PAGE_OPENING_EVENTS
        await self._sync_identity(state, auth, raw, force=opens_page)
        identity = auth._identity()

        if opens_page:
            return await self._gate_page(state, identity)

        try:
            cls = event.state_cls
        except KeyError:
            log.warning("auth.unknown_event", event_name=event.name)
            return _deny_update("Action not allowed")
        if _is_framework_state(cls):
            return None  # hydrate, client storage sync, … — carry no app data

        handler = cls.event_handlers.get(event.name.rpartition(".")[2])
        policy = handler_policy(handler.fn if handler is not None else None)
        if policy is False:
            return None
        if identity is None:
            return _login_redirect(state)
        if event_origin(event) == "detached" and not upload_gate.granted(
            _client_token(), auth._token_hash
        ):
            log.warning("auth.detached_event_denied", event_name=event.name)
            return _deny_update("Action not allowed")
        if policy is True:
            return None
        ctx = AuthContext(
            identity=identity,
            route=state.router.route_id,
            event_name=event.name,
            payload=event.payload,
            state=state,
        )
        if await run_check(policy, ctx):
            return None
        log.info("auth.event_denied", event_name=event.name, user_id=identity.user_id)
        return _deny_update("Action not allowed")

    async def _sync_identity(
        self, root: BaseState, auth: AuthState, raw: str | None, *, force: bool
    ) -> None:
        token_hash = auth._token_hash if raw is None else (security.token_hash(raw) if raw else "")
        fresh = time.time() - auth._checked_at < settings.SESSION_RECHECK.total_seconds()
        if token_hash == auth._token_hash and fresh and not force:
            return
        # A database read: off the event loop, which serves every client.
        identity = await run_in_threadpool(lookup_session, token_hash) if token_hash else None
        previous_user = auth._user_id
        auth._apply(token_hash, identity, time.time())
        if previous_user is not None and previous_user != (identity.user_id if identity else None):
            await _reset_app_states(root)
            log.info("auth.states_reset", previous_user_id=previous_user)

    async def _gate_page(
        self, state: BaseState, identity: service.Identity | None
    ) -> StateUpdate | None:
        route = state.router.route_id
        if route in PUBLIC_ROUTES:
            return None
        if identity is None:
            return _login_redirect(state)
        check = ROUTE_CHECKS.get(route)
        if check is None:
            return None
        ctx = AuthContext(
            identity=identity, route=route, event_name=_PAGE_LOAD_EVENT, payload={}, state=state
        )
        if await run_check(check, ctx):
            return None
        log.info("auth.page_denied", route=route, user_id=identity.user_id)
        return StateUpdate(events=Event.from_event_type(rx.redirect(routes.FORBIDDEN_ROUTE)))


async def _reset_app_states(root: BaseState) -> None:
    for cls in _app_state_classes(type(root)):
        substate = await root.get_state(cls)
        reset: Callable[[], None] = substate.reset  # untyped in Reflex
        reset()


def _client_token() -> str:
    """The Reflex client token of the event being processed."""
    try:
        return EventContext.get().token or ""
    except LookupError:
        return ""


def _login_redirect(state: BaseState) -> StateUpdate:
    url = state.router.url
    here = url.path + (f"?{url.query}" if url.query else "")
    target = routes.LOGIN_ROUTE
    if security.safe_redirect_path(here, "") not in ("", routes.LOGIN_ROUTE, "/"):
        target += "?" + urllib.parse.urlencode({"redirect_to": here})
    return StateUpdate(events=Event.from_event_type(rx.redirect(target)))


def _deny_update(message: str) -> StateUpdate:
    return StateUpdate(events=Event.from_event_type(notify_error(message)))
