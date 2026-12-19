"""Aiohttp routes and request gate for ComfyUI-Aegio."""

from __future__ import annotations

import asyncio
import json
import logging
from http.cookies import CookieError, SimpleCookie
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from aiohttp import ClientPayloadError, web
from multidict import CIMultiDict

from .auth import AuthService

log = logging.getLogger("ComfyUI-Aegio")
WEB_DIRECTORY = Path(__file__).resolve().parent.parent / "web"
PUBLIC_PATHS = {
    "/aegio/login",
    "/aegio/logout",
    "/aegio/session",
    "/aegio/health",
}
AUTH_SERVICE = web.AppKey("aegio_auth", AuthService)
SOCKETS = web.AppKey("aegio_sockets", dict)
PUBLIC_PREFIXES = (
    "/aegio/assets/",
    # This only exposes public client code. It also lets ComfyUI's extension
    # loader recover cleanly if a page was already open during sign-out.
    "/extensions/ComfyUI-Aegio/",
)


def _session_token(request: web.Request, service: AuthService) -> str | None:
    try:
        cookies = SimpleCookie()
        cookies.load(request.headers.get("Cookie", ""))
        morsel = cookies.get(service.config.cookie_name)
        return morsel.value if morsel else None
    except CookieError:
        return None


def _authenticated(request: web.Request, service: AuthService) -> bool:
    return service.is_valid_session(_session_token(request, service))


def _origin_value(origin: str) -> tuple[str, str, int] | None:
    # Reject any whitespace/control characters outright (urlsplit strips
    # leading C0 controls, which must not turn an invalid Origin into a
    # valid one) and reject port 0, which previously collapsed onto the
    # default port via ``parsed.port or default``.
    if not origin or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in origin):
        return None
    try:
        parsed = urlsplit(origin)
        port = parsed.port  # raises ValueError for out-of-range/non-numeric ports
        if (parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path or parsed.query or parsed.fragment
                or port == 0
                or any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch == "%" for ch in parsed.hostname)):
            return None
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    return scheme, parsed.hostname.lower(), port if port is not None else (443 if scheme == "https" else 80)


def _allowed_origin_values(service: AuthService) -> set[tuple[str, str, int] | None]:
    # Normalize defensively here as well: a directly constructed Config may
    # carry entries such as "https://comfy.example/" that get_config()
    # would have normalized, but which previously parsed to None and
    # therefore never matched.
    values: set[tuple[str, str, int] | None] = set()
    for item in service.config.allowed_origins:
        values.add(_origin_value(item.rstrip("/")))
    return values


def _cookie_secure(request: web.Request, service: AuthService, origin: str | None = None) -> bool:
    """Whether the session cookie must be flagged Secure for this request.

    Shared by login (issuing) and logout (deleting) so the deletion
    matches the original cookie's Secure flag instead of silently
    dropping it via del_cookie().
    """
    if service.config.secure_cookie or request.secure:
        return True
    header_origin = origin if origin is not None else request.headers.get("Origin")
    parsed = _origin_value(header_origin) if header_origin else None
    return (
        request.headers.get("Sec-Fetch-Site", "").lower() == "same-origin"
        and parsed is not None
        and parsed[0] == "https"
    )


def _is_loopback_remote(remote: str | None) -> bool:
    if not remote:
        return False
    try:
        return ip_address(remote).is_loopback
    except ValueError:
        return False


def _same_origin(request: web.Request, service: AuthService) -> bool:
    fetch_site = request.headers.get("Sec-Fetch-Site", "").lower()
    if fetch_site == "cross-site":
        return False
    origin = request.headers.get("Origin")
    if not origin:
        return fetch_site not in {"same-site", "cross-site"}
    value = _origin_value(origin)
    if value is None:
        return False
    # Browsers control Sec-Fetch-Site and mark their own origin as same-origin
    # before any proxy rewrites the scheme or Host. Non-browser callers can
    # forge it, but must still know credentials or possess a valid session.
    if fetch_site == "same-origin":
        return True
    # WebSocket handshakes do not consistently carry Fetch Metadata. Bind them
    # to the origin verified at login, not untrusted proxy forwarding headers.
    if value == service.session_origin(_session_token(request, service)):
        return True
    # Note: for non-browser callers, Origin and Host are both supplied by
    # the caller, so this host comparison is a browser CSRF defense only.
    # Authentication itself (session cookie / credentials) is checked
    # separately; non-browser clients should omit Origin or rely on
    # allowed_origins / session binding.
    allowed = _allowed_origin_values(service)
    return value == _origin_value(f"{request.scheme}://{request.host}") or value in allowed


def _proxy_public_host(request: web.Request, service: AuthService) -> str | None:
    """Restore a verified public Host for ComfyUI's loopback-only origin guard."""
    origin = request.headers.get("Origin")
    value = _origin_value(origin) if origin else None
    if value is None:
        return None
    try:
        host = urlsplit("//" + request.host).hostname
        is_loopback = host == "localhost" or bool(host and ip_address(host).is_loopback)
    except ValueError:
        return None
    if not is_loopback:
        return None
    if value in _allowed_origin_values(service) or value == service.session_origin(
        _session_token(request, service)
    ):
        return urlsplit(origin).netloc
    # The Fetch-Metadata-only branch is trusted only from a loopback peer:
    # that is the same-host reverse-proxy deployment where the backend
    # is bound to loopback. A remote client can forge Sec-Fetch-Site,
    # so it must not be able to rewrite Host to an arbitrary Origin.
    if (request.headers.get("Sec-Fetch-Site", "").lower() == "same-origin"
            and _is_loopback_remote(request.remote)):
        return urlsplit(origin).netloc
    return None


def _security_headers(response: web.StreamResponse) -> None:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")


def _login_headers(response: web.StreamResponse) -> None:
    _security_headers(response)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "base-uri 'none'; "
        "frame-ancestors 'self'; "
        "form-action 'self'"
    )


def _unauthorized(request: web.Request) -> web.Response:
    if request.headers.get("Upgrade", "").lower() == "websocket":
        return web.Response(status=401, text="Authentication required")
    accepts_html = "text/html" in request.headers.get("Accept", "")
    if request.method == "GET" and accepts_html and not request.path.startswith("/api/"):
        redirect = web.HTTPFound("/aegio/login")
        _security_headers(redirect)
        raise redirect
    response = web.json_response(
        {"error": "Authentication required"},
        status=401,
        headers={"Cache-Control": "no-store"},
    )
    _security_headers(response)
    return response


def _finalize_response(request: web.Request, response: web.StreamResponse) -> None:
    _security_headers(response)
    # Static login assets are public but should be revalidated, not
    # heuristically cached forever: ETag/Last-Modified make that cheap,
    # and no-cache guarantees fixes to the JS/CSS are actually picked up.
    if request.path.startswith("/aegio/assets/") and response.status == 200:
        response.headers.setdefault("Cache-Control", "no-cache")


def make_middleware(service: AuthService):
    @web.middleware
    async def aegio_gate(request: web.Request, handler):
        if not service.configured:
            if service.config.require_auth and request.path != "/aegio/health":
                error = web.HTTPServiceUnavailable(text="Authentication is not configured")
                _security_headers(error)
                raise error
            try:
                response = await handler(request)
            except web.HTTPException as error:
                _security_headers(error)
                raise
            _finalize_response(request, response)
            return response

        is_websocket = request.headers.get("Upgrade", "").lower() == "websocket"
        needs_origin_check = (
            is_websocket or request.method not in {"GET", "HEAD", "OPTIONS"}
            or "Origin" in request.headers
        )
        if needs_origin_check and not _same_origin(request, service):
            raise web.HTTPForbidden(text="Invalid origin")

        is_public = request.path in PUBLIC_PATHS or request.path.startswith(PUBLIC_PREFIXES)
        if not is_public and not _authenticated(request, service):
            return _unauthorized(request)

        public_host = _proxy_public_host(request, service)
        if public_host:
            headers = CIMultiDict(request.headers)
            headers["Host"] = public_host
            request = request.clone(headers=headers)

        try:
            response = await handler(request)
        except web.HTTPException as error:
            _security_headers(error)
            raise
        _finalize_response(request, response)
        if isinstance(response, web.WebSocketResponse) and response.closed:
            # Only forget closed sockets. A handler that prepares the
            # socket and returns while it is still open must remain in
            # SOCKETS, otherwise logout/expiry can no longer close it.
            request.app[SOCKETS].pop(response, None)
        return response

    return aegio_gate


async def handle_login_page(request: web.Request) -> web.StreamResponse:
    service: AuthService = request.app[AUTH_SERVICE]
    if not service.configured:
        raise web.HTTPServiceUnavailable(text="Login is not configured")
    if _authenticated(request, service):
        raise web.HTTPFound("/")
    response = web.FileResponse(
        WEB_DIRECTORY / "login.html",
        headers={"Cache-Control": "no-store"},
    )
    _login_headers(response)
    return response


async def handle_session(request: web.Request) -> web.Response:
    service: AuthService = request.app[AUTH_SERVICE]
    response = web.json_response(
        {
            "authenticated": service.configured and _authenticated(request, service),
            "configured": service.configured,
        },
        headers={"Cache-Control": "no-store"},
    )
    _security_headers(response)
    return response


async def handle_health(request: web.Request) -> web.Response:
    service: AuthService = request.app[AUTH_SERVICE]
    response = web.json_response(
        {"ok": service.configured or not service.config.require_auth,
         "configured": service.configured},
        headers={"Cache-Control": "no-store"},
    )
    _security_headers(response)
    return response


async def handle_login_submit(request: web.Request) -> web.Response:
    service: AuthService = request.app[AUTH_SERVICE]
    if not service.configured:
        raise web.HTTPServiceUnavailable(text="Login is not configured")
    if not _same_origin(request, service):
        raise web.HTTPForbidden(text="Invalid origin")
    key = service.client_key(request.remote, request.headers.get("X-Forwarded-For"))
    limited, retry_after = service.rate_limited(key)
    if limited:
        raise web.HTTPTooManyRequests(
            text="Too many attempts",
            headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
        )
    service.record_attempt(key)
    if request.content_type != "application/json":
        raise web.HTTPUnsupportedMediaType(text="Expected application/json")

    # Do not buffer an unbounded body before applying the login-specific limit.
    body = bytearray()
    try:
        async for chunk in request.content.iter_chunked(4096):
            body.extend(chunk)
            if len(body) > 32768:
                raise web.HTTPRequestEntityTooLarge(max_size=32768, actual_size=len(body))
    except web.HTTPException:
        raise
    except (ClientPayloadError, ConnectionResetError):
        # Client disconnected mid-body: a client error, not a 500.
        raise web.HTTPBadRequest(text="Invalid request") from None
    try:
        payload = json.loads(body.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
        raise web.HTTPBadRequest(text="Invalid request") from None
    if not isinstance(payload, dict):
        raise web.HTTPBadRequest(text="Invalid request")

    username = payload.get("username")
    password = payload.get("password")
    if (
        not isinstance(username, str)
        or not isinstance(password, str)
        or len(username) > 256
        or len(password) > 4096
    ):
        raise web.HTTPUnauthorized(text="Invalid username or password")

    # Keep the response time roughly uniform for valid and invalid accounts.
    await asyncio.sleep(0.2)
    if not service.authenticate(username, password):
        return web.json_response(
            {"error": "Invalid username or password"},
            status=401,
            headers={"Cache-Control": "no-store"},
        )

    service.clear_attempts(key)
    origin = request.headers.get("Origin")
    token = service.issue_session(origin=_origin_value(origin) if origin else None)
    response = web.json_response({"ok": True}, headers={"Cache-Control": "no-store"})
    response.set_cookie(
        service.config.cookie_name,
        token,
        # Browsers can cap persistent cookie lifetimes; the server default itself
        # has no expiry. Explicit expiry always applies server-side as well.
        max_age=(service.config.session_days * 86400 if service.config.session_days
                 else 10 * 365 * 86400),
        httponly=True,
        secure=_cookie_secure(request, service, origin),
        samesite="Strict",
        path="/",
    )
    return response


async def handle_logout(request: web.Request) -> web.Response:
    service: AuthService = request.app[AUTH_SERVICE]
    if not _same_origin(request, service):
        raise web.HTTPForbidden(text="Invalid origin")
    token = _session_token(request, service)
    service.revoke_session(token)
    sockets = request.app[SOCKETS]
    # One failing close must not prevent the others from being closed.
    await asyncio.gather(
        *(ws.close(code=1008, message=b"Session revoked")
          for ws, owner in list(sockets.items()) if owner == token),
        return_exceptions=True,
    )
    response = web.json_response({"ok": True}, headers={"Cache-Control": "no-store"})
    # del_cookie() drops HttpOnly/SameSite/Secure. Delete with the same
    # attributes the cookie was issued with, so a Secure cookie is
    # actually cleared in HTTPS deployments.
    response.set_cookie(
        service.config.cookie_name,
        "",
        max_age=0,
        httponly=True,
        secure=_cookie_secure(request, service),
        samesite="Strict",
        path="/",
    )
    return response


def install_routes(app: web.Application, service: AuthService) -> None:
    if app.get(AUTH_SERVICE) is not None:
        # Idempotent: a second install would duplicate middlewares,
        # reset the socket registry and append duplicate cleanup tasks.
        log.warning("Aegio routes already installed; skipping duplicate install")
        return
    app[AUTH_SERVICE] = service
    app[SOCKETS] = {}
    app.middlewares.insert(0, make_middleware(service))

    async def track_socket(request: web.Request, response: web.StreamResponse) -> None:
        if not isinstance(response, web.WebSocketResponse) or not service.configured:
            return
        token = _session_token(request, service)
        if token:
            app[SOCKETS][response] = token

    async def watch_sockets(app: web.Application):
        async def watch() -> None:
            while True:
                await asyncio.sleep(1)
                for ws, token in list(app[SOCKETS].items()):
                    try:
                        if ws.closed:
                            app[SOCKETS].pop(ws, None)
                        elif not service.is_valid_session(token, touch=False):
                            await ws.close(code=1008, message=b"Session expired")
                            app[SOCKETS].pop(ws, None)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        # One broken socket must not kill the watcher
                        # for every other connection.
                        log.exception("Aegio socket watcher failed for a socket")
                        app[SOCKETS].pop(ws, None)

        task = asyncio.create_task(watch())
        yield
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await asyncio.gather(
            *(ws.close() for ws in list(app[SOCKETS])), return_exceptions=True
        )
        app[SOCKETS].clear()

    app.on_response_prepare.append(track_socket)
    app.cleanup_ctx.append(watch_sockets)
    router = app.router
    router.add_get("/aegio/login", handle_login_page)
    router.add_post("/aegio/login", handle_login_submit)
    router.add_get("/aegio/session", handle_session)
    router.add_post("/aegio/logout", handle_logout)
    router.add_get("/aegio/health", handle_health)
    router.add_static("/aegio/assets/", WEB_DIRECTORY, show_index=False)
