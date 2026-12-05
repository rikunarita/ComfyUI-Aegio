"""Aiohttp routes and request gate for ComfyUI-Aegio."""

from __future__ import annotations

import asyncio
import json
import logging
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import urlsplit

from aiohttp import web

from .auth import AuthService

log = logging.getLogger("ComfyUI-Aegio")
WEB_DIRECTORY = Path(__file__).resolve().parent.parent / "web"
PUBLIC_PATHS = {
    "/aegio/login",
    "/aegio/session",
    "/aegio/health",
}
AUTH_SERVICE = web.AppKey("aegio_auth", AuthService)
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


def _same_origin(request: web.Request, service: AuthService) -> bool:
    if request.headers.get("Sec-Fetch-Site", "").lower() == "cross-site":
        return False
    origin = request.headers.get("Origin")
    if not origin:
        return True
    try:
        parsed = urlsplit(origin)
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return False
    origin_value = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    if origin_value in service.config.allowed_origins:
        return True
    return parsed.netloc.lower() == request.host.lower()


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


def make_middleware(service: AuthService):
    @web.middleware
    async def aegio_gate(request: web.Request, handler):
        # An incomplete installation must not make ComfyUI unusable. A clear
        # startup warning is emitted by the integration module instead.
        if not service.configured:
            return await handler(request)

        is_public = request.path in PUBLIC_PATHS or request.path.startswith(PUBLIC_PREFIXES)
        if not is_public and not _authenticated(request, service):
            return _unauthorized(request)

        try:
            response = await handler(request)
        except web.HTTPException as error:
            _security_headers(error)
            raise
        _security_headers(response)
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
    return web.json_response({"ok": True, "configured": service.configured})


async def handle_login_submit(request: web.Request) -> web.Response:
    service: AuthService = request.app[AUTH_SERVICE]
    if not service.configured:
        raise web.HTTPServiceUnavailable(text="Login is not configured")
    if not _same_origin(request, service):
        raise web.HTTPForbidden(text="Invalid origin")
    if request.content_type != "application/json":
        raise web.HTTPUnsupportedMediaType(text="Expected application/json")

    try:
        payload = await request.json()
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

    key = service.client_key(request.remote, request.headers.get("X-Forwarded-For"))
    limited, retry_after = service.rate_limited(key)
    if limited:
        raise web.HTTPTooManyRequests(
            text="Too many attempts",
            headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
        )

    service.record_attempt(key)
    # Keep the response time roughly uniform for valid and invalid accounts.
    await asyncio.sleep(0.2)
    if not service.authenticate(username, password):
        return web.json_response(
            {"error": "Invalid username or password"},
            status=401,
            headers={"Cache-Control": "no-store"},
        )

    service.clear_attempts(key)
    token = service.issue_session()
    response = web.json_response({"ok": True}, headers={"Cache-Control": "no-store"})
    response.set_cookie(
        service.config.cookie_name,
        token,
        max_age=service.config.session_days * 86400,
        httponly=True,
        secure=service.config.secure_cookie or request.secure,
        samesite="Strict",
        path="/",
    )
    return response


async def handle_logout(request: web.Request) -> web.Response:
    service: AuthService = request.app[AUTH_SERVICE]
    if not _same_origin(request, service):
        raise web.HTTPForbidden(text="Invalid origin")
    service.revoke_session(_session_token(request, service))
    response = web.json_response({"ok": True}, headers={"Cache-Control": "no-store"})
    response.del_cookie(
        service.config.cookie_name,
        httponly=True,
        secure=service.config.secure_cookie or request.secure,
        samesite="Strict",
        path="/",
    )
    return response


def install_routes(app: web.Application, service: AuthService) -> None:
    app[AUTH_SERVICE] = service
    app.middlewares.append(make_middleware(service))
    router = app.router
    router.add_get("/aegio/login", handle_login_page)
    router.add_post("/aegio/login", handle_login_submit)
    router.add_get("/aegio/session", handle_session)
    router.add_post("/aegio/logout", handle_logout)
    router.add_get("/aegio/health", handle_health)
    router.add_static("/aegio/assets/", WEB_DIRECTORY, show_index=False)
