from __future__ import annotations

import asyncio
import unittest

from aiohttp import ClientSession, CookieJar, WSMsgType, WSServerHandshakeError, web
from aiohttp.test_utils import TestServer
from multidict import CIMultiDict

from aegio.auth import AuthService, Config
from aegio.routes import SOCKETS, _origin_value, _proxy_public_host, install_routes


class RouteTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.service = AuthService(Config(username="admin", password="secret"))
        app = web.Application()
        install_routes(app, self.service)

        async def protected(request: web.Request) -> web.Response:
            return web.json_response({"ok": True})

        async def index(request: web.Request) -> web.Response:
            return web.Response(text="<html><body>ComfyUI</body></html>", content_type="text/html")

        async def socket(request: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            await ws.send_json({"ok": True})
            await ws.close()
            return ws

        app.router.add_get("/api/protected", protected)
        app.router.add_get("/ws", socket)
        app.router.add_get("/", index)
        self.server = TestServer(app)
        await self.server.start_server()
        self.client = ClientSession(cookie_jar=CookieJar(unsafe=True))
        self.base = str(self.server.make_url("/"))

    async def asyncTearDown(self) -> None:
        await self.client.close()
        await self.server.close()

    async def post_login(self, username: str = "admin", password: str = "secret", **kwargs):
        return await self.client.post(
            self.base + "aegio/login",
            json={"username": username, "password": password},
            **kwargs,
        )

    async def login(self) -> None:
        response = await self.post_login()
        self.assertEqual(response.status, 200)
        await response.read()

    async def test_root_redirects_anonymous_browser_to_login(self) -> None:
        response = await self.client.get(self.base, headers={"Accept": "text/html"}, allow_redirects=False)
        self.assertEqual(response.status, 302)
        self.assertEqual(response.headers["Location"], "/aegio/login")
        await response.read()

    async def test_login_page_and_assets_are_public(self) -> None:
        response = await self.client.get(self.base + "aegio/login")
        self.assertEqual(response.status, 200)
        self.assertIn("Welcome back", await response.text())
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")

        asset = await self.client.get(self.base + "aegio/assets/login.css")
        self.assertEqual(asset.status, 200)
        self.assertIn("backdrop-filter", await asset.text())

    async def test_protected_api_requires_authentication(self) -> None:
        response = await self.client.get(self.base + "api/protected")
        self.assertEqual(response.status, 401)
        self.assertEqual((await response.json())["error"], "Authentication required")

    async def test_websocket_handshake_requires_authentication(self) -> None:
        with self.assertRaises(WSServerHandshakeError) as caught:
            await self.client.ws_connect(self.base + "ws")
        self.assertEqual(caught.exception.status, 401)

        await self.login()
        async with self.client.ws_connect(self.base + "ws") as ws:
            self.assertEqual(await ws.receive_json(), {"ok": True})

    async def test_login_requires_valid_credentials(self) -> None:
        response = await self.post_login(password="wrong")
        self.assertEqual(response.status, 401)
        self.assertEqual((await response.json())["error"], "Invalid username or password")
        response = await self.post_login()
        self.assertEqual(response.status, 200)
        cookie = response.cookies["aegio_session"]
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"].lower(), "strict")
        await response.read()

    async def test_cookie_grants_access_and_logout_revokes_it(self) -> None:
        await self.login()
        response = await self.client.get(self.base + "api/protected")
        self.assertEqual(response.status, 200)
        await response.read()

        session = await self.client.get(self.base + "aegio/session")
        self.assertTrue((await session.json())["authenticated"])

        logout = await self.client.post(self.base + "aegio/logout")
        self.assertEqual(logout.status, 200)
        await logout.read()
        response = await self.client.get(self.base + "api/protected")
        self.assertEqual(response.status, 401)
        await response.read()

    async def test_logout_also_clears_an_expired_session(self) -> None:
        await self.login()
        self.service._sessions.clear()
        async with self.client.post(self.base + "aegio/logout") as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.cookies["aegio_session"]["max-age"], "0")

    async def test_cross_site_login_is_rejected(self) -> None:
        response = await self.post_login(headers={"Origin": "https://evil.example"})
        self.assertEqual(response.status, 403)
        await response.read()

    async def test_explicit_allowed_origin_is_accepted(self) -> None:
        service = AuthService(
            Config(
                username="admin",
                password="secret",
                allowed_origins=frozenset({"https://comfy.example"}),
            )
        )
        app = web.Application()
        install_routes(app, service)
        server = TestServer(app)
        await server.start_server()
        try:
            async with ClientSession() as client:
                response = await client.post(
                    server.make_url("/aegio/login"),
                    json={"username": "admin", "password": "secret"},
                    headers={"Origin": "https://comfy.example"},
                )
                self.assertEqual(response.status, 200)
                await response.read()
        finally:
            await server.close()

    async def test_reverse_proxy_same_origin_login_and_websocket(self) -> None:
        public_origin = "https://comfy.example"
        async with (await self.post_login(headers={
            "Origin": public_origin, "Sec-Fetch-Site": "same-origin",
        })) as response:
            self.assertEqual(response.status, 200)
            cookie = response.cookies["aegio_session"]
            self.assertTrue(cookie["secure"])
            cookie_header = f"aegio_session={cookie.value}"
        # The backend is HTTP; emulate a browser talking to the HTTPS proxy.
        async with self.client.ws_connect(
            self.base + "ws", headers={"Origin": public_origin, "Cookie": cookie_header}
        ) as ws:
            self.assertEqual(await ws.receive_json(), {"ok": True})
        async with self.client.post(
            self.base + "aegio/logout", headers={"Origin": public_origin, "Cookie": cookie_header}
        ) as response:
            self.assertEqual(response.status, 200)

    async def test_proxy_origin_binding_does_not_allow_other_origins(self) -> None:
        async with (await self.post_login(headers={
            "Origin": "https://comfy.example", "Sec-Fetch-Site": "same-origin",
        })) as response:
            self.assertEqual(response.status, 200)
            cookie_header = f"aegio_session={response.cookies['aegio_session'].value}"
        for origin in ("https://evil.example", "http://comfy.example"):
            with self.assertRaises(WSServerHandshakeError) as caught:
                await self.client.ws_connect(
                    self.base + "ws", headers={"Origin": origin, "Cookie": cookie_header}
                )
            self.assertEqual(caught.exception.status, 403)
            async with self.client.post(
                self.base + "aegio/logout",
                headers={"Origin": origin, "Sec-Fetch-Site": "same-site", "Cookie": cookie_header},
            ) as response:
                self.assertEqual(response.status, 403)

    async def test_rewritten_loopback_host_is_restored_for_comfy_guard(self) -> None:
        @web.middleware
        async def comfy_guard(request, handler):
            if request.headers.get("Origin") and request.host.startswith("127.0.0.1"):
                raise web.HTTPForbidden()
            return await handler(request)

        app = web.Application(middlewares=[comfy_guard])
        install_routes(app, AuthService(Config(username="admin", password="secret")))
        async with TestServer(app) as server, ClientSession() as client:
            async with client.post(
                server.make_url("/aegio/login"),
                json={"username": "admin", "password": "secret"},
                headers={"Origin": "https://public.example", "Sec-Fetch-Site": "same-origin"},
            ) as response:
                self.assertEqual(response.status, 200)

    async def test_unverified_proxy_origin_is_rejected(self) -> None:
        async with (await self.post_login(headers={"Origin": "https://comfy.example"})) as response:
            self.assertEqual(response.status, 403)
        async with (await self.post_login(headers={
            "Origin": "https://comfy.example", "Sec-Fetch-Site": "cross-site",
        })) as response:
            self.assertEqual(response.status, 403)

    async def test_rate_limit_returns_retry_after(self) -> None:
        self.service = AuthService(Config(username="admin", password="secret", rate_limit_attempts=1))
        app = web.Application()
        install_routes(app, self.service)
        server = TestServer(app)
        await server.start_server()
        try:
            async with ClientSession() as client:
                first = await client.post(
                    server.make_url("/aegio/login"),
                    json={"username": "admin", "password": "wrong"},
                )
                await first.read()
                second = await client.post(
                    server.make_url("/aegio/login"),
                    json={"username": "admin", "password": "wrong"},
                )
                await second.read()
                self.assertEqual(first.status, 401)
                self.assertEqual(second.status, 429)
                self.assertIn("Retry-After", second.headers)
        finally:
            await server.close()

    async def test_unconfigured_installation_fails_open(self) -> None:
        app = web.Application()
        install_routes(app, AuthService(Config(username=None, password=None, require_auth=False)))

        async def protected(request: web.Request) -> web.Response:
            return web.json_response({"ok": True})

        app.router.add_get("/api/protected", protected)
        server = TestServer(app)
        await server.start_server()
        try:
            async with ClientSession() as client:
                response = await client.get(server.make_url("/api/protected"))
                self.assertEqual(response.status, 200)
                await response.read()
                login = await client.get(server.make_url("/aegio/login"))
                self.assertEqual(login.status, 503)
                await login.read()
        finally:
            await server.close()

    async def test_origin_checks_cover_authenticated_api_and_websocket(self) -> None:
        await self.login()
        for origin in ("https://evil.example", self.base.rstrip("/").replace("http:", "https:")):
            response = await self.client.post(
                self.base + "api/protected", headers={"Origin": origin, "Sec-Fetch-Site": "same-site"}
            )
            self.assertEqual(response.status, 403)
            await response.read()
            with self.assertRaises(WSServerHandshakeError) as caught:
                await self.client.ws_connect(self.base + "ws", headers={"Origin": origin})
            self.assertEqual(caught.exception.status, 403)
        async with self.client.ws_connect(
            self.base + "ws", headers={"Origin": self.base.rstrip("/")}
        ) as ws:
            self.assertEqual(await ws.receive_json(), {"ok": True})

    async def test_default_cookie_and_configurable_expiry(self) -> None:
        response = await self.post_login()
        cookie = response.cookies["aegio_session"]
        self.assertGreater(int(cookie["max-age"]), 365 * 86400)
        self.assertEqual(self.service.config.session_days, 0)
        await response.read()

        service = AuthService(Config(username="u", password="p", session_days=30, secure_cookie=True))
        app = web.Application()
        install_routes(app, service)
        async with TestServer(app) as server, ClientSession() as client:
            async with client.post(server.make_url("/aegio/login"),
                                   json={"username": "u", "password": "p"}) as result:
                self.assertEqual(int(result.cookies["aegio_session"]["max-age"]), 30 * 86400)
                self.assertTrue(result.cookies["aegio_session"]["secure"])

    async def test_malformed_attempts_are_rate_limited(self) -> None:
        service = AuthService(Config(username="u", password="p", rate_limit_attempts=1))
        app = web.Application()
        install_routes(app, service)
        async with TestServer(app) as server, ClientSession() as client:
            async with client.post(server.make_url("/aegio/login"), data="not json") as response:
                self.assertEqual(response.status, 415)
            async with client.post(server.make_url("/aegio/login"), data="not json") as response:
                self.assertEqual(response.status, 429)
                self.assertGreater(int(response.headers["Retry-After"]), 1)

    async def test_invalid_unicode_and_oversized_login(self) -> None:
        response = await self.client.post(
            self.base + "aegio/login", data=b'{"username":"\\ud800","password":"x"}',
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(response.status, 401)
        await response.read()
        response = await self.client.post(
            self.base + "aegio/login", data=b"x" * 33000,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(response.status, 413)
        await response.read()

    async def test_required_auth_blocks_unconfigured_app(self) -> None:
        app = web.Application()
        install_routes(app, AuthService(Config(username=None, password=None, require_auth=True)))
        async def protected(request):
            return web.Response(text="secret")

        app.router.add_get("/protected", protected)
        async with TestServer(app) as server, ClientSession() as client:
            async with client.get(server.make_url("/protected")) as response:
                self.assertEqual(response.status, 503)
            async with client.get(server.make_url("/aegio/health")) as response:
                self.assertFalse((await response.json())["configured"])

    async def test_open_socket_is_closed_on_logout_and_expiry(self) -> None:
        service = AuthService(Config(username="u", password="p"))
        app = web.Application()
        install_routes(app, service)

        async def socket(request):
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            async for msg in ws:
                if msg.type == WSMsgType.TEXT:
                    await ws.send_str(msg.data)
            return ws

        app.router.add_get("/ws", socket)
        async with TestServer(app) as server, ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
            async def login():
                async with client.post(server.make_url("/aegio/login"),
                                       json={"username": "u", "password": "p"}) as response:
                    self.assertEqual(response.status, 200)
                    await response.read()

            await login()
            async with client.ws_connect(server.make_url("/ws")) as ws:
                async with client.post(server.make_url("/aegio/logout")) as response:
                    self.assertEqual(response.status, 200)
                message = await asyncio.wait_for(ws.receive(), timeout=3)
                self.assertIn(message.type, {WSMsgType.CLOSE, WSMsgType.CLOSED})
            await login()
            async with client.ws_connect(server.make_url("/ws")) as ws:
                service._sessions[next(iter(service._sessions))] = 0
                message = await asyncio.wait_for(ws.receive(), timeout=3)
                self.assertIn(message.type, {WSMsgType.CLOSE, WSMsgType.CLOSED})

    async def test_allowed_origin_with_trailing_slash_is_accepted(self) -> None:
        service = AuthService(
            Config(
                username="admin",
                password="secret",
                allowed_origins=frozenset({"https://comfy.example/"}),
            )
        )
        app = web.Application()
        install_routes(app, service)
        async with TestServer(app) as server, ClientSession() as client:
            async with client.post(
                server.make_url("/aegio/login"),
                json={"username": "admin", "password": "secret"},
                headers={"Origin": "https://comfy.example"},
            ) as response:
                self.assertEqual(response.status, 200)
                await response.read()

    async def test_logout_cookie_deletion_matches_issuing_attributes(self) -> None:
        async with self.client.post(
            self.base + "aegio/login",
            json={"username": "admin", "password": "secret"},
        ) as response:
            self.assertEqual(response.status, 200)
            await response.read()
        async with self.client.post(
            self.base + "aegio/logout",
            headers={"Origin": "https://public.example", "Sec-Fetch-Site": "same-origin"},
        ) as response:
            self.assertEqual(response.status, 200)
            raw = response.headers.get("Set-Cookie", "")
            await response.read()
        self.assertEqual(response.cookies["aegio_session"]["max-age"], "0")
        self.assertIn("HttpOnly", raw)
        self.assertIn("SameSite=Strict", raw)
        self.assertIn("Secure", raw)

    async def test_socket_returning_immediately_is_still_tracked_and_closed(self) -> None:
        service = AuthService(Config(username="u", password="p"))
        app = web.Application()
        install_routes(app, service)

        async def socket(request: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            await ws.send_json({"ok": True})
            return ws

        app.router.add_get("/ws", socket)
        async with TestServer(app) as server:
            base = str(server.make_url("/"))
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                async with client.post(
                    base + "aegio/login", json={"username": "u", "password": "p"}
                ) as response:
                    self.assertEqual(response.status, 200)
                    await response.read()
                async with client.ws_connect(base + "ws") as ws:
                    self.assertEqual(len(app[SOCKETS]), 1)
                    await ws.receive_json()
                    async with client.post(base + "aegio/logout") as response:
                        self.assertEqual(response.status, 200)
                        await response.read()
                    message = await asyncio.wait_for(ws.receive(), timeout=3)
                    self.assertIn(message.type, {WSMsgType.CLOSE, WSMsgType.CLOSED})

    async def test_unconfigured_health_has_security_headers(self) -> None:
        app = web.Application()
        install_routes(app, AuthService(Config(username=None, password=None, require_auth=True)))
        async with TestServer(app) as server, ClientSession() as client:
            async with client.get(server.make_url("/aegio/health")) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
                await response.read()

    async def test_static_assets_are_no_cache(self) -> None:
        response = await self.client.get(self.base + "aegio/assets/login.css")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-cache")
        await response.read()

    async def test_install_routes_is_idempotent(self) -> None:
        app = web.Application()
        service = AuthService(Config(username="u", password="p"))
        install_routes(app, service)
        install_routes(app, service)
        self.assertEqual(len(app.middlewares), 1)

    def test_origin_value_rejects_port_zero_and_whitespace(self) -> None:
        self.assertIsNone(_origin_value("http://example.com:0"))
        self.assertIsNone(_origin_value(" http://example.com"))
        self.assertIsNone(_origin_value("http://example.com "))
        self.assertEqual(_origin_value("http://example.com"), ("http", "example.com", 80))

    def test_proxy_host_not_restored_for_forged_fetch_site_from_remote_peer(self) -> None:
        service = AuthService(Config(username="admin", password="secret"))

        class FakeRequest:
            headers = CIMultiDict(
                {"Origin": "https://evil.example", "Sec-Fetch-Site": "same-origin"}
            )
            host = "127.0.0.1:8188"
            remote = "203.0.113.9"

        self.assertIsNone(_proxy_public_host(FakeRequest(), service))

    async def test_security_headers_are_added(self) -> None:
        response = await self.client.get(self.base + "aegio/health")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "SAMEORIGIN")
        await response.read()


if __name__ == "__main__":
    unittest.main()
