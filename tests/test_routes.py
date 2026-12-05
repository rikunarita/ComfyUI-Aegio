from __future__ import annotations

import unittest

from aiohttp import ClientSession, CookieJar, WSServerHandshakeError, web
from aiohttp.test_utils import TestServer

from aegio.auth import AuthService, Config
from aegio.routes import install_routes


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
        install_routes(app, AuthService(Config(username=None, password=None)))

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

    async def test_security_headers_are_added(self) -> None:
        response = await self.client.get(self.base + "aegio/health")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "SAMEORIGIN")
        await response.read()


if __name__ == "__main__":
    unittest.main()
