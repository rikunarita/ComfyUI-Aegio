"""Start a disposable CPU ComfyUI and run the integration smoke test."""
from __future__ import annotations

import argparse
import asyncio
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from aiohttp import ClientSession, WSMsgType, web
from comfyui_smoke import run


async def run_browser(url: str, username: str, password: str, executable: str | None) -> None:
    from playwright.async_api import async_playwright

    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            headless=True, executable_path=executable, args=["--no-sandbox", "--disable-gpu"],
        )
        try:
            page = await browser.new_page(ignore_https_errors=True)
            page.set_default_timeout(30000)
            await page.goto(url, wait_until="domcontentloaded")
            await page.wait_for_url("**/aegio/login")
            await page.locator("#username").fill(username)
            await page.locator("#password").fill("wrong-password")
            await page.locator("#submit").click()
            await page.get_by_role("alert").wait_for(state="visible")
            await page.locator("#password").fill(password)
            await page.locator("#submit").click()
            await page.wait_for_url(url + "/")
            button = page.locator("#aegio-sign-out")
            await button.wait_for(state="visible", timeout=60000)
            socket_ok = await page.evaluate("""() => new Promise((resolve) => {
              const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/ws`);
              ws.onopen = () => { ws.close(); resolve(true); };
              ws.onerror = () => resolve(false);
              setTimeout(() => resolve(false), 10000);
            })""")
            if not socket_ok:
                raise AssertionError("Browser WebSocket failed")
            await button.click()
            await page.wait_for_url("**/aegio/login")
            print("PASS: Chromium login, invalid credentials, ComfyUI extension, and sign out")
        finally:
            await browser.close()


async def run_proxy_browser(upstream: str, username: str, password: str, executable: str | None) -> None:
    """Test TLS termination and an upstream Host rewritten to loopback."""
    with tempfile.TemporaryDirectory() as directory:
        cert, key = Path(directory) / "cert.pem", Path(directory) / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        async with ClientSession(auto_decompress=False) as client:
            async def proxy(request):
                target = upstream + request.rel_url.human_repr()
                headers = dict(request.headers)
                headers["Host"] = upstream.removeprefix("http://")
                if request.headers.get("Upgrade", "").lower() == "websocket":
                    for header in ("Upgrade", "Connection", "Sec-WebSocket-Key", "Sec-WebSocket-Version",
                                   "Sec-WebSocket-Extensions"):
                        headers.pop(header, None)
                    async with client.ws_connect(target, headers=headers) as remote:
                        local = web.WebSocketResponse()
                        await local.prepare(request)

                        async def forward(source, destination):
                            async for message in source:
                                if message.type == WSMsgType.TEXT:
                                    await destination.send_str(message.data)
                                elif message.type == WSMsgType.BINARY:
                                    await destination.send_bytes(message.data)
                            await destination.close()

                        await asyncio.gather(forward(local, remote), forward(remote, local))
                        return local
                headers.pop("Connection", None)
                async with client.request(request.method, target, headers=headers,
                                          data=await request.read(), allow_redirects=False) as response:
                    response_headers = response.headers.copy()
                    for header in ("Transfer-Encoding", "Connection", "Content-Length"):
                        response_headers.pop(header, None)
                    return web.Response(status=response.status, headers=response_headers,
                                        body=await response.read())

            app = web.Application(client_max_size=20 * 1024 * 1024)
            app.router.add_route("*", "/{tail:.*}", proxy)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=tls)
            await site.start()
            try:
                port = site._server.sockets[0].getsockname()[1]
                await run_browser(f"https://localhost:{port}", username, password, executable)
                print("PASS: HTTPS reverse proxy with rewritten Host")
            finally:
                await runner.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("comfyui", type=Path)
    parser.add_argument("--browser", action="store_true", help="Run Chromium integration tests")
    parser.add_argument("--browser-executable", help="Optional Chromium executable override")
    args = parser.parse_args()
    comfy = args.comfyui.resolve()
    username, password = "aegio-test", secrets.token_urlsafe(32)
    env = os.environ | {
        "COMFYUI_USERNAME": username,
        "COMFYUI_PASSWORD": password,
        "COMFYUI_AEGIO_REQUIRE_AUTH": "true",
    }
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryFile(mode="w+") as output:
        process = subprocess.Popen(
            [sys.executable, "main.py", "--cpu", "--disable-auto-launch", "--listen", "127.0.0.1", "--port", str(port)],
            cwd=comfy, env=env, stdout=output, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("ComfyUI exited before becoming ready")
                try:
                    with urllib.request.urlopen(url + "/aegio/health", timeout=2) as response:
                        if response.status == 200:
                            break
                except (urllib.error.URLError, TimeoutError):
                    time.sleep(2)
            else:
                raise TimeoutError("ComfyUI did not become ready")
            asyncio.run(run(url, username, password))
            if args.browser or args.browser_executable:
                asyncio.run(run_browser(url, username, password, args.browser_executable))
                asyncio.run(run_proxy_browser(url, username, password, args.browser_executable))
        except Exception:
            output.seek(0)
            print(output.read(), file=sys.stderr)
            raise
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == "__main__":
    main()
