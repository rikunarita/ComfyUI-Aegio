"""End-to-end smoke test against a running ComfyUI instance.

Start ComfyUI with Aegio installed, then run:
    COMFYUI_TEST_USERNAME=... COMFYUI_TEST_PASSWORD=... \
        python tests/comfyui_smoke.py --url http://127.0.0.1:8188
"""

from __future__ import annotations

import argparse
import asyncio
import os
import uuid

from aiohttp import ClientSession, CookieJar, WSMsgType, WSServerHandshakeError


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


async def run(url: str, username: str, password: str) -> None:
    base = url.rstrip("/")
    async with ClientSession() as anonymous:
        async with anonymous.get(
            f"{base}/",
            headers={"Accept": "text/html"},
            allow_redirects=False,
        ) as response:
            require(response.status in {302, 303}, "browser root did not redirect to login")
            require(response.headers.get("Location") == "/aegio/login", "unexpected login redirect")

        async with anonymous.get(f"{base}/aegio/login") as response:
            require(response.status == 200, "login page is not publicly reachable")
            require("Welcome back" in await response.text(), "login page content is missing")

        async with anonymous.get(f"{base}/api/system_stats") as response:
            require(response.status == 401, "ComfyUI API is not protected")

        async with anonymous.post(
            f"{base}/aegio/login",
            json={"username": username, "password": "definitely-wrong"},
        ) as response:
            require(response.status == 401, "invalid credentials were accepted")

        try:
            await anonymous.ws_connect(f"{base}/ws")
        except WSServerHandshakeError as error:
            require(error.status == 401, "WebSocket did not reject anonymous access")
        else:
            raise AssertionError("anonymous WebSocket connection was accepted")

    async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
        async with client.post(
            f"{base}/aegio/login",
            json={"username": username, "password": password},
        ) as response:
            require(response.status == 200, "valid credentials were rejected")
            await response.read()
            cookie = response.cookies.get("aegio_session")
            require(cookie is not None, "session cookie was not issued")
            require(bool(cookie["httponly"]), "session cookie is not HTTP-only")
            require(cookie["samesite"].lower() == "strict", "session cookie is not SameSite=Strict")

        async with client.get(f"{base}/api/system_stats") as response:
            require(response.status == 200, "authenticated ComfyUI API request failed")
            await response.read()

        async with client.get(f"{base}/extensions") as response:
            require(response.status == 200, "ComfyUI extension registry is not reachable")
            extensions = await response.json()
            require(
                "/extensions/ComfyUI-Aegio/aegio.js" in extensions,
                "Aegio client extension was not discovered by ComfyUI",
            )

        async with client.get(f"{base}/extensions/ComfyUI-Aegio/aegio.js") as response:
            require(response.status == 200, "Aegio client extension asset is missing")
            await response.read()

        async with client.post(
            f"{base}/prompt", json={"prompt": {}},
            headers={"Origin": "https://untrusted.example", "Sec-Fetch-Site": "same-site"},
        ) as response:
            require(response.status == 403, "cross-origin state-changing request was accepted")

        try:
            await client.ws_connect(f"{base}/ws", headers={"Origin": "https://untrusted.example"})
        except WSServerHandshakeError as error:
            require(error.status == 403, "cross-origin WebSocket was not forbidden")
        else:
            raise AssertionError("cross-origin WebSocket was accepted")

        websocket = await client.ws_connect(f"{base}/ws", headers={"Origin": base})
        message = await asyncio.wait_for(websocket.receive_json(), timeout=10)
        require(message.get("type") == "status", "unexpected ComfyUI WebSocket message")

        prompt = {
            "1": {
                "class_type": "EmptyImage",
                "inputs": {"width": 64, "height": 64, "batch_size": 1, "color": 0},
            },
            "2": {"class_type": "PreviewImage", "inputs": {"images": ["1", 0]}},
        }
        async with client.post(
            f"{base}/prompt",
            json={"prompt": prompt, "client_id": str(uuid.uuid4())},
        ) as response:
            body = await response.json()
            require(response.status == 200, f"workflow queue request failed: {body}")
            prompt_id = body["prompt_id"]

        for _ in range(60):
            await asyncio.sleep(0.5)
            async with client.get(f"{base}/history/{prompt_id}") as response:
                history = await response.json()
            if prompt_id in history:
                status = history[prompt_id].get("status", {}).get("status_str")
                require(status == "success", f"ComfyUI workflow failed: {status}")
                break
        else:
            raise AssertionError("ComfyUI workflow did not finish within 30 seconds")

        async with client.post(f"{base}/aegio/logout") as response:
            require(response.status == 200, "logout failed")
            await response.read()

        async def wait_for_close():
            async for message in websocket:
                if message.type in {WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.ERROR}:
                    break
            require(websocket.closed, "WebSocket remained open after logout")

        await asyncio.wait_for(wait_for_close(), timeout=10)
        async with client.get(f"{base}/api/system_stats") as response:
            require(response.status == 401, "API remained accessible after logout")
            await response.read()

    print("PASS: login, Cookie, API, WebSocket, extension loading, workflow execution, logout")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8188")
    args = parser.parse_args()
    username = os.getenv("COMFYUI_TEST_USERNAME")
    password = os.getenv("COMFYUI_TEST_PASSWORD")
    if not username or not password:
        parser.error("set COMFYUI_TEST_USERNAME and COMFYUI_TEST_PASSWORD")
    asyncio.run(run(args.url, username, password))


if __name__ == "__main__":
    main()
