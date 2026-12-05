# Real ComfyUI validation

Validated on 2026-12-05 against a clean, current ComfyUI checkout.

## Environment

| Component | Version |
| --- | --- |
| ComfyUI | 0.47.0 |
| ComfyUI commit | `8c0b9b2` |
| Python | 3.11.18 |
| PyTorch | 2.15.0+cpu |
| ComfyUI frontend package | 1.61.13 |
| Aegio revision | `7218f21` |
| Browser automation | Chromium 134 / Playwright 1.51.1 |

ComfyUI was started on CPU with Aegio installed under `custom_nodes/ComfyUI-Aegio`.

## Verified behavior

- Anonymous browser navigation redirects from `/` to `/aegio/login`.
- The Liquid Glass login page renders with working WebGL and theme controls.
- Invalid credentials return `401`; valid credentials return `200`.
- The session cookie is HTTP-only and `SameSite=Strict`.
- Authenticated reloads skip the login screen.
- ComfyUI `/api/system_stats`, `/api/queue`, and `/extensions` work with the cookie.
- Anonymous API requests return `401`.
- Anonymous WebSocket handshakes return `401`.
- Authenticated WebSocket connections receive ComfyUI status messages.
- ComfyUI discovers and serves `/extensions/ComfyUI-Aegio/aegio.js`.
- The in-app sign-out control mounts, revokes the session, and returns to login.
- A real `EmptyImage` → `PreviewImage` workflow was queued through `/prompt` and
  completed successfully through `/history/{prompt_id}`.
- Unicode username and password values authenticate correctly.
- Missing, forged, empty, and malformed session cookies are rejected without server errors.
- No Aegio traceback or server-side exception appeared in the ComfyUI log.

The automated smoke test completed with:

```text
PASS: login, Cookie, API, WebSocket, extension loading, workflow execution, logout
```

ComfyUI also logged expected `404` responses for optional user templates and settings
that do not exist in a fresh installation. Those responses are unrelated to Aegio.
