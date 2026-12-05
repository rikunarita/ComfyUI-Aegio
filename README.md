# ComfyUI-Aegio

An ultra-thin **3D Liquid Glass** authentication gate for ComfyUI. Aegio protects the interface, API, and WebSocket handshake with credentials from your environment, then remembers a successful sign-in with an HTTP-only browser cookie.

No dashboard. No accounts. No database. No extra services.

## Features

- Modern glass login with an animated WebGL liquid surface
- Native dark, light, and system theme support
- Responsive, accessible, reduced-motion-aware interface
- Automatic sign-in on return visits
- Server-side sessions with HTTP-only, `SameSite=Strict` cookies
- Brute-force throttling and same-origin login protection
- Minimal in-app sign-out control
- HTTP, REST API, and WebSocket access control
- English-only UI

<p align="center">
  <img src="docs/login-dark.webp" width="420" alt="Aegio dark theme">
  <img src="docs/login-light.webp" width="420" alt="Aegio light theme">
</p>

<p align="center">
  <img src="docs/login-mobile.webp" width="230" alt="Aegio mobile layout">
</p>

## Install

Clone Aegio into ComfyUI's `custom_nodes` directory:

```bash
cd ComfyUI/custom_nodes
git clone https://github.com/rikunarita/ComfyUI-Aegio.git
```

Restart ComfyUI after setting the credentials.

## Configure

Both environment variables are required to enable authentication:

```bash
export COMFYUI_USERNAME='your-username'
export COMFYUI_PASSWORD='your-password'
python main.py
```

Windows PowerShell:

```powershell
$env:COMFYUI_USERNAME = "your-username"
$env:COMFYUI_PASSWORD = "your-password"
python main.py
```

Docker Compose:

```yaml
environment:
  COMFYUI_USERNAME: your-username
  COMFYUI_PASSWORD: your-password
```

If either variable is missing, Aegio logs a startup warning and leaves ComfyUI accessible. This prevents a misconfigured optional security add-on from locking you out.

## Optional settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `COMFYUI_AEGIO_SESSION_DAYS` | `7` | Browser cookie and server session lifetime, from 1 to 365 days |
| `COMFYUI_AEGIO_SECURE_COOKIE` | `false` | Force the cookie to be sent only over HTTPS |
| `COMFYUI_AEGIO_TRUST_PROXY` | `false` | Use `X-Forwarded-For` for rate limiting; enable only behind a trusted proxy |
| `COMFYUI_AEGIO_ALLOWED_ORIGINS` | empty | Comma-separated additional allowed login origins |
| `COMFYUI_AEGIO_RATE_LIMIT` | `8` | Maximum login attempts per client within the rate window |
| `COMFYUI_AEGIO_RATE_WINDOW` | `300` | Rate-limit window in seconds |
| `COMFYUI_AEGIO_MAX_SESSIONS` | `4096` | Maximum active in-memory sessions |

### HTTPS and reverse proxies

Aegio automatically marks cookies secure when the request itself is HTTPS. If TLS terminates at a reverse proxy, enable:

```bash
export COMFYUI_AEGIO_SECURE_COOKIE=true
```

If the proxy rewrites the public origin, add it explicitly:

```bash
export COMFYUI_AEGIO_ALLOWED_ORIGINS='https://comfy.example.com'
```

Enable `COMFYUI_AEGIO_TRUST_PROXY` only when your proxy overwrites `X-Forwarded-For`. Otherwise clients could spoof their rate-limit identity.

## Behavior

1. An unauthenticated browser visiting ComfyUI is redirected to `/aegio/login`.
2. Credentials are compared against `COMFYUI_USERNAME` and `COMFYUI_PASSWORD`.
3. A successful login creates a random server-side session and sets an HTTP-only cookie.
4. Later visits skip the login screen while the session remains valid.
5. The small sign-out control in the bottom-right corner revokes the session and clears the cookie.

Sessions are held in memory and are intentionally invalidated when ComfyUI restarts. Cookie lifetime is bounded by `COMFYUI_AEGIO_SESSION_DAYS`. Credential or session-setting changes require a ComfyUI restart.

## Project layout

```text
.
├── __init__.py             # ComfyUI custom-node entry point
├── aegio/
│   ├── __init__.py         # Idempotent ComfyUI integration
│   ├── auth.py             # Credentials, rate limits, and sessions
│   └── routes.py           # HTTP gate, login, session, and logout routes
├── docs/                  # Interface previews and validation report
├── web/
│   ├── login.html          # Accessible login markup
│   ├── login.css           # Liquid Glass visual system
│   ├── login.js            # WebGL surface and form behavior
│   ├── theme.js            # Pre-paint theme selection
│   ├── aegio.js            # ComfyUI client extension and sign-out control
│   └── favicon.svg
└── tests/
```

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
ruff check .
node --input-type=module --check < web/aegio.js
node --check web/login.js
node --check web/theme.js
```

To validate against a running ComfyUI instance with Aegio installed:

```bash
COMFYUI_TEST_USERNAME='your-username' \
COMFYUI_TEST_PASSWORD='your-password' \
python tests/comfyui_smoke.py --url http://127.0.0.1:8188
```

The smoke test checks login, Cookie attributes, API protection, WebSocket access,
client-extension discovery, a real workflow execution, and logout. See
[the real ComfyUI validation report](docs/VALIDATION.md) for the tested environment
and results.

## Security notes

- Passwords are never sent to third parties or written to browser storage.
- The session token is random, HTTP-only, and protected by `SameSite=Strict`.
- Login POST requests reject cross-site browser requests.
- Failed attempts are throttled per client.
- The WebSocket handshake is subject to the same authentication gate as HTTP routes.
- Aegio does not replace HTTPS, firewall rules, or secure environment management.
- Do not commit real credentials. Rotate any credential that has been exposed.

## License

[MIT](LICENSE) © 2026 rikunarita
