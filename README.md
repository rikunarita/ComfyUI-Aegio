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

Return to the `ComfyUI` directory and restart ComfyUI after setting the credentials.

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

If either variable is missing, Aegio blocks requests by default. To retain the old
fail-open behavior for a trusted local installation, explicitly set
`COMFYUI_AEGIO_REQUIRE_AUTH=false`. This is a change from earlier releases.

## Optional settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `COMFYUI_AEGIO_SESSION_DAYS` | `0` | Server session lifetime in days: `0` disables expiry (default); `1`–`365` enable it |
| `COMFYUI_AEGIO_REQUIRE_AUTH` | `true` | Block requests if either credential is missing; `false` explicitly opts out |
| `COMFYUI_AEGIO_SECURE_COOKIE` | `false` | Force the cookie to be sent only over HTTPS |
| `COMFYUI_AEGIO_TRUST_PROXY` | `false` | Use `X-Forwarded-For` for rate limiting; enable only behind a trusted proxy |
| `COMFYUI_AEGIO_ALLOWED_ORIGINS` | empty | Comma-separated public origins allowed for login, unsafe requests and WebSockets |
| `COMFYUI_AEGIO_RATE_LIMIT` | `8` | Maximum login attempts per client within the rate window |
| `COMFYUI_AEGIO_RATE_WINDOW` | `300` | Rate-limit window in seconds |
| `COMFYUI_AEGIO_MAX_SESSIONS` | `4096` | Maximum active in-memory sessions |

### HTTPS and reverse proxies

Aegio automatically marks cookies secure when the request itself is HTTPS. If TLS terminates at a reverse proxy, enable:

```bash
export COMFYUI_AEGIO_SECURE_COOKIE=true
```

When TLS terminates at a proxy, modern browsers' same-origin Fetch Metadata
allows Aegio to verify the public origin without trusting forwarded headers.
WebSockets are bound to the origin verified at login. If the browser or proxy
does not supply `Sec-Fetch-Site`, add the **exact public origin**, including a
non-default port, explicitly:

```bash
export COMFYUI_AEGIO_ALLOWED_ORIGINS='https://comfy.example.com'
```

The proxy must forward the browser's `Origin` and `Sec-Fetch-Site` headers
without modification and support WebSocket upgrades. Keep the backend inaccessible
directly. For HTTPS termination, forcing `COMFYUI_AEGIO_SECURE_COOKIE=true`
remains recommended, including for clients that omit Fetch Metadata.

Enable `COMFYUI_AEGIO_TRUST_PROXY` only when your proxy overwrites `X-Forwarded-For`
and clients cannot access the backend directly. Otherwise clients can spoof their
rate-limit identity. Bind ComfyUI to loopback when the proxy shares its host, or
use firewall rules to restrict backend access to the proxy. For example, within an
already configured Nginx TLS server on the same host:

```nginx
# In the http block:
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
# In the HTTPS server block:
location / {
    proxy_pass http://127.0.0.1:8188;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr; # overwrite, do not append
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
}
```

Set `COMFYUI_AEGIO_SECURE_COOKIE=true` and `COMFYUI_AEGIO_REQUIRE_AUTH=true`;
set `COMFYUI_AEGIO_ALLOWED_ORIGINS` when the browser or proxy omits Fetch Metadata. Only enable proxy
trust when `$remote_addr` is the actual client; deployments with another proxy
in front must securely configure real-client IP handling first. Do not allow
untrusted users to control DNS, Host headers, proxy configuration, or the origin
allowlist. The allowlist does not override a browser's cross-site Fetch Metadata
check and is not a general CORS policy.

## Behavior

1. An unauthenticated browser visiting ComfyUI is redirected to `/aegio/login`.
2. Credentials are compared against `COMFYUI_USERNAME` and `COMFYUI_PASSWORD`.
3. A successful login creates a random server-side session and sets an HTTP-only cookie.
4. Later visits skip the login screen while the session remains valid.
5. The small sign-out control in the bottom-right corner revokes the session
   for the current browser only and clears its cookie. Sessions created by
   other browsers or devices remain valid until they expire, are evicted,
   or ComfyUI restarts.

By default server sessions have **no time-based expiry**, preserving continuous use.
Set `COMFYUI_AEGIO_SESSION_DAYS` to a positive number to enable an absolute
lifetime, for example `30`. Sessions still end on logout, restart, or eviction
at the configured session limit. The default persistent cookie requests a long
lifetime, but browsers may impose their own limits or clear it; no web application
can guarantee indefinite browser storage. An explicitly configured lifetime also
sets the cookie lifetime. Credential or session-setting changes require a restart.

Sessions and rate limits are local to one process. Multi-process or load-balanced
deployments need shared state or sticky routing, and per-process rate limiting is
not a global brute-force defense. Use an additional proxy-level limiter. Existing
WebSockets are closed on logout; expiry and eviction are checked approximately
once per second. Non-browser API clients may omit `Origin`; do not treat this
compatibility behavior as a substitute for network access controls. The
`Origin`/`Sec-Fetch-Site` checks are a browser CSRF defense: a non-browser
caller controls both `Host` and `Origin`, so authentication (credentials
and the session cookie) — not the origin check — is what protects
non-browser requests. Allowed origins are normalized on startup (a trailing
`/` and a default port are dropped); entries with a path, userinfo, or an
invalid port are ignored with a warning. The login form requires JavaScript.

`COMFYUI_AEGIO_REQUIRE_AUTH=true` protects against missing credentials only when
Aegio itself loads successfully. ComfyUI may continue if a custom node fails to
load, so protect the backend independently and monitor `/aegio/health` (which
reports `configured` and `ok`). The application expects to be served at the URL
root; mounting behind a path prefix is not supported.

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
node --test tests/test_web.cjs
```

To validate against a running ComfyUI instance with Aegio installed:

```bash
COMFYUI_TEST_USERNAME='your-username' \
COMFYUI_TEST_PASSWORD='your-password' \
python tests/comfyui_smoke.py --url http://127.0.0.1:8188
```

The smoke test checks login, Cookie attributes, API protection, WebSocket access and closure on logout,
client-extension discovery, a real workflow execution, and logout. See
[the real ComfyUI validation report](docs/VALIDATION.md) for the tested environment
and results. CI runs lightweight checks and a real, CPU-only ComfyUI workflow
plus a headless Chromium login/logout test on every PR and push to `main`. The
ComfyUI checkout is pinned to a release for reproducibility; integration installs
the latest compatible dependencies, including newer frontend packages than that
release pins. Dependency and action updates are checked weekly by Dependabot.

To run the full integration locally, install `requirements-integration.txt` and
Playwright's Chromium, install a ComfyUI checkout and its dependencies, and link
this repository into `custom_nodes/ComfyUI-Aegio`:

```bash
python -m pip install -r requirements-integration.txt
python -m playwright install chromium --only-shell
python tests/run_comfyui_smoke.py /path/to/ComfyUI --browser
```

This starts a temporary ComfyUI server in CPU mode, queues a small workflow,
and verifies both API and browser authentication. It does not test GPU execution.

## Security notes

- Passwords are never sent to third parties or written to browser storage.
- The session token is random, HTTP-only, and protected by `SameSite=Strict`.
- Browser-origin checks protect login, state-changing requests, and WebSocket handshakes.
- Failed attempts are throttled per client.
- WebSocket connections are authenticated and closed on logout, expiry, or eviction.
- Aegio does not replace HTTPS, firewall rules, or secure environment management.
- Do not commit real credentials. Rotate any credential that has been exposed.

## License

[MIT](LICENSE) © 2026 rikunarita

## Publishing

The `Publish to Comfy Registry` workflow publishes on a push to `main` only
when `project.version` in `pyproject.toml` changes. It can also be started
manually from the Actions tab for an unpublished version. The repository's
`REGISTRY_ACCESS_TOKEN` secret must belong to publisher `rikunarita7669`.
Publishing a version that already exists will fail; increment the version first.
