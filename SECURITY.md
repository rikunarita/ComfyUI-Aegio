# Security policy

## Reporting a vulnerability

Please open a private security advisory at:

https://github.com/rikunarita/ComfyUI-Aegio/security/advisories/new

Do not include real credentials, session cookies, or customer data in a public
issue. If private advisories are unavailable, contact the repository owner
through their GitHub profile before disclosing details publicly.

## Supported versions

The latest released version receives security fixes.

## Operational guidance

- Serve ComfyUI over HTTPS when accessible outside a trusted local network.
- Set `COMFYUI_AEGIO_SECURE_COOKIE=true` when TLS terminates at a reverse proxy.
- Keep `COMFYUI_AEGIO_TRUST_PROXY` disabled unless your proxy sanitizes
  `X-Forwarded-For`.
- Leave `COMFYUI_AEGIO_REQUIRE_AUTH=true` (the default) to block requests when
  credentials are missing. This cannot protect against the plugin failing to load; enforce an
  independent network or proxy boundary and monitor `/aegio/health`.
- Set the public HTTPS origin in `COMFYUI_AEGIO_ALLOWED_ORIGINS` when TLS is
  terminated by a proxy. See the README for a proxy example.
- Sessions have no server-side expiry by default. Set
  `COMFYUI_AEGIO_SESSION_DAYS` to a positive number if expiry is required.
  A stolen cookie remains usable until logout, restart, eviction, or expiry.
  Sign-out revokes only the presenting browser's session; other devices
  keep their sessions until expiry, eviction, or a restart.
- Sessions and login throttling are per process; apply a separate global limiter
  and avoid unsynchronized multi-process deployments.
- Use a strong, unique password and rotate it if exposed.
- Restart ComfyUI after changing credentials or security settings.
