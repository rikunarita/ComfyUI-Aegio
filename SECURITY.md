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
- Use a strong, unique password and rotate it if exposed.
- Restart ComfyUI after changing credentials or security settings.
