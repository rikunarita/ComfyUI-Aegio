# Real ComfyUI validation

## Validation on 2026-12-18

The current changes were tested against ComfyUI `v0.49.0`, commit
`81ede5430d11d1b4020e8bf0d84fbf990896696e`, started in CPU mode with this
repository installed as `custom_nodes/ComfyUI-Aegio`.

| Component | Version |
| --- | --- |
| Python | 3.11.2 |
| PyTorch | 2.16.0+cu132 (CPU execution) |
| aiohttp | 3.14.5 |
| ComfyUI frontend | 1.62.3 |
| ComfyUI workflow templates | 0.11.139 |
| Playwright | 1.66.0 |
| Chromium | 158.0.8127.0 (headless) |

The frontend and templates were upgraded beyond the versions pinned by ComfyUI
itself to test current packages. The smoke test verified anonymous and
credentialed HTTP access, cookie flags, WebSocket authentication and cross-origin rejection, extension
loading, an `EmptyImage` → `PreviewImage` workflow, logout, and closing the
existing WebSocket on logout. Chromium additionally verified an invalid login,
a successful login, extension rendering, and sign-out via the real UI.

The CI integration job runs these tests on every pull request and push to `main`.
It uses a CPU-only PyTorch distribution and the Chromium version bundled with
Playwright, which may differ from this local validation. GPU execution and every
possible ComfyUI custom node or proxy configuration are not covered.
