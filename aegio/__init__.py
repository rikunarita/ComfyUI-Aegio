"""Aegio server integration."""

from __future__ import annotations

import logging

log = logging.getLogger("ComfyUI-Aegio")


def initialize() -> None:
    """Install Aegio into the running ComfyUI server, if available."""
    try:
        from server import PromptServer
    except ImportError:
        # Allows the package to be inspected or tested outside ComfyUI.
        return

    instance = PromptServer.instance
    app = getattr(instance, "app", None)
    if app is None or getattr(instance, "_aegio_initialized", False):
        return

    from .auth import AuthService, get_config
    from .routes import install_routes

    service = AuthService(get_config())
    instance._aegio_auth_service = service
    install_routes(app, service)
    instance._aegio_initialized = True

    if service.configured:
        log.info("Aegio authentication is enabled")
    elif service.config.require_auth:
        log.error("Aegio is blocking requests because credentials are not configured")
    else:
        log.warning(
            "Aegio authentication is disabled: set COMFYUI_USERNAME and "
            "COMFYUI_PASSWORD to enable the login screen"
        )
