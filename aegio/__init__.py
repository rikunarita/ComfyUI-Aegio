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

    if getattr(PromptServer, "instance", None) is None:
        log.warning(
            "Aegio: PromptServer instance is not available yet; "
            "authentication gate was not installed"
        )
        return
    instance = PromptServer.instance
    if getattr(instance, "_aegio_initialized", False):
        return
    app = getattr(instance, "app", None)
    if app is None:
        log.warning(
            "Aegio: PromptServer app is not available yet; "
            "authentication gate was not installed"
        )
        return

    from .auth import AuthService, get_config
    from .routes import install_routes

    try:
        service = AuthService(get_config())
        instance._aegio_auth_service = service
        install_routes(app, service)
    except Exception:
        # Do not crash custom-node import (ComfyUI would continue without
        # the gate either way), but make the failure visible and leave
        # the flag unset so a later initialize() call can retry.
        log.exception("Aegio: failed to install authentication gate")
        return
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
