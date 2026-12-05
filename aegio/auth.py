"""Authentication primitives for Aegio.

Sessions are intentionally kept in memory. They are invalidated when ComfyUI
restarts, while the browser cookie provides persistent, automatic sign-in for
the lifetime of the server process.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass


def _env_bool(name: str, default: bool = False, environ: Mapping[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    value = env.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(
    name: str,
    default: int,
    minimum: int,
    maximum: int,
    environ: Mapping[str, str] | None = None,
) -> int:
    env = os.environ if environ is None else environ
    try:
        return max(minimum, min(maximum, int(env.get(name, str(default)))))
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class Config:
    username: str | None
    password: str | None
    session_days: int = 7
    secure_cookie: bool = False
    trust_proxy: bool = False
    allowed_origins: frozenset[str] = frozenset()
    max_sessions: int = 4096
    rate_limit_attempts: int = 8
    rate_limit_window: int = 300
    cookie_name: str = "aegio_session"

    @property
    def configured(self) -> bool:
        return bool(self.username) and bool(self.password)


def get_config(environ: Mapping[str, str] | None = None) -> Config:
    env = os.environ if environ is None else environ
    origins = frozenset(
        origin.strip().lower()
        for origin in env.get("COMFYUI_AEGIO_ALLOWED_ORIGINS", "").split(",")
        if origin.strip()
    )
    return Config(
        username=env.get("COMFYUI_USERNAME") or None,
        password=env.get("COMFYUI_PASSWORD") or None,
        session_days=_env_int("COMFYUI_AEGIO_SESSION_DAYS", 7, 1, 365, env),
        secure_cookie=_env_bool("COMFYUI_AEGIO_SECURE_COOKIE", environ=env),
        trust_proxy=_env_bool("COMFYUI_AEGIO_TRUST_PROXY", environ=env),
        allowed_origins=origins,
        max_sessions=_env_int("COMFYUI_AEGIO_MAX_SESSIONS", 4096, 16, 100000, env),
        rate_limit_attempts=_env_int("COMFYUI_AEGIO_RATE_LIMIT", 8, 1, 1000, env),
        rate_limit_window=_env_int("COMFYUI_AEGIO_RATE_WINDOW", 300, 10, 86400, env),
    )


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _constant_time_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


class AuthService:
    def __init__(self, config: Config):
        self.config = config
        self._sessions: OrderedDict[str, float] = OrderedDict()
        self._attempts: dict[str, list[float]] = {}

    @property
    def configured(self) -> bool:
        return self.config.configured

    def client_key(self, remote: str | None, forwarded_for: str | None = None) -> str:
        if self.config.trust_proxy and forwarded_for:
            # Trust the left-most entry only when the deployment has a proxy
            # that overwrites X-Forwarded-For with the real client address.
            return forwarded_for.split(",", 1)[0].strip() or "unknown"
        return remote or "unknown"

    def rate_limited(self, key: str, now: float | None = None) -> tuple[bool, int]:
        now = time.monotonic() if now is None else now
        cutoff = now - self.config.rate_limit_window
        attempts = [stamp for stamp in self._attempts.get(key, []) if stamp > cutoff]
        if attempts:
            self._attempts[key] = attempts
        else:
            self._attempts.pop(key, None)

        if len(attempts) >= self.config.rate_limit_attempts:
            retry_after = max(1, int(cutoff + self.config.rate_limit_window - now) + 1)
            return True, retry_after
        return False, 0

    def record_attempt(self, key: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        if key not in self._attempts and len(self._attempts) >= 10000:
            self._attempts.pop(next(iter(self._attempts)))
        attempts = self._attempts.setdefault(key, [])
        attempts.append(now)
        cutoff = now - self.config.rate_limit_window
        self._attempts[key] = [stamp for stamp in attempts if stamp > cutoff]

    def clear_attempts(self, key: str) -> None:
        self._attempts.pop(key, None)

    def authenticate(self, username: str, password: str) -> bool:
        if not self.configured:
            return False
        assert self.config.username is not None and self.config.password is not None
        username_ok = _constant_time_equal(username, self.config.username)
        password_ok = _constant_time_equal(password, self.config.password)
        return username_ok & password_ok

    def issue_session(self, now: float | None = None) -> str:
        now = time.time() if now is None else now
        self._prune_sessions(now)
        while len(self._sessions) >= self.config.max_sessions:
            self._sessions.popitem(last=False)
        token = secrets.token_urlsafe(32)
        self._sessions[_digest(token)] = now + self.config.session_days * 86400
        return token

    def is_valid_session(self, token: str | None) -> bool:
        if not token:
            return False
        expiry = self._sessions.get(_digest(token))
        if expiry is None:
            return False
        if expiry <= time.time():
            self._sessions.pop(_digest(token), None)
            return False
        self._sessions.move_to_end(_digest(token))
        return True

    def revoke_session(self, token: str | None) -> None:
        if token:
            self._sessions.pop(_digest(token), None)

    def _prune_sessions(self, now: float) -> None:
        expired = [key for key, expiry in self._sessions.items() if expiry <= now]
        for key in expired:
            self._sessions.pop(key, None)
