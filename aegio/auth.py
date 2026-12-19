"""Authentication primitives for Aegio.

Sessions are intentionally kept in memory. They are invalidated when ComfyUI
restarts, while the browser cookie provides persistent, automatic sign-in for
the lifetime of the server process.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import math
import os
import secrets
import time
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

log = logging.getLogger("ComfyUI-Aegio")


def _env_bool(name: str, default: bool = False, environ: Mapping[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    value = env.get(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    # Never fail silently on a typo: e.g. COMFYUI_AEGIO_SECURE_COOKIE=ture
    # must not quietly disable the Secure flag.
    log.warning("Ignoring unrecognized value %r for %s; using default %s", value, name, default)
    return default


def _env_int(
    name: str,
    default: int,
    minimum: int,
    maximum: int,
    environ: Mapping[str, str] | None = None,
) -> int:
    env = os.environ if environ is None else environ
    raw = env.get(name)
    if raw is None:
        return default
    try:
        parsed = int(raw)
    except (TypeError, ValueError):
        log.warning("Ignoring unrecognized value %r for %s; using default %s", raw, name, default)
        return default
    clamped = max(minimum, min(maximum, parsed))
    if clamped != parsed:
        log.warning("Clamping %s from %s to %s", name, parsed, clamped)
    return clamped


@dataclass(frozen=True)
class Config:
    username: str | None
    password: str | None
    session_days: int = 0
    require_auth: bool = True
    secure_cookie: bool = False
    trust_proxy: bool = False
    allowed_origins: frozenset[str] = frozenset()
    max_sessions: int = 4096
    rate_limit_attempts: int = 8
    rate_limit_window: int = 300
    cookie_name: str = "aegio_session"

    def __post_init__(self) -> None:
        # get_config() already clamps, but direct construction must not be
        # able to create a broken service (e.g. max_sessions=0 crashed
        # issue_session() with KeyError, rate_limit_attempts=0 blocked
        # every login forever). Fail fast instead.
        if self.username is not None and not isinstance(self.username, str):
            raise ValueError("username must be a string or None")
        if self.password is not None and not isinstance(self.password, str):
            raise ValueError("password must be a string or None")
        if not 0 <= self.session_days <= 365:
            raise ValueError("session_days must be between 0 and 365")
        if self.max_sessions < 1:
            raise ValueError("max_sessions must be at least 1")
        if self.rate_limit_attempts < 1:
            raise ValueError("rate_limit_attempts must be at least 1")
        if self.rate_limit_window < 1:
            raise ValueError("rate_limit_window must be at least 1")
        if not self.cookie_name:
            raise ValueError("cookie_name must not be empty")

    @property
    def configured(self) -> bool:
        return bool(self.username) and bool(self.password)


def _normalize_allowed_origin(raw: str) -> str | None:
    """Return a canonical ``scheme://host[:port]`` string, or ``None``.

    Trailing slashes and default ports are normalized away, so a common
    mistake such as ``https://comfy.example/`` still works. Entries with a
    path, query, fragment, userinfo, port 0 or an invalid port are rejected
    instead of silently becoming a dead entry that never matches.
    """
    value = raw.strip()
    if not value or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value):
        return None
    try:
        parsed = urlsplit(value)
        port = parsed.port  # raises ValueError for out-of-range/non-numeric ports
    except ValueError:
        return None
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or (parsed.path and parsed.path != "/")
        or parsed.query
        or parsed.fragment
        or port == 0
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch == "%" for ch in parsed.hostname)
    ):
        return None
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower()
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def get_config(environ: Mapping[str, str] | None = None) -> Config:
    env = os.environ if environ is None else environ
    normalized_origins: set[str] = set()
    for raw_origin in env.get("COMFYUI_AEGIO_ALLOWED_ORIGINS", "").split(","):
        if not raw_origin.strip():
            continue
        normalized = _normalize_allowed_origin(raw_origin)
        if normalized is None:
            log.warning(
                "Ignoring invalid COMFYUI_AEGIO_ALLOWED_ORIGINS entry %r",
                raw_origin.strip(),
            )
        else:
            normalized_origins.add(normalized)
    origins = frozenset(normalized_origins)
    return Config(
        username=env.get("COMFYUI_USERNAME") or None,
        password=env.get("COMFYUI_PASSWORD") or None,
        session_days=_env_int("COMFYUI_AEGIO_SESSION_DAYS", 0, 0, 365, env),
        require_auth=_env_bool("COMFYUI_AEGIO_REQUIRE_AUTH", default=True, environ=env),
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
    # Compare fixed-length digests so the comparison time does not depend
    # on the length of either credential (compare_digest on raw values
    # leaks length). UnicodeEncodeError propagates for lone surrogates
    # and is handled by the caller.
    return hmac.compare_digest(_digest(left), _digest(right))


class AuthService:
    def __init__(self, config: Config):
        self.config = config
        self._sessions: OrderedDict[str, float | None] = OrderedDict()
        self._session_origins: dict[str, tuple[str, str, int]] = {}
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
            retry_after = max(1, math.ceil(attempts[0] + self.config.rate_limit_window - now))
            return True, retry_after
        return False, 0

    def record_attempt(self, key: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        if key not in self._attempts and len(self._attempts) >= 10000:
            # Prefer evicting an expired bucket over the oldest bucket:
            # blindly popping the oldest could drop a client that is
            # currently rate-limited, which an attacker creating many
            # distinct keys could use to reset a victim's throttle.
            cutoff = now - self.config.rate_limit_window
            evicted = False
            for candidate in list(self._attempts)[:100]:
                if all(stamp <= cutoff for stamp in self._attempts[candidate]):
                    self._attempts.pop(candidate, None)
                    evicted = True
                    break
            if not evicted:
                self._attempts.pop(next(iter(self._attempts)), None)
        attempts = self._attempts.setdefault(key, [])
        attempts.append(now)
        cutoff = now - self.config.rate_limit_window
        self._attempts[key] = [stamp for stamp in attempts if stamp > cutoff]

    def clear_attempts(self, key: str) -> None:
        self._attempts.pop(key, None)

    def authenticate(self, username: str, password: str) -> bool:
        if not self.configured or self.config.username is None or self.config.password is None:
            return False
        if not isinstance(username, str) or not isinstance(password, str):
            return False
        try:
            username_ok = _constant_time_equal(username, self.config.username)
            password_ok = _constant_time_equal(password, self.config.password)
        except UnicodeEncodeError:
            return False
        return username_ok & password_ok

    def issue_session(
        self, now: float | None = None, *, origin: tuple[str, str, int] | None = None
    ) -> str:
        now = time.time() if now is None else now
        self._prune_sessions(now)
        while self._sessions and len(self._sessions) >= self.config.max_sessions:
            old_key, _ = self._sessions.popitem(last=False)
            self._session_origins.pop(old_key, None)
        token = secrets.token_urlsafe(32)
        self._sessions[_digest(token)] = (
            now + self.config.session_days * 86400 if self.config.session_days else None
        )
        if origin is not None:
            self._session_origins[_digest(token)] = origin
        return token

    def session_origin(self, token: str | None) -> tuple[str, str, int] | None:
        if not isinstance(token, str) or not token:
            return None
        if not self.is_valid_session(token, touch=False):
            return None
        return self._session_origins.get(_digest(token))

    def is_valid_session(
        self, token: str | None, *, touch: bool = True, now: float | None = None
    ) -> bool:
        if not isinstance(token, str) or not token:
            return False
        current = time.time() if now is None else now
        key = _digest(token)
        if key not in self._sessions:
            return False
        expiry = self._sessions[key]
        if expiry is not None and expiry <= current:
            self._sessions.pop(key, None)
            self._session_origins.pop(key, None)
            return False
        if touch:
            self._sessions.move_to_end(key)
        return True

    def revoke_session(self, token: str | None) -> None:
        if isinstance(token, str) and token:
            key = _digest(token)
            self._sessions.pop(key, None)
            self._session_origins.pop(key, None)

    def _prune_sessions(self, now: float) -> None:
        expired = [key for key, expiry in self._sessions.items() if expiry is not None and expiry <= now]
        for key in expired:
            self._sessions.pop(key, None)
            self._session_origins.pop(key, None)
