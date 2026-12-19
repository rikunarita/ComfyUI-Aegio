from __future__ import annotations

import time
import unittest

from aegio.auth import AuthService, Config, get_config


class AuthServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = Config(username="admin", password="secret", session_days=7)
        self.service = AuthService(self.config)

    def test_credentials_are_checked_exactly(self) -> None:
        self.assertTrue(self.service.authenticate("admin", "secret"))
        self.assertFalse(self.service.authenticate("Admin", "secret"))
        self.assertFalse(self.service.authenticate("admin", "secret "))
        self.assertFalse(self.service.authenticate("", ""))

    def test_unconfigured_service_never_authenticates(self) -> None:
        service = AuthService(Config(username=None, password=None))
        self.assertFalse(service.configured)
        self.assertFalse(service.authenticate("", ""))

    def test_sessions_are_random_bound_and_revocable(self) -> None:
        first = self.service.issue_session()
        second = self.service.issue_session()
        self.assertNotEqual(first, second)
        self.assertTrue(self.service.is_valid_session(first))
        self.assertFalse(self.service.is_valid_session("forged"))
        self.service.revoke_session(first)
        self.assertFalse(self.service.is_valid_session(first))
        self.assertTrue(self.service.is_valid_session(second))

    def test_expired_sessions_are_rejected(self) -> None:
        now = time.time()
        token = self.service.issue_session(now=now)
        self.service._sessions[next(iter(self.service._sessions))] = now - 1
        self.assertFalse(self.service.is_valid_session(token))

    def test_oldest_session_is_evicted_at_capacity(self) -> None:
        service = AuthService(Config(username="u", password="p", max_sessions=2))
        first = service.issue_session()
        second = service.issue_session()
        third = service.issue_session()
        self.assertFalse(service.is_valid_session(first))
        self.assertTrue(service.is_valid_session(second))
        self.assertTrue(service.is_valid_session(third))

    def test_rate_limit_window_and_success_reset(self) -> None:
        self.service = AuthService(
            Config(username="admin", password="secret", rate_limit_attempts=2)
        )
        self.service.record_attempt("client", now=1000)
        self.service.record_attempt("client", now=1001)
        limited, retry = self.service.rate_limited("client", now=1002)
        self.assertTrue(limited)
        self.assertGreater(retry, 0)
        self.assertFalse(self.service.rate_limited("client", now=1400)[0])
        self.service.clear_attempts("client")
        self.assertFalse(self.service.rate_limited("client", now=1003)[0])

    def test_default_session_does_not_expire(self) -> None:
        service = AuthService(get_config({"COMFYUI_USERNAME": "u", "COMFYUI_PASSWORD": "p"}))
        token = service.issue_session(now=0)
        self.assertTrue(service.is_valid_session(token))
        self.assertEqual(service.config.session_days, 0)
        self.assertTrue(service.config.require_auth)
        self.assertTrue(get_config({"COMFYUI_AEGIO_REQUIRE_AUTH": "typo"}).require_auth)
        self.assertFalse(get_config({"COMFYUI_AEGIO_REQUIRE_AUTH": "false"}).require_auth)

    def test_retry_after_tracks_oldest_attempt(self) -> None:
        service = AuthService(Config(username="u", password="p", rate_limit_attempts=1))
        service.record_attempt("client", now=1000)
        self.assertEqual(service.rate_limited("client", now=1001), (True, 299))
        self.assertEqual(service.rate_limited("client", now=1299.5), (True, 1))
        self.assertEqual(service.rate_limited("client", now=1300), (False, 0))

    def test_invalid_unicode_is_rejected(self) -> None:
        self.assertFalse(self.service.authenticate("\ud800", "secret"))

    def test_proxy_is_ignored_unless_trusted(self) -> None:
        self.assertEqual(self.service.client_key("127.0.0.1", "1.2.3.4"), "127.0.0.1")
        trusted = AuthService(Config(username="u", password="p", trust_proxy=True))
        self.assertEqual(trusted.client_key("127.0.0.1", "1.2.3.4, 127.0.0.1"), "1.2.3.4")

    def test_allowed_origins_are_normalized(self) -> None:
        config = get_config(
            {
                "COMFYUI_AEGIO_ALLOWED_ORIGINS": (
                    "https://comfy.example/, HTTPS://EXAMPLE.COM:443, "
                    "https://path.example/evil, https://user@bad.example, "
                    "http://port-zero.example:0, http://ok.example:8080"
                )
            }
        )
        self.assertEqual(
            config.allowed_origins,
            frozenset({"https://comfy.example", "https://example.com", "http://ok.example:8080"}),
        )

    def test_config_rejects_invalid_bounds(self) -> None:
        for kwargs in (
            {"max_sessions": 0},
            {"rate_limit_attempts": 0},
            {"rate_limit_window": 0},
            {"session_days": -1},
            {"session_days": 366},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    Config(username="u", password="p", **kwargs)

    def test_session_expiry_uses_injected_now(self) -> None:
        service = AuthService(Config(username="u", password="p", session_days=1))
        token = service.issue_session(now=1000)
        self.assertTrue(service.is_valid_session(token, now=1000 + 3600))
        self.assertFalse(service.is_valid_session(token, now=1000 + 86400 + 1))

    def test_record_attempt_evicts_expired_bucket_before_rate_limited_one(self) -> None:
        service = AuthService(
            Config(username="u", password="p", rate_limit_attempts=1, rate_limit_window=300)
        )
        service.record_attempt("victim", now=1000)
        for index in range(9999):
            service.record_attempt(f"stale-{index}", now=0)
        service.record_attempt("newcomer", now=1000)
        self.assertIn("victim", service._attempts)
        self.assertLessEqual(len(service._attempts), 10000)

    def test_non_string_session_token_is_rejected(self) -> None:
        self.assertFalse(self.service.is_valid_session(b"not-a-string"))  # type: ignore[arg-type]
        self.service.revoke_session(b"not-a-string")  # type: ignore[arg-type]
        self.assertIsNone(self.service.session_origin(123))  # type: ignore[arg-type]

    def test_environment_parsing_and_bounds(self) -> None:
        config = get_config(
            {
                "COMFYUI_USERNAME": "user",
                "COMFYUI_PASSWORD": "pass",
                "COMFYUI_AEGIO_SESSION_DAYS": "9999",
                "COMFYUI_AEGIO_RATE_LIMIT": "bad",
                "COMFYUI_AEGIO_SECURE_COOKIE": "true",
                "COMFYUI_AEGIO_ALLOWED_ORIGINS": "https://one.example, ,https://two.example",
            }
        )
        self.assertTrue(config.configured)
        self.assertEqual(config.session_days, 365)
        self.assertEqual(config.rate_limit_attempts, 8)
        self.assertTrue(config.secure_cookie)
        self.assertEqual(
            config.allowed_origins,
            frozenset({"https://one.example", "https://two.example"}),
        )


if __name__ == "__main__":
    unittest.main()
