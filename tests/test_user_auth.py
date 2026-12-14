from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

from daylily_auth_cognito.errors import InvalidCredentials
from fakes.hub_auth import hub_config

# Make the shared Lambda layer importable in local unit tests.
_SHARED = Path(__file__).resolve().parents[1] / "layers" / "shared" / "python"
if str(_SHARED) not in sys.path:
    sys.path.insert(0, str(_SHARED))

from agent_hub.auth import AuthenticatedUser, authenticate_user_access_token  # noqa: E402


class _FakeDb:
    def __init__(self, *, user_id: str):
        self.user_id = user_id
        self.last_sql: str | None = None
        self.last_params: dict | None = None

    def query(self, sql: str, params: dict | None = None, **_kwargs):
        self.last_sql = sql
        self.last_params = params
        return [{"user_id": self.user_id}]


class TestUserAuth(unittest.TestCase):
    def test_authenticate_user_access_token_uses_sub_and_email(self) -> None:
        fake_db = _FakeDb(user_id="u1")
        verifier = mock.Mock()
        verifier.verify_access.return_value.subject = "sub-123"
        admin = mock.Mock()
        admin.cognito.get_user.return_value = {
            "UserAttributes": [
                {"Name": "sub", "Value": "sub-123"},
                {"Name": "email", "Value": "me@example.test"},
                {"Name": "email_verified", "Value": "true"},
            ]
        }
        with (
            mock.patch("agent_hub.config.load_config", return_value=hub_config()),
            mock.patch("agent_hub.cognito.token_verifier", return_value=verifier),
            mock.patch("agent_hub.auth._cognito_admin_client", return_value=admin),
        ):
            u = authenticate_user_access_token(fake_db, "atk")

        self.assertIsInstance(u, AuthenticatedUser)
        self.assertEqual(u.user_id, "u1")
        self.assertEqual(u.cognito_sub, "sub-123")
        self.assertEqual(u.email, "me@example.test")
        verifier.verify_access.assert_called_once_with(
            "atk", required_scopes=frozenset({"aws.cognito.signin.user.admin"})
        )
        self.assertIsNotNone(fake_db.last_sql)
        self.assertIn("INSERT INTO users", fake_db.last_sql or "")
        self.assertIn("ON CONFLICT", fake_db.last_sql or "")
        self.assertEqual((fake_db.last_params or {}).get("sub"), "sub-123")
        self.assertEqual((fake_db.last_params or {}).get("email"), "me@example.test")

    def test_authenticate_user_access_token_rejects_username_without_sub(self) -> None:
        fake_db = _FakeDb(user_id="u2")
        verifier = mock.Mock()
        verifier.verify_access.side_effect = InvalidCredentials("Missing subject")
        with (
            mock.patch("agent_hub.config.load_config", return_value=hub_config()),
            mock.patch("agent_hub.cognito.token_verifier", return_value=verifier),
        ):
            with self.assertRaisesRegex(PermissionError, "Invalid access token"):
                authenticate_user_access_token(fake_db, "atk")

        self.assertIsNone(fake_db.last_sql)


if __name__ == "__main__":
    unittest.main()
