from __future__ import annotations

from dataclasses import replace
from unittest import mock

import pytest
from agent_hub.auth import AuthenticatedUser
from agent_hub.browser_session_auth import configure_browser, resolve_browser_session_user
from daylily_auth_cognito.errors import AccessDenied, InvalidCredentials, Unavailable
from daylily_auth_cognito.runtime import VerifiedIdentity, VerifiedLogin
from daylily_auth_cognito.sessions import Subject
from fakes.hub_auth import HUB_AUTH_ENV, hub_config
from fastapi import FastAPI
from starlette.requests import Request


def _browser(*, stage: str = "test", ensure_user=None):
    with mock.patch("boto3.client"):
        return configure_browser(
            replace(hub_config(), stage=stage),
            session_secret=HUB_AUTH_ENV["SESSION_SECRET_KEY"],
            transaction_table=HUB_AUTH_ENV["MARVAIN_OAUTH_TRANSACTIONS_TABLE"],
            ensure_user=ensure_user if ensure_user is not None else mock.Mock(return_value="user-1"),
        )


def _request(auth, cookie: str | None = None, *, authorization: str | None = None) -> Request:
    app = FastAPI()
    app.state.marvain_browser = auth
    headers = []
    if cookie is not None:
        headers.append((b"cookie", f"{auth.browser.cookie}={cookie}".encode("ascii")))
    if authorization is not None:
        headers.append((b"authorization", authorization.encode("ascii")))
    return Request({"type": "http", "headers": headers, "app": app})


def _login(*, email="user@example.test", verified=True):
    cfg = hub_config()
    return VerifiedLogin(
        identity=VerifiedIdentity(
            issuer=cfg.cognito_issuer,
            subject="cognito-sub-1",
            client_id=cfg.cognito_user_pool_client_id,
            expires_at=4102444800,
            claims={"email": email, "email_verified": verified},
        ),
        access=None,
    )


def _cookie(auth):
    profile = auth.login.resolve(_login())
    return auth.browser.sessions.create(profile.subject, context=profile.context)


def test_resolves_valid_registered_session_principal() -> None:
    auth = _browser()
    assert resolve_browser_session_user(_request(auth, _cookie(auth))) == AuthenticatedUser(
        user_id="user-1", cognito_sub="cognito-sub-1", email="user@example.test"
    )


def test_missing_session_fails_even_when_bearer_header_is_present() -> None:
    ensure_user = mock.Mock()
    auth = _browser(ensure_user=ensure_user)
    with pytest.raises(InvalidCredentials):
        resolve_browser_session_user(_request(auth, authorization="Bearer must-not-be-read"))
    ensure_user.assert_not_called()


def test_malformed_session_state_is_rejected() -> None:
    auth = _browser()
    with pytest.raises(InvalidCredentials):
        resolve_browser_session_user(_request(auth, _cookie(auth) + "tampered"))


@pytest.mark.parametrize(
    ("email", "verified"),
    [(" user@example.test", True), ("user@other.test", True), ("user@example.test", False)],
)
def test_malformed_or_disallowed_identity_fields_are_rejected(email: str, verified: bool) -> None:
    ensure_user = mock.Mock()
    auth = _browser(ensure_user=ensure_user)
    with pytest.raises(AccessDenied):
        auth.login.resolve(_login(email=email, verified=verified))
    ensure_user.assert_not_called()


@pytest.mark.parametrize("token_key", ["access_token", "refreshToken", "nested-id-token"])
def test_token_like_context_keys_are_rejected_without_exposing_values(token_key: str) -> None:
    auth = _browser()
    profile = auth.login.resolve(_login())
    secret_value = "secret-value-that-must-not-appear"
    with pytest.raises(ValueError) as error:
        auth.browser.sessions.create(profile.subject, context={**profile.context, token_key: secret_value})
    assert secret_value not in str(error.value)


def test_principal_server_instance_mismatch_is_rejected() -> None:
    with pytest.raises(InvalidCredentials):
        resolve_browser_session_user(_request(_browser(stage="other"), _cookie(_browser())))


def test_session_with_wrong_issuer_is_rejected() -> None:
    auth = _browser()
    profile = auth.login.resolve(_login())
    with pytest.raises(AccessDenied):
        auth.browser.sessions.create(Subject("https://other.test", "cognito-sub-1"), context=profile.context)


def test_user_resolved_once_at_login_and_only_identity_persisted() -> None:
    ensure_user = mock.Mock(return_value="ensured-user-1")
    auth = _browser(ensure_user=ensure_user)
    request = _request(auth, _cookie(auth))
    first = resolve_browser_session_user(request)
    assert first.user_id == "ensured-user-1"
    assert resolve_browser_session_user(request) == first
    ensure_user.assert_called_once_with(cognito_sub="cognito-sub-1", email="user@example.test")
    assert auth.browser.current(request).context == {
        "user_id": "ensured-user-1", "email": "user@example.test", "email_verified": True
    }


def test_missing_user_id_fails_hard() -> None:
    auth = _browser()
    profile = auth.login.resolve(_login())
    with pytest.raises(AccessDenied):
        auth.browser.sessions.create(profile.subject, context={"email": "user@example.test", "email_verified": True})


def test_ensure_callback_failure_prevents_login() -> None:
    auth = _browser(ensure_user=mock.Mock(side_effect=RuntimeError("database unavailable")))
    with pytest.raises(Unavailable):
        auth.login.resolve(_login())
