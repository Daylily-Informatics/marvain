from __future__ import annotations

from unittest import mock

import pytest
from agent_hub.cognito import token_verifier
from daylily_auth_cognito.errors import InvalidCredentials
from fakes.hub_auth import hub_config
from jose import jwt


def _decode_id_token(*, audience: str):
    cfg = hub_config()
    verifier = token_verifier(cfg)
    claims = {
        "iss": cfg.cognito_issuer,
        "sub": "sub-1",
        "aud": audience,
        "token_use": "id",
        "exp": 4102444800,
    }
    with (
        mock.patch.object(verifier.keys, "get_key", return_value={"kty": "RSA", "kid": "kid-1"}),
        mock.patch.object(jwt, "get_unverified_header", return_value={"kid": "kid-1", "alg": "RS256"}),
        mock.patch.object(jwt, "decode", return_value=claims) as decode,
    ):
        identity = verifier.verify_id("id-token", access_token="access-token")
    return identity, decode.call_args.kwargs


def test_id_token_verification_binds_issuer_audience_and_access_token() -> None:
    _, captured = _decode_id_token(audience="client-123")
    assert captured["issuer"] == "https://cognito-idp.us-west-2.amazonaws.com/us-west-2_test"
    assert captured["audience"] == "client-123"
    assert captured["access_token"] == "access-token"
    assert captured["options"]["verify_aud"] is True


def test_validate_id_token_accepts_cognito_id_token_aud_claim() -> None:
    identity, _ = _decode_id_token(audience="client-123")
    assert identity.subject == "sub-1"


def test_validate_id_token_rejects_wrong_audience() -> None:
    with pytest.raises(InvalidCredentials):
        _decode_id_token(audience="other-client")
