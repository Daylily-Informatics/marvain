"""Cognito verification shared by Hub login, API and WebSocket authentication."""

from __future__ import annotations

from daylily_auth_cognito.runtime import CognitoVerifier

from agent_hub.config import HubConfig


def token_verifier(cfg: HubConfig) -> CognitoVerifier:
    """The auth runtime shares issuer keys across all verifiers in a worker."""
    if not (cfg.cognito_region and cfg.cognito_user_pool_id and cfg.cognito_user_pool_client_id):
        raise RuntimeError("COGNITO_REGION, COGNITO_USER_POOL_ID and COGNITO_APP_CLIENT_ID are required")
    return CognitoVerifier(
        region=cfg.cognito_region,
        user_pool_id=cfg.cognito_user_pool_id,
        client_id=cfg.cognito_user_pool_client_id,
    )
