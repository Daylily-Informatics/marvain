"""Local Hub browser auth settings, used with mocked AWS clients at import time."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

_templates = Path(__file__).resolve().parents[2] / "tapdb_templates"
_directory = TemporaryDirectory(prefix="marvain-unit-tapdb-")
_config = Path(_directory.name) / "tapdb-config.json"
_config.write_text(json.dumps({
    "meta": {
        "config_version": 4, "client_id": "marvain", "database_name": "test", "owner_repo_name": "marvain",
        "domain_registry_path": str(_templates / "domain_code_registry.json"),
        "prefix_ownership_registry_path": str(_templates / "prefix_ownership_registry.json"),
        "issuance_profile": {"version": 1, "mode": "canonical"},
    },
    "safety": {"safety_tier": "local", "destructive_operations": "blocked"},
    "target": {
        "engine_type": "local", "host": "localhost", "port": 5432, "ui_port": 8911,
        "user": "marvain_test", "database": "test", "domain_code": "V", "schema_name": "public",
        "allow_global_claims": True,
    },
}), encoding="utf-8")

HUB_AUTH_ENV = {
    "MARVAIN_TAPDB_CONFIG_SOURCE": "file",
    "MARVAIN_TAPDB_CONFIG_PATH": str(_config),
    "COGNITO_REGION": "us-west-2",
    "COGNITO_USER_POOL_ID": "us-west-2_test",
    "COGNITO_APP_CLIENT_ID": "client-123",
    "COGNITO_DOMAIN": "auth.example.test",
    "COGNITO_REDIRECT_URI": "https://testserver/auth/callback",
    "COGNITO_IDENTITY_PROVIDER": "Google",
    "AUTH_ALLOWED_EMAIL_DOMAINS": "example.test",
    "SESSION_SECRET_KEY": "local-unit-test-browser-session-signing-key",
    "MARVAIN_OAUTH_TRANSACTIONS_TABLE": "test-oauth-transactions",
    "LIVEKIT_AGENT_NAME": "test-responder",
}


def hub_config():
    import os
    from unittest.mock import patch

    from agent_hub.config import load_config

    with patch.dict(
        os.environ, HUB_AUTH_ENV, STAGE="test", DB_RESOURCE_ARN="test-resource", DB_SECRET_ARN="test-secret", DB_NAME="test"
    ):
        return load_config()
