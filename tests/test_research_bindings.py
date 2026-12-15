"""Offline operator examples. No SDK clients contact a service."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from click import ClickException

from agent_hub.research.authority import Grant
from marvain_cli.research_bindings import Phase, _apply_one, _binding_arn, _operate, _read_grant, _require_account

SECRET = "arn:aws:secretsmanager:us-east-1:000000000000:secret:fixture/v4-bindings-abcdef"


def _context():
    env = {
        "stack_name": "fixture",
        "aws_profile": "fixture",
        "aws_region": "us-east-1",
        "sam": {"parameter_overrides": {"MarvainV4BindingsSecretArn": SECRET}},
    }
    return SimpleNamespace(env=SimpleNamespace(**env, raw=env))


def _grant():
    return Grant(
        agent_id=uuid4(),
        source_id=uuid4(),
        principal_euid="recipient",
        provider="github",
        account_id=uuid4(),
        external_account_id="account",
        credentials_secret_arn=SECRET.rsplit("/", 1)[0] + "/integrations/account-abcdef",
        scope={"repository": "example/project"},
        region="us-east-1",
        status="active",
        expires_at=None,
        read=True,
        archive=True,
        reuse=True,
        after_disconnect=True,
        combine=False,
        audiences=["private"],
        channels=["inbox"],
        full_channels=[],
        sensitive=True,
        existence_sensitive=True,
        processor="local",
        purpose="research",
    )


def _key(grant):
    return (str(grant.agent_id), grant.principal_euid, str(grant.source_id))


def _hub(grant):
    hub = Mock()
    hub.request.side_effect = [
        {"memberships": [{"user_id": "member"}]},
        {
            "integration_account": {
                "integration_account_id": str(grant.account_id),
                "agent_id": str(grant.agent_id),
                "provider": grant.provider,
                "status": "active",
                "external_account_id": grant.external_account_id,
                "credentials_secret_arn": grant.credentials_secret_arn,
            }
        },
    ]
    return hub


def test_bind_updates_one_selected_secret_with_conditional_promotion(tmp_path, monkeypatch):
    grant = _grant()
    input_file = tmp_path / "grant.json"
    input_file.write_text(grant.model_dump_json())
    unrelated = _grant().model_dump(mode="json")
    bindings = {
        "research_sources": [unrelated],
        "humans": [{"user_id": "member", "subject": "fixture", "principal_euid": "recipient"}],
        "routes": [{"keep": True}],
    }
    client = Mock()
    client.get_secret_value.return_value = {"VersionId": "before", "SecretString": json.dumps(bindings)}
    client.put_secret_value.return_value = {"VersionId": "candidate"}
    session = Mock()
    session.client.return_value = client
    monkeypatch.setattr("marvain_cli.research_bindings.boto3.Session", Mock(return_value=session))
    monkeypatch.setattr("marvain_cli.research.ResearchHub.selected", Mock(return_value=_hub(grant)))
    result = _operate(_context(), phase=Phase.bind, key=_key(grant), grant_file=input_file)
    assert result["bindings_secret_version"] == "candidate"
    assert grant.credentials_secret_arn not in json.dumps(result)
    assert "example/project" not in json.dumps(result)
    written = json.loads(client.put_secret_value.call_args.kwargs["SecretString"])
    assert written["routes"] == bindings["routes"]
    assert written["research_sources"] == [unrelated, grant.model_dump(mode="json")]
    client.update_secret_version_stage.assert_called_once_with(
        SecretId=SECRET, VersionStage="AWSCURRENT", RemoveFromVersionId="before", MoveToVersionId="candidate"
    )


def test_same_grant_replay_conflict_and_explicit_amend():
    grant = _grant()
    bindings = {"research_sources": [grant.model_dump(mode="json")]}
    _, changed = _apply_one(bindings, phase=Phase.bind, key=_key(grant), proposed=grant)
    assert not changed
    amendment = grant.model_copy(update={"audiences": ["private", "team"]})
    with pytest.raises(ClickException, match="already bound"):
        _apply_one(bindings, phase=Phase.bind, key=_key(grant), proposed=amendment)
    _, changed = _apply_one(bindings, phase=Phase.amend, key=_key(grant), proposed=amendment)
    assert changed
    assert bindings["research_sources"][0]["audiences"] == ["private", "team"]


def test_disconnect_and_revoke_leave_the_authority_history_intact():
    grant = _grant()
    bindings = {"research_sources": [grant.model_dump(mode="json")]}
    paused, changed = _apply_one(bindings, phase=Phase.disconnect, key=_key(grant), proposed=None)
    assert changed and not paused.read and paused.reuse and paused.after_disconnect
    assert paused.source_key == grant.source_key
    revoked, changed = _apply_one(bindings, phase=Phase.revoke, key=_key(grant), proposed=None)
    assert changed and not revoked.read and not revoked.reuse
    assert revoked.source_key == grant.source_key and revoked.status == "revoked"
    with pytest.raises(ClickException, match="after revocation"):
        _apply_one(bindings, phase=Phase.amend, key=_key(grant), proposed=grant)


def test_mismatched_profile_and_cross_account_reference_fail_closed():
    ctx = _context()
    ctx.env.aws_profile = "other"
    with pytest.raises(ClickException, match="matching"):
        _binding_arn(ctx)
    grant = _grant()
    human = {"user_id": "member", "subject": "fixture", "principal_euid": "recipient"}
    wrong = grant.model_copy(update={"external_account_id": "another-account"})
    with pytest.raises(ClickException, match="active account"):
        _require_account(_hub(grant), {"humans": [human]}, wrong, SECRET)


def test_invalid_grant_never_echoes_the_input(tmp_path):
    path = tmp_path / "input.json"
    grant = _grant()
    path.write_text(json.dumps({**grant.model_dump(mode="json"), "unexpected": "private input"}))
    with pytest.raises(ClickException) as exc:
        _read_grant(path, region=grant.region, key=_key(grant))
    assert "private input" not in str(exc.value)
