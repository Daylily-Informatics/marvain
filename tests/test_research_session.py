"""Synthetic private session import cases. No browser, cloud or real identity required."""

from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from agent_hub import research_sources
from agent_hub.research import session
from agent_hub.research.authority import Denied


@pytest.fixture
def private_session(monkeypatch):
    grant = SimpleNamespace(
        agent_id=uuid4(), principal_euid="recipient", account_id=uuid4(), source_id=uuid4(),
        scope={"session_id": str(uuid4())}, provider="marvain", audiences=["private"],
        channels=["inbox"], full_channels=[], archive=True, export_version=None,
    )
    work = Mock(agent_id=str(grant.agent_id), principal=grant.principal_euid)
    work.scene_for_session.return_value = ("scene", "session")
    view = Mock()
    view.linked_objects.return_value = [SimpleNamespace(semantic_id=work.principal)]
    work.store.read_view.return_value = nullcontext(view)
    account = SimpleNamespace(
        status="active", agent_id=work.agent_id, config={"public_base_url": "https://hub.example.test/stage"}
    )
    monkeypatch.setattr(session, "require_collect", Mock(return_value=grant))
    monkeypatch.setattr(session, "get_integration_account", Mock(return_value=account))
    lifecycle = Mock()
    monkeypatch.setattr(session, "MarvainSemanticLifecycle", Mock(return_value=lifecycle))
    return work, grant, lifecycle, view


def test_native_selector_requires_dedicated_export():
    scope = {"session_id": str(uuid4())}
    research_sources.validate_scope("marvain", scope)
    research_sources.validate_scope("marvain", {"collection_id": "curated"})
    with pytest.raises(research_sources.SourceError, match="session_requires_private_export"):
        research_sources.fetch_page(provider="marvain", scope=scope, credentials={}, cursor=None)
    with pytest.raises(research_sources.SourceError):
        research_sources.validate_scope("dot", scope)
    with pytest.raises(research_sources.SourceError):
        research_sources.validate_scope("marvain", {"session_id": "everything"})


def test_missing_check_prevents_private_export(private_session):
    work, grant, lifecycle, _ = private_session
    challenge = Mock(side_effect=HTTPException(428))
    with pytest.raises(HTTPException) as denied:
        session.import_session(work, str(grant.source_id), check_identity=challenge)
    assert denied.value.status_code == 428
    challenge.assert_called_once_with(grant.scope["session_id"])
    lifecycle.prepare_scoped_export.assert_not_called()
    work.save_item.assert_not_called()


def test_session_import_preserves_attribution_without_raw_artifacts(private_session):
    work, grant, lifecycle, _ = private_session
    when = "2030-05-01T08:00:00Z"
    record = SimpleNamespace(
        memory=SimpleNamespace(semantic_id="original", properties={
            "content": "Two fingers visible", "tier": "episodic", "recorded_at": when,
        }),
        episode=SimpleNamespace(properties={
            "occurred_at": when, "detail": {"description": "Two fingers visible", "artifact_uri": "private-media"},
        }),
        evidence=[SimpleNamespace(properties={"event_type": "visual.observation"})],
    )
    lifecycle.prepare_scoped_export.return_value.records = (record,)
    receipt = session.import_session(work, str(grant.source_id), check_identity=Mock())
    assert receipt["returned"] == 1
    work.scene_for_session.assert_called_once_with(session_id=grant.scope["session_id"], agent_id=work.agent_id)
    args = lifecycle.prepare_scoped_export.call_args.kwargs
    assert args["authenticated_principal_id"] == work.principal
    assert not args["historical"]
    item = work.save_item.call_args.args[2]
    assert work.save_item.call_args.kwargs["memory_id"] == record.memory.semantic_id == item.source_id
    assert "Analyzed frame" in item.title
    assert item.uri == "https://hub.example.test/stage/sessions#session=" + grant.scope["session_id"]
    assert "private-media" not in repr(item)


def test_reader_cannot_import_another_owners_private_session(private_session):
    work, grant, lifecycle, view = private_session
    view.linked_objects.return_value = [SimpleNamespace(semantic_id="another-owner")]
    with pytest.raises(Denied):
        session.import_session(work, str(grant.source_id), check_identity=Mock())
    lifecycle.prepare_scoped_export.assert_not_called()
    work.save_item.assert_not_called()


@pytest.mark.parametrize("field,value", [
    ("channels", ["inbox", "email"]), ("full_channels", ["email"]), ("audiences", ["private", "team"]),
    ("principal_euid", "another-owner"), ("archive", False), ("export_version", "snapshot"),
])
def test_native_session_grant_cannot_expand_disclosure(private_session, field, value):
    work, grant, lifecycle, _ = private_session
    setattr(grant, field, value)
    with pytest.raises(Denied):
        session.import_session(work, str(grant.source_id), check_identity=Mock())
    lifecycle.prepare_scoped_export.assert_not_called()
    work.save_item.assert_not_called()
