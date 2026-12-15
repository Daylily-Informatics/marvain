"""Offline examples of grants, coverage, revisions and private answers. No provider access."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, patch
from uuid import uuid4

import pytest

from agent_hub.research import initiative
from agent_hub.research.archive import _passages
from agent_hub.research.authority import Conflict, Denied, Grant, eligible, identity
from agent_hub.research.reasoning import analyze, extractive, render
from agent_hub.research.service import Question, Research, select_sources
from agent_hub.research_sources import Page, SourceItem


@pytest.fixture
def grant(monkeypatch):
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    return Grant(
        source_id=uuid4(), agent_id=uuid4(), principal_euid="recipient", account_id=uuid4(),
        external_account_id="workspace", credentials_secret_arn="secret", scope={"channel_id": "selected"},
        region="us-east-1", status="active", provider="slack", expires_at=None,
        read=True, archive=True, reuse=True, after_disconnect=True, combine=True,
        audiences=["private"], channels=["inbox", "email"], full_channels=[], sensitive=True,
        existence_sensitive=False, processor="local", purpose="research",
    )


def question(**updates):
    return Question.model_validate({"operation_id": uuid4(), "question": "What was the color and count?",
                                    "audience": "private", "mode": "excerpts", "save": False, **updates})


def sample():
    return SourceItem(source_id="item", revision="edition", title="Report", text="The color was ochre.",
                      content=b"original", media_type="text/plain", uri="https://example.org/item",
                      observed_at="2026-06-15T12:00:00Z")


def work(g):
    return Research(Mock(), Mock(), Mock(), "archive", str(g.agent_id), g.principal_euid)


def test_disconnected_copy_does_not_inherit_acquisition_or_reuse(grant):
    offline = grant.model_copy(update={"status": "disconnected", "read": False})
    assert offline.source_key == grant.source_key
    assert not offline.available(collect=True)
    assert offline.available(collect=False)
    assert not offline.available(collect=False, audience="team")
    for restriction in ({"reuse": False}, {"after_disconnect": False}, {"archive": False},
                        {"status": "revoked"}, {"expires_at": datetime.now(UTC) - timedelta(days=1)}):
        assert not offline.model_copy(update=restriction).available(collect=False)


def test_one_login_does_not_import_another_grant(grant):
    archive = work(grant)
    archive.db.query.side_effect = AssertionError("No retrieval outside the selected identity")
    bindings = {"research_sources": [grant.model_dump(mode="json")]}
    with patch("agent_hub.research.authority.load_bindings", return_value=bindings):
        assert eligible(archive.db, archive.agent_id, "another-principal", "private") == {}
        assert eligible(archive.db, str(uuid4()), archive.principal, "private") == {}


def test_combination_and_model_authority_are_separate(grant):
    other = grant.model_copy(update={"source_id": uuid4(), "combine": False, "processor": "openai"})
    sources = {g.source_key: g for g in [grant, other]}
    assert set(select_sources(sources, question())) == {grant.source_key}
    with pytest.raises(Denied):
        select_sources(sources, question(source_ids=[grant.source_id, other.source_id]))
    with pytest.raises(Denied):
        select_sources(sources, question(mode="synthesis", source_ids=[grant.source_id]))
    with pytest.raises(Denied):
        select_sources(sources, question(audience="team", save=True))


def test_transient_read_stays_out_of_archives_and_inbox(grant):
    archive = work(grant)
    one = grant.model_copy(update={"archive": False})
    archive.fetch = Mock(return_value=Page([sample()], "more", ["attachment_gap"]))
    with patch("agent_hub.research.archive.require_collect", return_value=one):
        result = archive.transient(str(one.source_id), "color")
        with pytest.raises(Denied):
            archive.sync(str(one.source_id), "history", None)
    assert result["more"] and not result["retained"]
    assert result["matches"][0]["revision"] == "edition"
    assert not archive.db.mock_calls and not archive.s3.mock_calls and not archive.store.mock_calls


def test_failed_archive_does_not_advance_provider(grant):
    archive = work(grant)
    archive.positions = Mock(return_value={})
    archive.fetch = Mock(return_value=Page([sample()], "next", []))
    archive.grant_record = Mock(return_value="grant")
    archive.save_item = Mock(side_effect=OSError("offline"))
    with patch("agent_hub.research.archive.require_collect", return_value=grant), pytest.raises(OSError):
        archive.sync(str(grant.source_id), "history", None)
    archive.db.begin.assert_not_called()


def test_stale_position_cannot_refetch_or_skip_history(grant):
    archive = work(grant)
    archive.positions = Mock(return_value={"history": {"position": str(uuid4())}})
    archive.fetch = Mock()
    with patch("agent_hub.research.archive.require_collect", return_value=grant), pytest.raises(Conflict):
        archive.sync(str(grant.source_id), "history", None)
    archive.fetch.assert_not_called()


def test_search_preserves_trailing_passages_and_collapses_repeated_quotes():
    text = "A meeting has a date. " * 250 + "No agreed deadline."
    assert "".join(_passages("", text)) == text
    assert list(_passages("Meeting", "No deadline.")) == ["Meeting\nNo deadline."]
    evidence = [{"provider": provider, "title": "Decision", "excerpt": "No agreed deadline.",
                 "revision": "rev", "observed_at": "2026-01-01", "status": "disconnected",
                 "uri": "https://example.org/record"} for provider in ("drive", "gmail")]
    claims = extractive(evidence)
    assert len(claims) == 1 and claims[0].citations == [1, 2]
    assert "1. Reported" in render(claims, evidence)


def test_reject_reference_to_an_unavailable_source():
    with patch("agent_hub.research.reasoning.call_responses", return_value={
        "output_text": '{"claims":[{"kind":"reported","statement":"Unseen text","citations":[2]}]}'
    }), pytest.raises(ValueError):
        analyze(question="Why?", evidence=[], audience="private", model="fixture", secret_arn="fixture")


def test_withdrawal_before_replay_blocks_pending_content(grant):
    archive = work(grant)
    archive._find = Mock(return_value={"request_key": "other-request", "semantic_id": None})
    with pytest.raises(Conflict):
        archive.answer(question(save=True), None)
    with patch("agent_hub.research.service.eligible", return_value={}), pytest.raises(Denied):
        archive._resume("brief", {"partitions": [grant.source_key], "archive_version": "copy"})
    archive.s3.get_object.assert_not_called()


def test_stopped_follow_up_never_reads_a_private_question(grant):
    archive = work(grant)
    archive.db.query.return_value = []
    page = {"changed_revisions": [identity(archive.agent_id, "change")]}
    assert initiative.reconsider(archive, str(grant.source_id), page, None) == "inactive"
    archive.s3.get_object.assert_not_called()


def test_change_notification_requires_an_active_topic_and_both_current_sources(grant):
    archive = work(grant)
    second = grant.model_copy(update={"source_id": uuid4()})
    row = {"operation_id": str(uuid4()), "request_key": str(uuid4()), "archive_version": "assignment",
           "stopped_at": None, "selected": [grant.source_key, second.source_key],
           "expires_at": (datetime.now(UTC) - timedelta(days=1)).isoformat()}
    page = {"changed_revisions": [str(uuid4())]}
    archive.db.query.return_value = [row]
    archive.read = Mock(return_value={"source_ids": [grant.source_id, second.source_id],
                                      "question": "What changed?", "mode": "excerpts"})
    archive.answer = Mock(return_value={"brief_id": str(uuid4())})
    source = str(grant.source_id)
    assert initiative.reconsider(archive, source, page, None) == "inactive"
    row["expires_at"] = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    available = {grant.source_key: grant, second.source_key: second.model_copy(update={"status": "disconnected"})}
    with patch("agent_hub.research.initiative.eligible", return_value=available):
        assert initiative.reconsider(archive, source, page, None) == "unavailable"
        available[second.source_key] = second
        assert initiative.reconsider(archive, str(uuid4()), page, None) == "unrelated"
        assert initiative.reconsider(archive, source, {"changed_revisions": []}, None) == "unchanged"
        archive.read.assert_not_called()
        assert initiative.reconsider(archive, source, page, None) == "prepared"
    query = archive.answer.call_args.args[0]
    assert query.save and query.audience == "private" and query.mode == "excerpts"
    assert archive.answer.call_args.kwargs["changed"] == set(page["changed_revisions"])


def test_replayed_save_reopens_current_permissions_without_regenerating(grant):
    archive = work(grant)
    command = question(save=True)
    key = identity(archive.agent_id, archive.principal, command.model_dump(mode="json"))
    archive._find = Mock(return_value={"request_key": key, "semantic_id": "stored"})
    archive.open = Mock(return_value={"brief_id": str(uuid4()), "returned": 1, "body": "Corrected"})
    assert archive.answer(command, None)["body"] == "Corrected"
    archive.open.side_effect = Denied()
    with pytest.raises(Denied):
        archive.answer(command, None)
    archive.s3.put_object.assert_not_called()


def test_private_word_and_unknown_count_are_not_fused(grant):
    archive = work(grant)
    archive.coverage = Mock(return_value={"lanes": {"history": {"at_end": False}}})
    archive._evidence = Mock(return_value=[{
        "source_key": grant.source_key, "semantic_id": "example", "title": "A statement",
        "provider": grant.provider, "revision": "one", "observed_at": sample().observed_at,
        "uri": sample().uri, "status": grant.status, "excerpt": sample().text,
    }])
    archive.db.query.return_value = [{"semantic_id": "example"}]
    with patch("agent_hub.research.service.eligible", return_value={grant.source_key: grant}):
        answer = archive.answer(question(), None)
    assert answer["returned"] == 1
    assert "ochre" in answer["body"] and "fingers" not in answer["body"]
    assert "Coverage is incomplete" in answer["body"]
    assert not answer["coverage"][0]["lanes"]["history"]["at_end"]
    archive.s3.put_object.assert_not_called()
