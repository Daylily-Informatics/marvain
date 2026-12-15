"""Offline examples of separate recall questions and attributed source records."""

from types import SimpleNamespace
from unittest.mock import Mock

from agent_hub.auto_approve_policy import evaluate_auto_approve
from agent_hub.colleague import rank_scene_records
from agent_hub.semantic_lifecycle import SemanticRecallRecord


def _record(name: str, text: str, role: str, *, minute: int, track: str = "voice-a") -> SemanticRecallRecord:
    when = f"2031-01-01T00:{minute:02d}:00+00:00"
    frame = role == "observation"
    detail = {
        "role": role,
        "input_modality": "image" if frame else "voice",
        "description" if frame else "text": text,
        "session_id": "first-room",
        "participant_identity": track,
        "artifact_uri": "private locator",
    }
    return SemanticRecallRecord(
        memory=SimpleNamespace(semantic_id=name, properties={"content": text, "effective_at": when}),
        episode=SimpleNamespace(semantic_id=name + "-episode", properties={"occurred_at": when, "detail": detail}),
        evidence=(SimpleNamespace(
            semantic_id=name + "-evidence",
            properties={"event_type": "visual.observation" if frame else "transcript_chunk"},
        ),),
        superseded_by=(),
        is_superseded=False,
    )


def test_compound_recall_reserves_a_place_for_each_original_source() -> None:
    records = [
        _record("spoken", "The word is saffron.", "user", minute=1),
        _record("frame", "There are three extended fingers.", "observation", minute=2),
        _record("other-view", "A hand is visible.", "observation", minute=3),
        _record("prior-guess", "The word was safflower. Four fingers.", "assistant", minute=4),
        _record("question", "What was my word and how many fingers?", "user", minute=5),
    ]
    results = rank_scene_records(records, query="What was my word and how many fingers?", top_k=2)
    assert [row["semantic_id"] for row in results] == ["spoken", "frame"]
    assert [row["attribution"] for row in results] == ["unverified_speaker", "analyzed_frame"]
    assert results[1]["evidence_euids"] == ["frame-evidence"]
    assert "private locator" not in str(results)


def test_hand_without_a_count_is_only_evidence_of_a_hand() -> None:
    records = [
        _record("frame", "A hand is visible.", "observation", minute=1),
        _record("claim", "I held up six fingers.", "user", minute=2),
    ]
    results = rank_scene_records(records, query="finger count", top_k=1)
    assert results[0]["content"] == "A hand is visible."
    assert results[0]["role"] == "observation"
    assert rank_scene_records([], query="finger count", top_k=1) == []


def test_tracks_do_not_establish_names_and_duplicate_tiers_do_not_crowd_recall() -> None:
    a = _record("first", "I prefer tea", "user", minute=1)
    b = _record("second", "I prefer coffee", "user", minute=2, track="voice-b")
    results = rank_scene_records([a, b, b], query="prefer", top_k=2)
    assert [row["content"] for row in results] == ["I prefer coffee", "I prefer tea"]
    assert len({row["session_track"] for row in results}) == 2
    assert all(row["attribution"] == "unverified_speaker" for row in results)
    assert "voice-b" not in str(results)


def test_another_matching_policy_cannot_replace_the_original_dispatch_grant() -> None:
    db = Mock()
    db.query.return_value = [
        {"policy_id": "other-policy", "action_kind": "send_message", "required_scopes": [], "time_window": {}}
    ]
    result = evaluate_auto_approve(
        db,
        agent_id="agent",
        action_kind="send_message",
        action_required_scopes=["message:send"],
        required_policy_id="revoked-policy",
    )
    assert not result.matched
