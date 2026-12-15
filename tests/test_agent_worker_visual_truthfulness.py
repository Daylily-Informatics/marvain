from __future__ import annotations

import importlib.util
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_agent_worker_module():
    shared = REPO_ROOT / "layers" / "shared" / "python"
    if str(shared) not in sys.path:
        sys.path.insert(0, str(shared))

    worker_py = REPO_ROOT / "apps" / "agent_worker" / "worker.py"
    os.environ.setdefault("AGENT_DISCONNECT_DELAY_SECONDS", "0")
    os.environ.setdefault("MARVAIN_AGENT_PERSONA_INSTRUCTIONS", "Test persona instructions.")
    spec = importlib.util.spec_from_file_location("agent_worker_for_visual_truthfulness_tests", worker_py)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    with mock.patch.dict(os.environ, {"LIVEKIT_AGENT_NAME": "forge"}):
        spec.loader.exec_module(mod)
    return mod


def test_visual_guard_is_always_added_to_agent_instructions() -> None:
    worker = _load_agent_worker_module()
    captured: dict[str, str] = {}

    with mock.patch.object(
        worker.Agent, "__init__", lambda self, *, instructions: captured.setdefault("text", instructions)
    ):
        worker.ForgeAssistant(
            persona=worker.PersonaConfig(
                persona_id=None,
                name="Test",
                instructions="Base persona.",
                source="test",
            ),
            scene_euid="test-scene",
            session_euid="test-session",
            camera_observer=mock.AsyncMock(return_value={"ok": False, "error": "camera_is_off"}),
            face_recognizer=mock.AsyncMock(return_value={"ok": False, "error": "camera_is_off"}),
            dog_recognizer=mock.AsyncMock(return_value={"ok": False, "error": "camera_is_off"}),
            moment_handler=mock.AsyncMock(),
        )

    assert "Vision / Sensor Truthfulness" in captured["text"]
    assert "call observe_camera" in captured["text"]
    assert "Current Session Visual Observations" in captured["text"]


def test_context_block_omits_artifact_only_visual_events_without_observation_text() -> None:
    worker = _load_agent_worker_module()

    context = worker._build_context_block(
        [
            {
                "type": "face.snapshot",
                "session_id": "session-1",
                "payload": {
                    "artifact_bucket": "bucket",
                    "artifact_key": "recognition/frame.jpg",
                    "content_type": "image/jpeg",
                },
            }
        ],
        [],
        current_session_id="session-1",
    )

    assert "Current Session Visual Observations" not in context
    assert "frame.jpg" not in context


def test_worker_does_not_promote_artifact_only_visual_message_to_observation() -> None:
    worker_text = (REPO_ROOT / "apps" / "agent_worker" / "worker.py").read_text(encoding="utf-8")

    assert "visual.artifact_reference" in worker_text
    assert "artifact reference only; no visual observation text" in worker_text
    assert '"type": "visual_observation_ack"' in worker_text
    assert '"ok": False' in worker_text
    assert '"error": "camera_enabled_but_visual_analysis_unavailable"' in worker_text
    assert "A visual observation artifact was captured, but no description was available." not in worker_text


def test_visual_artifact_description_requires_openai_key() -> None:
    worker = _load_agent_worker_module()

    with mock.patch.dict(os.environ, {"OPENAI_API_KEY": ""}, clear=False):
        assert worker._describe_visual_artifact(
            "s3://bucket/current-frame.jpg", agent_id="agent", session_id="session", question=None
        ) is None


def test_visual_analysis_sends_only_the_requested_question_for_the_bound_session() -> None:
    worker = _load_agent_worker_module()
    storage = mock.Mock()
    storage.get_object.return_value = {"Body": mock.Mock(read=lambda _: b"mock image"), "ContentType": "image/jpeg"}
    result = mock.Mock(ok=True)
    result.json.return_value = {"output": [{"content": [{"type": "output_text", "text": "Two fingers."}]}]}
    question = "How many fingers are extended?"
    with (
        mock.patch.dict(os.environ, {"OPENAI_API_KEY": "offline", "OPENAI_VISION_MODEL": "test",
                                     "ARTIFACT_BUCKET": "bucket"}),
        mock.patch("boto3.client", return_value=storage),
        mock.patch.object(worker.requests, "post", return_value=result) as post,
    ):
        uri = "s3://bucket/visual/agent_id=agent/session_id=active/frame.jpg"
        assert worker._describe_visual_artifact(
            uri, agent_id="agent", session_id="other", question=question
        ) is None
        storage.get_object.assert_not_called()
        assert worker._describe_visual_artifact(
            uri, agent_id="agent", session_id="active", question=question
        ) == "Two fingers."
        assert question in post.call_args.kwargs["json"]["input"][1]["content"][0]["text"]


def test_openai_response_text_extractor_handles_output_content() -> None:
    worker = _load_agent_worker_module()

    text = worker._extract_openai_response_text(
        {
            "output": [
                {
                    "content": [
                        {"type": "output_text", "text": "A desk and monitor are visible."},
                        {"type": "refusal", "refusal": "ignored"},
                    ]
                }
            ]
        }
    )

    assert text == "A desk and monitor are visible."


def test_context_block_includes_current_session_visual_observation_text() -> None:
    worker = _load_agent_worker_module()
    captured_at = datetime.now(timezone.utc).isoformat()

    context = worker._build_context_block(
        [
            {
                "type": "visual.observation",
                "session_id": "session-1",
                "event_id": "camera-frame",
                "payload": {
                    "description": "A user is standing by the kitchen counter.",
                    "artifact_key": "recognition/frame.jpg",
                    "captured_at": captured_at,
                },
            }
        ],
        [],
        current_session_id="session-1",
    )

    assert "## Current Session Visual Observations" in context
    assert "A user is standing by the kitchen counter." in context


def test_context_block_ignores_visual_observation_from_prior_session() -> None:
    worker = _load_agent_worker_module()

    context = worker._build_context_block(
        [
            {
                "type": "visual.observation",
                "session_id": "old-session",
                "payload": {"description": "A laptop screen shows a chart."},
            }
        ],
        [],
        current_session_id="session-1",
    )

    assert "Current Session Visual Observations" not in context
    assert "laptop screen" not in context


def test_context_block_ignores_expired_visual_observation() -> None:
    worker = _load_agent_worker_module()
    now = datetime(2026, 7, 10, 12, 0, tzinfo=timezone.utc)

    context = worker._build_current_visual_observation_block(
        [
            {
                "type": "visual.observation",
                "session_id": "session-1",
                "payload": {
                    "description": "A stale frame shows a laptop.",
                    "captured_at": (now - timedelta(seconds=30)).isoformat(),
                },
            }
        ],
        current_session_id="session-1",
        now=now,
    )

    assert context == ""


def test_context_block_stops_at_latest_camera_invalidation() -> None:
    worker = _load_agent_worker_module()
    now = datetime(2026, 7, 10, 12, 0, tzinfo=timezone.utc)

    context = worker._build_current_visual_observation_block(
        [
            {
                "type": "visual.observation_invalidated",
                "payload": {"session_id": "session-1", "reason": "camera_off"},
            },
            {
                "type": "visual.observation",
                "payload": {
                    "session_id": "session-1",
                    "description": "A frame captured before camera-off.",
                    "captured_at": (now - timedelta(seconds=1)).isoformat(),
                },
            },
        ],
        current_session_id="session-1",
        now=now,
    )

    assert context == ""
