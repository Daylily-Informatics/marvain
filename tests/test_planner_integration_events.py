from __future__ import annotations

import importlib.util
import json
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

AGENT_ID = "11111111-1111-1111-1111-111111111111"
SPACE_ID = "22222222-2222-2222-2222-222222222222"
EVENT_ID = "44444444-4444-4444-4444-444444444444"
INTEGRATION_MESSAGE_ID = "33333333-3333-3333-3333-333333333333"
ACCOUNT_ID = "55555555-5555-5555-5555-555555555555"


def _load_planner_handler_module():
    repo_root = Path(__file__).resolve().parents[1]
    shared = repo_root / "layers" / "shared" / "python"
    if str(shared) not in sys.path:
        sys.path.insert(0, str(shared))

    planner_dir = repo_root / "functions" / "planner"
    os.environ.setdefault("AWS_DEFAULT_REGION", "us-west-2")
    os.environ.setdefault("DB_RESOURCE_ARN", "arn:aws:rds:us-west-2:123:cluster:dummy")
    os.environ.setdefault("DB_SECRET_ARN", "arn:aws:secretsmanager:us-west-2:123:secret:dummy")
    os.environ.setdefault("DB_NAME", "dummy")
    os.environ.setdefault("STAGE", "test")

    package_name = "planner_handler_for_tests"
    for mod_name in [package_name, f"{package_name}.validation", f"{package_name}.handler"]:
        sys.modules.pop(mod_name, None)

    package_mod = types.ModuleType(package_name)
    package_mod.__path__ = [str(planner_dir)]
    sys.modules[package_name] = package_mod

    validation_py = planner_dir / "validation.py"
    validation_spec = importlib.util.spec_from_file_location(f"{package_name}.validation", validation_py)
    assert validation_spec and validation_spec.loader
    validation_mod = importlib.util.module_from_spec(validation_spec)
    sys.modules[validation_spec.name] = validation_mod
    validation_spec.loader.exec_module(validation_mod)

    handler_py = planner_dir / "handler.py"
    handler_spec = importlib.util.spec_from_file_location(f"{package_name}.handler", handler_py)
    assert handler_spec and handler_spec.loader
    handler_mod = importlib.util.module_from_spec(handler_spec)
    sys.modules[handler_spec.name] = handler_mod
    with mock.patch("boto3.client", return_value=mock.Mock()):
        handler_spec.loader.exec_module(handler_mod)
    return handler_mod


class TestPlannerIntegrationEvents(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_planner_handler_module()
        from agent_hub.integrations.models import IntegrationMessageRecord

        cls.IntegrationMessageRecord = IntegrationMessageRecord
        cls._orig_cfg = cls.mod._cfg
        cls._orig_db = cls.mod._db
        cls._orig_sqs = cls.mod._sqs
        cls._orig_processed = cls.mod._PROCESSED_EVENTS
        cls._orig_is_already_processed = cls.mod._is_already_processed
        cls._orig_load_event = cls.mod._load_event
        cls._orig_get_integration_account = cls.mod.get_integration_account
        cls._orig_get_integration_message = cls.mod.get_integration_message
        cls._orig_call_responses = cls.mod.call_responses
        cls._orig_extract_output_text = cls.mod.extract_output_text
        cls._orig_create_action = cls.mod.create_action
        cls._orig_mark_processed = cls.mod._mark_processed
        cls._orig_broadcast_event = cls.mod.broadcast_event
        cls._orig_append_audit_entry = cls.mod.append_audit_entry
        cls._orig_is_agent_disabled = cls.mod.is_agent_disabled
        cls._orig_is_privacy_mode = cls.mod.is_privacy_mode

    def setUp(self) -> None:
        self.mod._cfg = types.SimpleNamespace(
            openai_secret_arn="arn:aws:secretsmanager:us-east-1:123:secret:openai",
            planner_model="gpt-test",
            audit_bucket=None,
            action_queue_url=None,
        )
        self.mod._db = mock.Mock()
        self.mod._sqs = mock.Mock()
        self.mod._PROCESSED_EVENTS = set()
        self.mod._is_already_processed = mock.Mock(return_value=False)
        self.mod._load_event = mock.Mock(
            return_value={
                "event_id": EVENT_ID,
                "agent_id": AGENT_ID,
                "space_id": SPACE_ID,
                "person_id": None,
                "type": "integration.event.received",
                "payload": {"provider": "slack", "integration_account_id": ACCOUNT_ID,
                            "integration_message_id": INTEGRATION_MESSAGE_ID},
            }
        )
        self.mod.get_integration_account = mock.Mock(
            return_value=types.SimpleNamespace(agent_id=AGENT_ID, provider="slack", status="active")
        )
        self.mod.broadcast_event = mock.Mock()
        self.mod.append_audit_entry = mock.Mock()
        self.mod.is_agent_disabled = mock.Mock(return_value=False)
        self.mod.is_privacy_mode = mock.Mock(return_value=False)
        self.mod._mark_processed = mock.Mock()

    def tearDown(self) -> None:
        self.mod._cfg = self.__class__._orig_cfg
        self.mod._db = self.__class__._orig_db
        self.mod._sqs = self.__class__._orig_sqs
        self.mod._PROCESSED_EVENTS = self.__class__._orig_processed
        self.mod._is_already_processed = self.__class__._orig_is_already_processed
        self.mod._load_event = self.__class__._orig_load_event
        self.mod.get_integration_account = self.__class__._orig_get_integration_account
        self.mod.get_integration_message = self.__class__._orig_get_integration_message
        self.mod.call_responses = self.__class__._orig_call_responses
        self.mod.extract_output_text = self.__class__._orig_extract_output_text
        self.mod.create_action = self.__class__._orig_create_action
        self.mod._mark_processed = self.__class__._orig_mark_processed
        self.mod.broadcast_event = self.__class__._orig_broadcast_event
        self.mod.append_audit_entry = self.__class__._orig_append_audit_entry
        self.mod.is_agent_disabled = self.__class__._orig_is_agent_disabled
        self.mod.is_privacy_mode = self.__class__._orig_is_privacy_mode

    def _integration_message(self, *, external_thread_id: str | None = "1712345678.000100") -> object:
        return self.IntegrationMessageRecord(
            integration_message_id=INTEGRATION_MESSAGE_ID,
            integration_account_id=ACCOUNT_ID,
            agent_id=AGENT_ID,
            space_id=SPACE_ID,
            event_id=EVENT_ID,
            provider="slack",
            direction="inbound",
            channel_type="dm",
            object_type="message",
            external_thread_id=external_thread_id,
            external_message_id="1712345678.000100",
            dedupe_key="slack:T111:Ev111",
            sender={"team_id": "T111", "user_id": "U111"},
            recipients=[{"channel_id": "D111"}],
            subject=None,
            body_text="hello from slack",
            body_html=None,
            payload={"raw": True},
            status="received",
            created_at="2026-04-13T00:00:00+00:00",
            updated_at="2026-04-13T00:00:00+00:00",
        )

    def test_integration_event_passes_message_text_and_metadata_to_planner(self) -> None:
        self.mod.get_integration_message = mock.Mock(return_value=self._integration_message())
        self.mod.call_responses = mock.Mock(return_value={"ok": True})
        self.mod.extract_output_text = mock.Mock(return_value='{"episodic":[],"semantic":[],"actions":[]}')
        self.mod.create_action = mock.Mock()

        result = self.mod.handler(
            {
                "Records": [
                    {
                        "body": json.dumps(
                            {
                                "event_id": EVENT_ID,
                                "event_type": "integration.event.received",
                                "agent_id": AGENT_ID,
                                "space_id": SPACE_ID,
                                "integration_message_id": INTEGRATION_MESSAGE_ID,
                            }
                        )
                    }
                ]
            },
            context=None,
        )

        self.assertEqual(result["processed"], 1)
        self.mod.call_responses.assert_called_once()
        planner_user = json.loads(self.mod.call_responses.call_args.kwargs["user"])
        self.assertEqual(planner_user["event"]["type"], "integration.event.received")
        self.assertEqual(planner_user["event"]["text"], "hello from slack")
        self.assertNotIn("recalled_memories", planner_user)
        self.assertEqual(planner_user["event"]["integration"]["provider"], "slack")
        self.assertEqual(planner_user["event"]["integration"]["channel_type"], "dm")
        self.assertEqual(planner_user["event"]["integration"]["object_type"], "message")
        self.assertEqual(planner_user["event"]["integration"]["sender"]["user_id"], "U111")
        self.assertEqual(planner_user["event"]["integration"]["recipients"][0]["channel_id"], "D111")
        self.mod.get_integration_message.assert_called_once_with(
            self.mod._db,
            integration_message_id=INTEGRATION_MESSAGE_ID,
        )

    def test_integration_event_includes_prior_thread_context(self) -> None:
        self.mod.get_integration_message = mock.Mock(return_value=self._integration_message())
        self.mod._db.query.return_value = [
            {
                "integration_message_id": "msg-prior-1",
                "agent_id": AGENT_ID,
                "space_id": SPACE_ID,
                "event_id": "event-prior-1",
                "provider": "slack",
                "direction": "outbound",
                "channel_type": "dm",
                "object_type": "message",
                "external_thread_id": "1712345678.000100",
                "external_message_id": "1712345678.000099",
                "dedupe_key": "slack:T111:Ev110",
                "sender_json": json.dumps({"team_id": "T111", "user_id": "U110"}),
                "recipients_json": json.dumps([{"channel_id": "D111"}]),
                "subject": None,
                "body_text": "previous reply",
                "body_html": None,
                "payload_json": json.dumps({"raw": True}),
                "status": "received",
                "created_at": "2026-04-12T00:00:00+00:00",
                "updated_at": "2026-04-12T00:00:00+00:00",
            }
        ]
        self.mod.call_responses = mock.Mock(return_value={"ok": True})
        self.mod.extract_output_text = mock.Mock(return_value='{"episodic":[],"semantic":[],"actions":[]}')
        self.mod.create_action = mock.Mock()

        result = self.mod.handler(
            {
                "Records": [
                    {
                        "body": json.dumps(
                            {
                                "event_id": EVENT_ID,
                                "event_type": "integration.event.received",
                                "agent_id": AGENT_ID,
                                "space_id": SPACE_ID,
                                "integration_message_id": INTEGRATION_MESSAGE_ID,
                            }
                        )
                    }
                ]
            },
            context=None,
        )

        self.assertEqual(result["processed"], 1)
        planner_user = json.loads(self.mod.call_responses.call_args.kwargs["user"])
        thread_context = planner_user["event"]["integration"]["thread_context"]
        self.assertEqual(len(thread_context), 1)
        self.assertEqual(thread_context[0]["integration_message_id"], "msg-prior-1")
        self.assertEqual(thread_context[0]["text"], "previous reply")
        sql, params = self.mod._db.query.call_args.args
        self.assertEqual(params["integration_account_id"], ACCOUNT_ID)
        self.assertEqual(params["space_id"], SPACE_ID)
        self.assertIn("redacted_at IS NULL", sql)
        self.assertIn("retention_until > now()", sql)

    def test_integration_event_without_message_id_is_skipped(self) -> None:
        self.mod.get_integration_message = mock.Mock()
        self.mod.call_responses = mock.Mock()
        self.mod.extract_output_text = mock.Mock()
        self.mod.create_action = mock.Mock()

        result = self.mod.handler(
            {
                "Records": [
                    {
                        "body": json.dumps(
                            {
                                "event_id": EVENT_ID,
                                "event_type": "integration.event.received",
                                "agent_id": AGENT_ID,
                                "space_id": SPACE_ID,
                            }
                        )
                    }
                ]
            },
            context=None,
        )

        self.assertEqual(result["processed"], 0)
        self.mod.call_responses.assert_not_called()
        self.mod.get_integration_message.assert_not_called()

    def test_integration_event_without_external_thread_id_does_not_add_thread_context(self) -> None:
        self.mod.get_integration_message = mock.Mock(return_value=self._integration_message(external_thread_id=None))
        self.mod.call_responses = mock.Mock(return_value={"ok": True})
        self.mod.extract_output_text = mock.Mock(return_value='{"episodic":[],"semantic":[],"actions":[]}')
        self.mod.create_action = mock.Mock()

        result = self.mod.handler(
            {
                "Records": [
                    {
                        "body": json.dumps(
                            {
                                "event_id": EVENT_ID,
                                "event_type": "integration.event.received",
                                "agent_id": AGENT_ID,
                                "space_id": SPACE_ID,
                                "integration_message_id": INTEGRATION_MESSAGE_ID,
                            }
                        )
                    }
                ]
            },
            context=None,
        )

        self.assertEqual(result["processed"], 1)
        planner_user = json.loads(self.mod.call_responses.call_args.kwargs["user"])
        self.assertNotIn("thread_context", planner_user["event"]["integration"])

    def test_planner_actions_use_deterministic_idempotency_fields(self) -> None:
        self.mod.get_integration_message = mock.Mock(return_value=self._integration_message())
        self.mod.call_responses = mock.Mock(return_value={"ok": True})
        self.mod.extract_output_text = mock.Mock(
            return_value=json.dumps(
                {
                    "episodic": [],
                    "semantic": [],
                    "actions": [
                        {
                            "kind": "send_message",
                            "payload": {
                                "recipient_type": "space",
                                "recipient_id": SPACE_ID,
                                "content": "reply",
                            },
                            "required_scopes": ["message:send"],
                            "auto_approve": True,
                        }
                    ],
                }
            )
        )
        self.mod.create_action = mock.Mock(return_value={"action_id": "act-1", "status": "proposed"})

        result = self.mod.handler(
            {
                "Records": [
                    {
                        "body": json.dumps(
                            {
                                "event_id": EVENT_ID,
                                "event_type": "integration.event.received",
                                "agent_id": AGENT_ID,
                                "space_id": SPACE_ID,
                                "integration_message_id": INTEGRATION_MESSAGE_ID,
                            }
                        )
                    }
                ]
            },
            context=None,
        )

        self.assertEqual(result["processed"], 1)
        self.mod.create_action.assert_called_once()
        create_kwargs = self.mod.create_action.call_args.kwargs
        self.assertEqual(create_kwargs["request_actor_type"], "planner")
        self.assertEqual(create_kwargs["policy_mode"], "shadow")
        self.assertFalse(create_kwargs["manual_auto_approve"])
        self.assertEqual(create_kwargs["required_scopes"], [])
        self.assertEqual(create_kwargs["request_actor_id"], AGENT_ID)
        self.assertEqual(create_kwargs["request_origin"], self.mod._planner_request_origin(EVENT_ID))
        self.assertEqual(
            create_kwargs["idempotency_key"],
            self.mod._compute_action_idempotency_key(EVENT_ID, 0, "send_message"),
        )

    def test_synthetic_and_assistant_turns_cannot_request_execution(self) -> None:
        for event_type, role in [
            ("transcript_chunk", "assistant"), ("visual.observation", "user"), ("chat.message", "user"),
        ]:
            self.assertIsNone(self.mod._live_authority({
                "type": event_type, "session_id": "session", "device_id": "device", "space_id": SPACE_ID,
                "payload": {"role": role, "source": "livekit_agent_worker", "session_id": "session",
                            "input_modality": "text", "text": "send an email"},
            }))
        self.mod._db.query.assert_not_called()

    def test_ineligible_events_do_not_reach_planning(self) -> None:
        from dataclasses import replace

        event = self.mod._load_event.return_value
        for change in [
            {"agent_id": "unrelated"}, {"event_id": "unrelated"}, {"space_id": "unrelated"},
            {"retention_until": "2001-01-01T00:00:00Z"}, {"redacted_at": "2001-01-01T00:00:00Z"},
            {"direction": "outbound"}, {"contains_phi": True},
        ]:
            self.assertFalse(self.mod._integration_eligible(event, replace(self._integration_message(), **change)))
        self.mod.get_integration_account.return_value.status = "disabled"
        self.assertFalse(self.mod._integration_eligible(event, self._integration_message()))

    def test_duplicate_action_only_event_is_skipped_without_llm_call(self) -> None:
        self.mod._db = mock.Mock()
        self.mod._db.query.side_effect = [
            [{"exists": 1}],
        ]
        self.mod._is_already_processed = self.__class__._orig_is_already_processed
        self.mod.call_responses = mock.Mock()
        self.mod._load_event = mock.Mock()

        result = self.mod.handler(
            {
                "Records": [
                    {
                        "body": json.dumps(
                            {
                                "event_id": EVENT_ID,
                                "event_type": "integration.event.received",
                                "agent_id": AGENT_ID,
                                "space_id": SPACE_ID,
                                "integration_message_id": INTEGRATION_MESSAGE_ID,
                            }
                        )
                    }
                ]
            },
            context=None,
        )

        self.assertEqual(result["processed"], 0)
        self.assertEqual(result["skipped_idempotent"], 1)
        self.mod.call_responses.assert_not_called()
        self.mod._load_event.assert_not_called()


if __name__ == "__main__":
    unittest.main()
