from __future__ import annotations

import dataclasses
import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock


def _load_hub_api_app_module():
    """Load functions/hub_api/api_app.py as a module without requiring it be a package."""

    # Make the shared Lambda layer importable in local unit tests.
    repo_root = Path(__file__).resolve().parents[1]
    shared = repo_root / "layers" / "shared" / "python"
    if str(shared) not in sys.path:
        sys.path.insert(0, str(shared))

    # Add hub_api directory to path so api_app imports work
    hub_api_dir = repo_root / "functions" / "hub_api"
    if str(hub_api_dir) not in sys.path:
        sys.path.insert(0, str(hub_api_dir))

    # Ensure boto3 client creation does not fail due to missing region/creds.
    os.environ.setdefault("AWS_DEFAULT_REGION", "us-west-2")
    os.environ.setdefault("DB_RESOURCE_ARN", "arn:aws:rds:us-west-2:123:cluster:dummy")
    os.environ.setdefault("DB_SECRET_ARN", "arn:aws:secretsmanager:us-west-2:123:secret:dummy")
    os.environ.setdefault("DB_NAME", "dummy")
    os.environ.setdefault("STAGE", "test")
    os.environ.setdefault("OPENAI_EMBED_MODEL", "test-embedding-model")

    api_app_py = repo_root / "functions" / "hub_api" / "api_app.py"
    spec = importlib.util.spec_from_file_location("hub_api_api_app_for_tests", api_app_py)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    # Register in sys.modules so Pydantic/FastAPI can resolve postponed annotations.
    sys.modules[spec.name] = mod
    from fakes.hub_auth import HUB_AUTH_ENV

    with mock.patch.dict(os.environ, HUB_AUTH_ENV), mock.patch("boto3.client", return_value=mock.Mock()):
        spec.loader.exec_module(mod)
    return mod


class TestHubApiMembershipEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_hub_api_app_module()
        from fastapi.testclient import TestClient

        cls._TestClient = TestClient
        cls.client = TestClient(cls.mod.api_app)

    def setUp(self) -> None:
        # HubConfig is a frozen dataclass; replace the module-global config for tests.
        self.mod._cfg = dataclasses.replace(
            self.mod._cfg,
            audit_bucket=None,
            cognito_user_pool_id="pool",
            openai_secret_arn="arn:aws:secretsmanager:us-east-1:123:secret:test-openai",
        )

        # Default auth: always yields user u1.
        self.mod.authenticate_user_access_token = mock.Mock(
            return_value=self.mod.AuthenticatedUser(user_id="u1", cognito_sub="sub-1", email="u1@example.com")
        )
        self.mod.enqueue_semantic_record = mock.Mock()
        self.mod.call_embeddings = mock.Mock(return_value=[0.125, -0.5, 0.25])
        from agent_hub.policy import PolicyCheckEvidence, PolicyDecision

        self.mod.evaluate_policy = mock.Mock(
            return_value=PolicyDecision(
                operation="memory.recall",
                allowed=True,
                reason="allowed",
                evidence=(
                    PolicyCheckEvidence("agent_enabled", True, {"found": True}),
                    PolicyCheckEvidence("space_privacy", True, {"privacy_mode": False}),
                    PolicyCheckEvidence("active_consent", True, {"consent_id": "consent-1"}),
                ),
            )
        )

    @staticmethod
    def _memory_payload(
        *,
        kind: str,
        content: str,
        source_event_id: str = "event-1",
        metadata: dict[str, object] | None = None,
    ) -> dict[str, object]:
        classification = {
            "kind": kind,
            "provenance_class": "external_interaction",
            "confidence": 0.9,
            "rationale": "The source explicitly states the durable memory.",
            "evidence_quote": content,
            "source_evidence_id": source_event_id,
            "model_provider_id": "test-classifier",
        }
        return {
            "space_id": "space-1",
            "source_event_id": source_event_id,
            "tier": kind,
            "content": content,
            "metadata": {**(metadata or {}), "memory_classification": classification},
        }

    def test_claim_owner_success(self) -> None:
        self.mod.claim_first_owner = mock.Mock(return_value=None)

        r = self.client.post(
            "/v1/agents/a1/claim_owner",
            headers={"Authorization": "Bearer tok"},
        )

        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["agent_id"], "a1")
        self.assertEqual(r.json()["user_id"], "u1")
        self.mod.claim_first_owner.assert_called_once()

    def test_claim_owner_conflict(self) -> None:
        self.mod.claim_first_owner = mock.Mock(side_effect=PermissionError("owner already exists"))

        r = self.client.post(
            "/v1/agents/a1/claim_owner",
            headers={"Authorization": "Bearer tok"},
        )

        self.assertEqual(r.status_code, 409)

    def test_update_agent_name(self) -> None:
        """PATCH /v1/agents/{id} should update the agent name."""
        self.mod.check_agent_permission = mock.Mock(return_value=True)
        fake_db = mock.Mock()
        fake_db.query.return_value = [
            {"name": "New Name", "disabled": False, "role": "admin", "relationship_label": None}
        ]
        self.mod._db = fake_db

        r = self.client.patch(
            "/v1/agents/a1",
            headers={"Authorization": "Bearer tok"},
            json={"name": "New Name"},
        )

        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["agent_id"], "a1")
        self.assertEqual(body["name"], "New Name")
        self.assertFalse(body["disabled"])
        fake_db.execute.assert_called_once()

    def test_update_agent_empty_name_rejected(self) -> None:
        """PATCH /v1/agents/{id} with empty name should return 400."""
        self.mod.check_agent_permission = mock.Mock(return_value=True)

        r = self.client.patch(
            "/v1/agents/a1",
            headers={"Authorization": "Bearer tok"},
            json={"name": "   "},
        )

        self.assertEqual(r.status_code, 400)

    def test_update_agent_no_fields_rejected(self) -> None:
        """PATCH /v1/agents/{id} with no fields should return 400."""
        self.mod.check_agent_permission = mock.Mock(return_value=True)

        r = self.client.patch(
            "/v1/agents/a1",
            headers={"Authorization": "Bearer tok"},
            json={},
        )

        self.assertEqual(r.status_code, 400)

    def test_update_agent_requires_admin(self) -> None:
        """PATCH /v1/agents/{id} should reject non-admin users."""
        self.mod.check_agent_permission = mock.Mock(return_value=False)

        r = self.client.patch(
            "/v1/agents/a1",
            headers={"Authorization": "Bearer tok"},
            json={"name": "Nope"},
        )

        self.assertEqual(r.status_code, 403)

    def test_list_memberships_forbidden_without_membership(self) -> None:
        self.mod.check_agent_permission = mock.Mock(return_value=False)

        r = self.client.get(
            "/v1/agents/a1/memberships",
            headers={"Authorization": "Bearer tok"},
        )

        self.assertEqual(r.status_code, 403)

    def test_add_member_success(self) -> None:
        self.mod.check_agent_permission = mock.Mock(return_value=True)
        self.mod.lookup_cognito_user_by_email = mock.Mock(return_value=("sub-2", "u2@example.com"))
        self.mod.ensure_user_row = mock.Mock(return_value="user-2")
        self.mod.grant_membership = mock.Mock(return_value=None)

        r = self.client.post(
            "/v1/agents/a1/memberships",
            headers={"Authorization": "Bearer tok"},
            json={"email": "u2@example.com", "role": "member", "relationship_label": "friend"},
        )

        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["user_id"], "user-2")
        self.assertEqual(body["cognito_sub"], "sub-2")
        self.assertEqual(body["email"], "u2@example.com")

    def test_register_device_success(self) -> None:
        self.mod.check_agent_permission = mock.Mock(return_value=True)
        self.mod.is_agent_disabled = mock.Mock(return_value=False)
        self.mod.generate_device_token = mock.Mock(return_value="devtok")
        self.mod.hash_token = mock.Mock(return_value="hash")

        fake_db = mock.Mock()
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/devices/register",
            headers={"Authorization": "Bearer tok"},
            json={"agent_id": "a1"},
        )

        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertTrue(body["device_id"])
        self.assertEqual(body["device_token"], "devtok")
        self.assertTrue(fake_db.execute.called)

    def test_ingest_event_rejects_space_not_owned_by_device_agent(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(device_id="d1", agent_id="a1", scopes=["events:write"])
        )
        self.mod.is_agent_disabled = mock.Mock(return_value=False)
        self.mod.broadcast_event = mock.Mock()
        self.mod._cfg = dataclasses.replace(self.mod._cfg, transcript_queue_url=None, audit_bucket=None)

        fake_db = mock.Mock()
        # _space_agent_id lookup returns a different agent_id than the device token.
        fake_db.query = mock.Mock(return_value=[{"agent_id": "a2"}])
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/events",
            headers={"Authorization": "Bearer devtok"},
            json={"space_id": "space-1", "type": "transcript_chunk", "payload": {"text": "hello"}},
        )
        self.assertEqual(r.status_code, 404)
        self.assertIn("Space not found", r.text)
        fake_db.execute.assert_not_called()
        self.mod.broadcast_event.assert_not_called()

    def test_ingest_event_accepts_space_owned_by_device_agent(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(device_id="d1", agent_id="a1", scopes=["events:write"])
        )
        self.mod.is_agent_disabled = mock.Mock(return_value=False)
        self.mod.is_privacy_mode = mock.Mock(return_value=False)
        self.mod.broadcast_event = mock.Mock()
        self.mod._cfg = dataclasses.replace(self.mod._cfg, transcript_queue_url=None, audit_bucket=None)

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(return_value=[{"agent_id": "a1"}])
        fake_db.execute = mock.Mock()
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/events",
            headers={"Authorization": "Bearer devtok"},
            json={"space_id": "space-1", "type": "transcript_chunk", "payload": {"text": "hello"}},
        )
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json().get("event_id"))
        fake_db.execute.assert_called_once()
        fake_db.commit.assert_called_once()
        self.mod.enqueue_semantic_record.assert_called_once()
        self.assertEqual(
            self.mod.enqueue_semantic_record.call_args.kwargs["transaction_id"],
            fake_db.begin.return_value,
        )
        self.assertEqual(self.mod.enqueue_semantic_record.call_args.kwargs["source_table"], "events")
        self.mod.broadcast_event.assert_called_once()

    def test_ingest_event_allows_admin_device_across_agents(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["events:write"],
                capabilities={"kind": "admin"},
            )
        )
        self.mod.is_agent_disabled = mock.Mock(return_value=False)
        self.mod.is_privacy_mode = mock.Mock(return_value=False)
        self.mod.broadcast_event = mock.Mock()
        self.mod._cfg = dataclasses.replace(self.mod._cfg, transcript_queue_url=None, audit_bucket=None)

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(return_value=[{"agent_id": "a2"}])
        fake_db.execute = mock.Mock()
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/events",
            headers={"Authorization": "Bearer devtok"},
            json={"space_id": "space-1", "type": "transcript_chunk", "payload": {"text": "hello"}},
        )
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json().get("event_id"))
        fake_db.execute.assert_called_once()
        _, params = fake_db.execute.call_args[0]
        self.assertEqual(params["agent_id"], "a2")
        self.mod.broadcast_event.assert_called_once()
        self.assertEqual(self.mod.broadcast_event.call_args.kwargs["agent_id"], "a2")

    def test_ingest_event_allows_worker_device_across_agents(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["events:write"],
                capabilities={"kind": "worker"},
            )
        )
        self.mod.is_agent_disabled = mock.Mock(return_value=False)
        self.mod.is_privacy_mode = mock.Mock(return_value=False)
        self.mod.broadcast_event = mock.Mock()
        self.mod._cfg = dataclasses.replace(self.mod._cfg, transcript_queue_url=None, audit_bucket=None)

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(return_value=[{"agent_id": "a2"}])
        fake_db.execute = mock.Mock()
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/events",
            headers={"Authorization": "Bearer devtok"},
            json={"space_id": "space-1", "type": "transcript_chunk", "payload": {"text": "hello"}},
        )
        self.assertEqual(r.status_code, 200)
        fake_db.execute.assert_called_once()
        _, params = fake_db.execute.call_args[0]
        self.assertEqual(params["agent_id"], "a2")

    def test_recall_memories_fails_when_embeddings_unconfigured(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(device_id="d1", agent_id="a1", scopes=["memories:read"])
        )
        self.mod._cfg = dataclasses.replace(self.mod._cfg, openai_secret_arn=None)

        r = self.client.post(
            "/v1/recall",
            headers={"Authorization": "Bearer devtok"},
            json={"agent_id": "a1", "query": "tired", "k": 3},
        )
        self.assertEqual(r.status_code, 503)
        self.assertIn("OPENAI_SECRET_ARN not configured", r.text)

    def test_recall_memories_allows_admin_device_across_agents_with_space(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["memories:read"],
                capabilities={"kind": "admin"},
            )
        )
        self.mod._cfg = dataclasses.replace(self.mod._cfg, openai_secret_arn=None)

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(
            side_effect=[
                [{"agent_id": "a2"}],
                [
                    {
                        "memory_id": "m1",
                        "tier": "episodic",
                        "content": "cross-agent memory",
                        "created_at": "2026-03-03T10:00:00Z",
                    }
                ],
            ]
        )
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/recall",
            headers={"Authorization": "Bearer devtok"},
            json={"agent_id": "a2", "space_id": "space-1", "query": "memory", "k": 3},
        )
        self.assertEqual(r.status_code, 503)
        self.assertIn("OPENAI_SECRET_ARN not configured", r.text)

    def test_recall_memories_admin_cross_agent_requires_space_id(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["memories:read"],
                capabilities={"kind": "admin"},
            )
        )
        self.mod._cfg = dataclasses.replace(self.mod._cfg, openai_secret_arn=None)

        r = self.client.post(
            "/v1/recall",
            headers={"Authorization": "Bearer devtok"},
            json={"agent_id": "a2", "query": "memory", "k": 3},
        )
        self.assertEqual(r.status_code, 403)
        self.assertIn("requires space_id", r.text)

    def test_recall_memories_returns_ranked_source_evidence_for_every_memory_kind(self) -> None:
        from agent_hub.memory_taxonomy import MEMORY_KIND_VALUES

        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="device-1", agent_id="agent-1", scopes=["memories:read"]
            )
        )
        self.mod._cfg = dataclasses.replace(
            self.mod._cfg,
            openai_secret_arn="arn:aws:secretsmanager:us-east-1:123:secret:oai",
            audit_bucket=None,
        )
        self.mod.call_embeddings = mock.Mock(return_value=[0.25, 0.5, 0.75])
        rows = []
        for index, kind in enumerate(MEMORY_KIND_VALUES, start=1):
            content = f"Round 6 {kind} memory recalls kitchen proof evidence"
            rows.append(
                {
                    "memory_id": f"memory-{index}",
                    "tier": kind,
                    "content": content,
                    "created_at": "2026-04-27T10:00:00Z",
                    "provenance_json": json.dumps({"source": "device", "device_id": "device-1"}),
                    "source_event_id": f"event-{index}",
                    "session_id": "session-1",
                    "space_id": "space-1",
                    "subject_person_id": "person-1",
                    "tapdb_euid": f"tapdb-{kind}",
                    "recall_explanation_json": json.dumps({"commit_policy": "device_memory_create_v1"}),
                    "source_event_type": "memory.evidence",
                    "source_event_payload_json": json.dumps(
                        {"content_preview": content, "kind": kind, "device_id": "device-1"}
                    ),
                    "source_event_device_id": "device-1",
                    "source_event_space_id": "space-1",
                    "source_event_session_id": "session-1",
                    "source_event_person_id": "person-1",
                    "distance": float(index) / 100.0,
                }
            )

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(return_value=rows)
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/recall",
            headers={"Authorization": "Bearer devtok"},
            json={
                "agent_id": "agent-1",
                "space_id": "space-1",
                "person_id": "person-1",
                "query": "round 6 kitchen proof",
                "k": len(MEMORY_KIND_VALUES),
                "tiers": list(MEMORY_KIND_VALUES),
            },
        )

        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual({row["tier"] for row in body["memories"]}, set(MEMORY_KIND_VALUES))
        for rank, memory in enumerate(body["memories"], start=1):
            explanation = memory["explanation"]
            ranking = explanation["ranking"]
            evidence = explanation["source_evidence"]
            self.assertEqual(ranking["rank"], rank)
            self.assertEqual(ranking["embedding_distance"], memory["distance"])
            self.assertTrue(set(ranking["keyword_match"]) & {"round", "6", "kitchen", "proof"})
            self.assertEqual(explanation["source_excerpt"], memory["content"][:240])
            self.assertEqual(evidence["event_id"], explanation["source_event_id"])
            self.assertEqual(evidence["event_type"], "memory.evidence")
            self.assertEqual(evidence["event_payload"]["device_id"], "device-1")
            self.assertEqual(explanation["device_id"], "device-1")
            self.assertEqual(explanation["space_id"], "space-1")
            self.assertEqual(explanation["session_id"], "session-1")
            self.assertEqual(explanation["person_id"], "person-1")
            self.assertIs(explanation["consent_filters"]["applied"], True)
            self.assertEqual(explanation["consent_filters"]["requested_person_id"], "person-1")
            self.assertEqual(explanation["consent_filters"]["source_person_id"], "person-1")
            self.assertEqual(explanation["consent_filters"]["evidence"][0]["check"], "active_consent")
            self.assertIs(explanation["privacy_filters"]["applied"], True)
            self.assertEqual(explanation["privacy_filters"]["source_space_id"], "space-1")
            self.assertEqual(explanation["policy_decision"]["reason"], "allowed")
        self.assertEqual(self.mod.evaluate_policy.call_count, len(MEMORY_KIND_VALUES))
        for call in self.mod.evaluate_policy.call_args_list:
            self.assertEqual(call.kwargs["operation"], "memory.recall")
            self.assertEqual(call.kwargs["privacy"].space_id, "space-1")
            self.assertEqual(call.kwargs["consent"].person_id, "person-1")
            self.assertEqual(call.kwargs["consent"].consent_type, "memory")
        sql, params = fake_db.query.call_args.args
        self.assertIn("LEFT JOIN events", sql)
        self.assertIn("memories.tier = ANY(:tiers)", sql)
        self.assertEqual(params["tiers"], list(MEMORY_KIND_VALUES))

    def test_create_memory_generates_embedding_when_openai_configured(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["memories:write"],
                capabilities={"kind": "worker"},
            )
        )
        self.mod._cfg = dataclasses.replace(
            self.mod._cfg,
            openai_secret_arn="arn:aws:secretsmanager:us-east-1:123:secret:oai",
            audit_bucket=None,
        )
        self.mod.call_embeddings = mock.Mock(return_value=[0.125, -0.5, 0.25])

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(return_value=[{"agent_id": "a1"}])
        fake_db.execute = mock.Mock()
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/memories",
            headers={"Authorization": "Bearer devtok"},
            json=self._memory_payload(kind="episodic", content="hello memory"),
        )
        self.assertEqual(r.status_code, 200)
        self.mod.call_embeddings.assert_called_once()
        self.assertTrue(fake_db.execute.called)
        _, params = fake_db.execute.call_args[0]
        self.assertIn("embedding", params)
        self.assertIsInstance(params["embedding"], str)
        self.assertTrue(params["embedding"].startswith("[0.125000,-0.500000,0.250000"))
        memory_insert_sql = fake_db.execute.call_args_list[-1].args[0]
        self.assertIn("NULLIF(CAST(:scene_context AS text), '')", memory_insert_sql)
        self.assertTrue(r.json().get("source_event_id"))

    def test_recall_excludes_memory_denied_by_source_policy(self) -> None:
        from agent_hub.policy import PolicyCheckEvidence, PolicyDecision

        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="device-1", agent_id="agent-1", scopes=["memories:read"]
            )
        )
        self.mod._cfg = dataclasses.replace(
            self.mod._cfg,
            openai_secret_arn="arn:aws:secretsmanager:us-east-1:123:secret:oai",
            audit_bucket=None,
        )
        self.mod.call_embeddings = mock.Mock(return_value=[0.25, 0.5])
        self.mod.evaluate_policy = mock.Mock(
            return_value=PolicyDecision(
                operation="memory.recall",
                allowed=False,
                reason="privacy_mode_enabled",
                evidence=(
                    PolicyCheckEvidence("agent_enabled", True, {"found": True}),
                    PolicyCheckEvidence("space_privacy", False, {"privacy_mode": True}),
                ),
            )
        )
        fake_db = mock.Mock()
        fake_db.query.return_value = [
            {
                "memory_id": "memory-private",
                "tier": "episodic",
                "content": "private source memory",
                "created_at": "2026-04-27T10:00:00Z",
                "space_id": "space-private",
                "distance": 0.1,
            }
        ]
        self.mod._db = fake_db

        response = self.client.post(
            "/v1/recall",
            headers={"Authorization": "Bearer devtok"},
            json={"agent_id": "agent-1", "query": "private", "k": 3},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"memories": []})
        self.assertEqual(self.mod.evaluate_policy.call_args.kwargs["privacy"].space_id, "space-private")

    def test_create_memory_accepts_every_canonical_memory_kind(self) -> None:
        from agent_hub.memory_taxonomy import MEMORY_KIND_VALUES

        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["memories:write"],
                capabilities={"kind": "worker"},
            )
        )
        self.mod._cfg = dataclasses.replace(self.mod._cfg, audit_bucket=None)

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(return_value=[{"agent_id": "a1"}])
        fake_db.begin = mock.Mock(return_value="tx-1")
        fake_db.execute = mock.Mock()
        fake_db.commit = mock.Mock()
        self.mod._db = fake_db

        for kind in MEMORY_KIND_VALUES:
            r = self.client.post(
                "/v1/memories",
                headers={"Authorization": "Bearer devtok"},
                json=self._memory_payload(kind=kind, content=f"{kind} memory proof"),
            )
            self.assertEqual(r.status_code, 200, kind)
            self.assertEqual(r.json()["tier"], kind)

        executed_sql = "\n".join(call.args[0] for call in fake_db.execute.call_args_list)
        self.assertNotIn("INSERT INTO events", executed_sql)
        self.assertIn("INSERT INTO memory_candidates", executed_sql)
        self.assertIn("INSERT INTO memories", executed_sql)
        self.assertEqual(fake_db.commit.call_count, len(MEMORY_KIND_VALUES))

    def test_create_memory_preserves_worker_source_event_provenance(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["memories:write"],
                capabilities={"kind": "worker"},
            )
        )
        self.mod._cfg = dataclasses.replace(self.mod._cfg, audit_bucket=None)

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(return_value=[{"agent_id": "a2"}])
        fake_db.execute = mock.Mock()
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/memories",
            headers={"Authorization": "Bearer devtok"},
            json={
                **self._memory_payload(
                    kind="episodic",
                    content="live transcript memory",
                    metadata={"source": "livekit_agent_worker", "role": "user"},
                ),
                "session_id": "session-1",
            },
        )

        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["source_event_id"], "event-1")
        executed_sql = "\n".join(call.args[0] for call in fake_db.execute.call_args_list)
        self.assertNotIn("INSERT INTO events", executed_sql)
        self.assertIn("INSERT INTO memory_candidates", executed_sql)
        self.assertIn("INSERT INTO memories", executed_sql)
        candidate_params = fake_db.execute.call_args_list[0].args[1]
        memory_params = fake_db.execute.call_args_list[1].args[1]
        self.assertEqual(candidate_params["source_event_id"], "event-1")
        self.assertEqual(memory_params["source_event_id"], "event-1")
        self.assertEqual(memory_params["session_id"], "session-1")

    def test_create_memory_database_failure_returns_json_error(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["memories:write"],
                capabilities={"kind": "worker"},
            )
        )
        self.mod._cfg = dataclasses.replace(self.mod._cfg, audit_bucket=None)

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(return_value=[{"agent_id": "a1"}])
        fake_db.begin = mock.Mock(return_value="tx-1")
        fake_db.execute = mock.Mock(side_effect=RuntimeError("rds failed"))
        fake_db.rollback = mock.Mock()
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/memories",
            headers={"Authorization": "Bearer devtok"},
            json=self._memory_payload(kind="episodic", content="hello"),
        )

        self.assertEqual(r.status_code, 500)
        self.assertEqual(r.headers["content-type"].split(";")[0], "application/json")
        self.assertEqual(r.json()["detail"], "Failed to create memory")
        fake_db.rollback.assert_called_once_with("tx-1")

    def test_create_memory_rejects_admin_device_direct_commit(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["memories:write"],
                capabilities={"kind": "admin"},
            )
        )
        self.mod._cfg = dataclasses.replace(self.mod._cfg, audit_bucket=None)

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(return_value=[{"agent_id": "a2"}])
        fake_db.execute = mock.Mock()
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/memories",
            headers={"Authorization": "Bearer devtok"},
            json=self._memory_payload(kind="episodic", content="hello memory"),
        )
        self.assertEqual(r.status_code, 403)
        fake_db.execute.assert_not_called()

    def test_create_memory_rejects_missing_classifier_metadata(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["memories:write"],
                capabilities={"kind": "worker"},
            )
        )
        fake_db = mock.Mock()
        fake_db.query.return_value = [{"agent_id": "a1"}]
        self.mod._db = fake_db

        response = self.client.post(
            "/v1/memories",
            headers={"Authorization": "Bearer devtok"},
            json={
                "space_id": "space-1",
                "source_event_id": "event-1",
                "tier": "episodic",
                "content": "unclassified memory",
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("memory_classification metadata is required", response.text)
        self.mod.call_embeddings.assert_not_called()
        fake_db.begin.assert_not_called()

    def test_create_memory_embedding_failure_does_not_commit(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["memories:write"],
                capabilities={"kind": "worker"},
            )
        )
        self.mod.call_embeddings = mock.Mock(side_effect=RuntimeError("provider unavailable"))
        fake_db = mock.Mock()
        fake_db.query.return_value = [{"agent_id": "a1"}]
        self.mod._db = fake_db

        response = self.client.post(
            "/v1/memories",
            headers={"Authorization": "Bearer devtok"},
            json=self._memory_payload(kind="episodic", content="embedding must succeed"),
        )

        self.assertEqual(response.status_code, 502)
        self.assertIn("memory was not committed", response.text)
        fake_db.begin.assert_not_called()
        fake_db.execute.assert_not_called()

    def test_create_memory_requires_existing_scoped_source_event(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["memories:write"],
                capabilities={"kind": "worker"},
            )
        )
        fake_db = mock.Mock()
        fake_db.query.side_effect = [[{"agent_id": "a1"}], []]
        self.mod._db = fake_db

        response = self.client.post(
            "/v1/memories",
            headers={"Authorization": "Bearer devtok"},
            json=self._memory_payload(kind="episodic", content="source event required"),
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("Source evidence event was not found", response.text)
        fake_db.begin.assert_not_called()

    def test_get_space_events_allows_admin_device_across_agents(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="a1",
                scopes=["events:read"],
                capabilities={"kind": "admin"},
            )
        )
        self.mod.is_privacy_mode = mock.Mock(return_value=False)

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(
            side_effect=[
                [{"agent_id": "a2"}],
                [
                    {
                        "event_id": "e1",
                        "type": "transcript_chunk",
                        "person_id": None,
                        "payload_json": '{"text":"hi"}',
                        "created_at": "2026-03-03T10:00:00Z",
                    }
                ],
            ]
        )
        self.mod._db = fake_db

        r = self.client.get(
            "/v1/spaces/space-1/events?limit=10",
            headers={"Authorization": "Bearer devtok"},
        )
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(len(body["events"]), 1)
        self.assertEqual(body["events"][0]["event_id"], "e1")

    def test_default_persona_allows_worker_device_across_agents(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="11111111-1111-1111-1111-111111111111",
                scopes=["events:read"],
                capabilities={"kind": "worker"},
            )
        )
        self.mod.is_agent_disabled = mock.Mock(return_value=False)

        fake_db = mock.Mock()
        fake_db.query = mock.Mock(
            side_effect=[
                [{"ok": 1}],
                [
                    {
                        "persona_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                        "agent_id": "22222222-2222-2222-2222-222222222222",
                        "name": "Forge",
                        "instructions": "Be useful.",
                    }
                ],
            ]
        )
        fake_db.execute = mock.Mock()
        self.mod._db = fake_db

        r = self.client.get(
            "/v1/agents/22222222-2222-2222-2222-222222222222/personas/default"
            "?space_id=33333333-3333-3333-3333-333333333333"
            "&session_id=44444444-4444-4444-4444-444444444444",
            headers={"Authorization": "Bearer devtok"},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["persona_id"], "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
        fake_db.execute.assert_called_once()

    def test_default_persona_denies_non_worker_device_across_agents(self) -> None:
        self.mod.authenticate_device = mock.Mock(
            return_value=self.mod.AuthenticatedDevice(
                device_id="d1",
                agent_id="11111111-1111-1111-1111-111111111111",
                scopes=["events:read"],
                capabilities={},
            )
        )
        self.mod.is_agent_disabled = mock.Mock(return_value=False)
        fake_db = mock.Mock()
        fake_db.query = mock.Mock()
        self.mod._db = fake_db

        r = self.client.get(
            "/v1/agents/22222222-2222-2222-2222-222222222222/personas/default"
            "?space_id=33333333-3333-3333-3333-333333333333",
            headers={"Authorization": "Bearer devtok"},
        )
        self.assertEqual(r.status_code, 403)
        fake_db.query.assert_not_called()

    def test_create_agent_success(self) -> None:
        """Test POST /v1/agents creates an agent and makes user the owner."""
        fake_db = mock.Mock()
        fake_db.begin = mock.Mock(return_value="tx123")
        fake_db.execute = mock.Mock()
        fake_db.commit = mock.Mock()
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/agents",
            headers={"Authorization": "Bearer tok"},
            json={"name": "My New Agent", "relationship_label": "Assistant"},
        )

        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertTrue(body["agent_id"])
        self.assertEqual(body["name"], "My New Agent")
        self.assertEqual(body["role"], "owner")
        self.assertEqual(body["relationship_label"], "Assistant")
        self.assertFalse(body["disabled"])
        # Verify transaction was used
        fake_db.begin.assert_called_once()
        fake_db.commit.assert_called_once_with("tx123")
        # Agent insert, membership insert, and default persona seed.
        self.assertEqual(fake_db.execute.call_count, 3)
        self.assertEqual(self.mod.enqueue_semantic_record.call_count, 2)
        outbox_calls = self.mod.enqueue_semantic_record.call_args_list
        self.assertEqual([call.kwargs["source_table"] for call in outbox_calls], ["agents", "agent_personas"])
        self.assertTrue(all(call.kwargs["transaction_id"] == "tx123" for call in outbox_calls))

    def test_create_agent_without_relationship_label(self) -> None:
        """Test POST /v1/agents creates an agent without relationship_label."""
        fake_db = mock.Mock()
        fake_db.begin = mock.Mock(return_value="tx123")
        fake_db.execute = mock.Mock()
        fake_db.commit = mock.Mock()
        self.mod._db = fake_db

        r = self.client.post(
            "/v1/agents",
            headers={"Authorization": "Bearer tok"},
            json={"name": "Simple Agent"},
        )

        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["name"], "Simple Agent")
        self.assertIsNone(body["relationship_label"])

    def test_create_agent_requires_authentication(self) -> None:
        """Test POST /v1/agents returns 401 without auth."""
        self.mod.authenticate_user_access_token = mock.Mock(side_effect=PermissionError("Invalid token"))

        r = self.client.post(
            "/v1/agents",
            headers={"Authorization": "Bearer invalid"},
            json={"name": "Test"},
        )

        self.assertEqual(r.status_code, 401)

    def test_create_agent_requires_name(self) -> None:
        """Test POST /v1/agents requires name field."""
        r = self.client.post(
            "/v1/agents",
            headers={"Authorization": "Bearer tok"},
            json={},
        )

        self.assertEqual(r.status_code, 422)  # Validation error

    def test_create_agent_rollback_on_error(self) -> None:
        """Test POST /v1/agents rolls back transaction on error."""
        fake_db = mock.Mock()
        fake_db.begin = mock.Mock(return_value="tx123")
        fake_db.execute = mock.Mock(side_effect=Exception("DB error"))
        fake_db.rollback = mock.Mock()
        self.mod._db = fake_db

        # Use a client that doesn't raise server exceptions
        client = self._TestClient(self.mod.api_app, raise_server_exceptions=False)
        r = client.post(
            "/v1/agents",
            headers={"Authorization": "Bearer tok"},
            json={"name": "Test Agent"},
        )

        self.assertEqual(r.status_code, 500)
        fake_db.rollback.assert_called_once_with("tx123")


if __name__ == "__main__":
    unittest.main()
