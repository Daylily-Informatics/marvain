from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from marvain_cli.config import ConfigError, ResolvedEnv
from marvain_cli.ops import (
    GUI_DEFAULT_HOST,
    GUI_DEFAULT_PORT,
    GUI_LOG_FILENAME,
    GUI_PID_FILENAME,
    MARVAIN_PROJECT_TAG,
    Ctx,
    _tapdb_runtime_config,
    _get_gui_log_file,
    _get_gui_pid_file,
    _get_user_pool_id,
    _is_port_in_use,
    _is_process_running,
    _read_pid_file,
    _remove_pid_file,
    _split_sql,
    _write_pid_file,
    bootstrap,
    cognito_create_user,
    examples_create,
    finalize_agent_worker_deployment,
    gui_logs,
    gui_restart,
    gui_start,
    gui_status,
    gui_stop,
    hub_claim_first_owner,
    init_db,
    prepare_agent_worker_deployment,
    publish_agent_worker_image,
    sam_deploy,
    sam_logs,
)

OPENAI_SECRET_ARN = "arn:aws:secretsmanager:us-west-1:123456789012:secret:openai"
LIVEKIT_SECRET_ARN = "arn:aws:secretsmanager:us-west-1:123456789012:secret:livekit"


class TestOps(unittest.TestCase):
    @staticmethod
    def _deploy_ctx(parameter_overrides: dict[str, object]) -> Ctx:
        raw = {
            "sam": {
                "template": "template.yaml",
                "s3_bucket": "marvain-test-packaging-bucket",
                "capabilities": ["CAPABILITY_IAM"],
                "parameter_overrides": {
                    "OperationalDbSecretArn": "arn:aws:secretsmanager:us-west-1:123456789012:secret:operational",
                    "TapdbRuntimeSecretArn": "arn:aws:secretsmanager:us-west-1:123456789012:secret:tapdb",
                    "TapdbRuntimeUsername": "test_runtime",
                    "RecognitionImageUri": "123456789012.dkr.ecr.us-west-1.amazonaws.com/recognition@sha256:" + "b" * 64,
                    "RecognitionAgentId": "test-agent",
                    **parameter_overrides,
                },
            }
        }
        return Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg={"envs": {"dev": raw}},
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw=raw),
        )

    @staticmethod
    def _existing_worker_ctx() -> Ctx:
        image_uri = "123456789012.dkr.ecr.us-west-1.amazonaws.com/marvain-agent@sha256:" + "a" * 64
        return TestOps._deploy_ctx(
            {
                "LiveKitUrl": "wss://livekit.example.test",
                "ArtifactCorsAllowedOrigins": "https://localhost:8084",
                "OpenAICredentialsSecretArn": OPENAI_SECRET_ARN,
                "LiveKitCredentialsSecretArn": LIVEKIT_SECRET_ARN,
                "AgentWorkerImageUri": image_uri,
                "AgentWorkerVersion": "old-commit",
                "AgentWorkerHubDeviceTokenSecretArn": (
                    "arn:aws:secretsmanager:us-west-1:123456789012:secret:worker-token"
                ),
                "AgentWorkerDesiredCount": 1,
            }
        )

    def test_sam_deploy_requires_all_explicit_parameters(self) -> None:
        ctx = self._deploy_ctx({"LiveKitUrl": "wss://livekit.example.test"})

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("marvain_cli.ops.run_cmd") as run_cmd,
            mock.patch("marvain_cli.ops._eprint") as eprint,
        ):
            rc = sam_deploy(ctx, dry_run=True, guided=False)

        self.assertEqual(rc, 2)
        run_cmd.assert_not_called()
        errors = "\n".join(str(call.args[0]) for call in eprint.call_args_list)
        self.assertIn("ArtifactCorsAllowedOrigins", errors)
        self.assertIn("AgentWorkerImageUri", errors)
        self.assertIn("AgentWorkerVersion", errors)
        self.assertIn("AgentWorkerHubDeviceTokenSecretArn", errors)
        self.assertIn("AgentWorkerDesiredCount", errors)
        self.assertIn("OpenAICredentialsSecretArn", errors)
        self.assertIn("LiveKitCredentialsSecretArn", errors)

    def test_sam_deploy_rejects_an_unpinned_agent_worker_image(self) -> None:
        ctx = self._deploy_ctx(
            {
                "LiveKitUrl": "wss://livekit.example.test",
                "ArtifactCorsAllowedOrigins": "https://localhost:8084",
                "OpenAICredentialsSecretArn": OPENAI_SECRET_ARN,
                "LiveKitCredentialsSecretArn": LIVEKIT_SECRET_ARN,
                "AgentWorkerImageUri": "123456789012.dkr.ecr.us-east-1.amazonaws.com/marvain-agent:latest",
                "AgentWorkerVersion": "test-release",
                "AgentWorkerHubDeviceTokenSecretArn": (
                    "arn:aws:secretsmanager:us-east-1:123456789012:secret:worker-token"
                ),
                "AgentWorkerDesiredCount": 0,
            }
        )

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("marvain_cli.ops.run_cmd") as run_cmd,
            mock.patch("marvain_cli.ops._eprint") as eprint,
        ):
            rc = sam_deploy(ctx, dry_run=True, guided=False)

        self.assertEqual(rc, 2)
        run_cmd.assert_not_called()
        errors = "\n".join(str(call.args[0]) for call in eprint.call_args_list)
        self.assertIn("pinned by a 64-character sha256 digest", errors)

    def test_sam_deploy_requires_explicit_artifact_cors_origins(self) -> None:
        image_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/marvain-agent@sha256:" + "a" * 64
        ctx = self._deploy_ctx(
            {
                "LiveKitUrl": "wss://livekit.example.test",
                "OpenAICredentialsSecretArn": OPENAI_SECRET_ARN,
                "LiveKitCredentialsSecretArn": LIVEKIT_SECRET_ARN,
                "AgentWorkerImageUri": image_uri,
                "AgentWorkerVersion": "test-release",
                "AgentWorkerHubDeviceTokenSecretArn": (
                    "arn:aws:secretsmanager:us-east-1:123456789012:secret:worker-token"
                ),
                "AgentWorkerDesiredCount": 0,
            }
        )

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("marvain_cli.ops.run_cmd") as run_cmd,
            mock.patch("marvain_cli.ops._eprint") as eprint,
        ):
            rc = sam_deploy(ctx, dry_run=True, guided=False)

        self.assertEqual(rc, 2)
        run_cmd.assert_not_called()
        errors = "\n".join(str(call.args[0]) for call in eprint.call_args_list)
        self.assertIn("Missing required SAM parameter overrides: ArtifactCorsAllowedOrigins", errors)

    def test_sam_deploy_passes_explicit_agent_worker_parameters(self) -> None:
        image_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/marvain-agent@sha256:" + "a" * 64
        ctx = self._deploy_ctx(
            {
                "LiveKitUrl": "wss://livekit.example.test",
                "ArtifactCorsAllowedOrigins": "https://localhost:8084",
                "OpenAICredentialsSecretArn": OPENAI_SECRET_ARN,
                "LiveKitCredentialsSecretArn": LIVEKIT_SECRET_ARN,
                "AgentWorkerImageUri": image_uri,
                "AgentWorkerVersion": "test-release",
                "AgentWorkerHubDeviceTokenSecretArn": (
                    "arn:aws:secretsmanager:us-east-1:123456789012:secret:worker-token"
                ),
                "AgentWorkerDesiredCount": 0,
            }
        )

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("marvain_cli.ops.run_cmd", return_value=0) as run_cmd,
        ):
            rc = sam_deploy(ctx, dry_run=True, guided=False)

        self.assertEqual(rc, 0)
        self.assertEqual(run_cmd.call_count, 2)
        deploy_cmd = run_cmd.call_args_list[1].args[0]
        self.assertIn(f"AgentWorkerImageUri={image_uri}", deploy_cmd)
        self.assertIn("ArtifactCorsAllowedOrigins=https://localhost:8084", deploy_cmd)
        self.assertIn("AgentWorkerVersion=test-release", deploy_cmd)
        self.assertIn("AgentWorkerDesiredCount=0", deploy_cmd)
        self.assertIn("--s3-bucket", deploy_cmd)
        self.assertIn("marvain-test-packaging-bucket", deploy_cmd)
        self.assertNotIn("--resolve-s3", deploy_cmd)
        tag_flag = deploy_cmd.index("--tags")
        self.assertEqual(deploy_cmd[tag_flag + 1], MARVAIN_PROJECT_TAG)

    def test_sam_deploy_accepts_explicit_artifact_origin_environment_contract(self) -> None:
        image_uri = "123456789012.dkr.ecr.us-west-1.amazonaws.com/marvain-agent@sha256:" + "a" * 64
        ctx = self._deploy_ctx(
            {
                "AgentWorkerImageUri": image_uri,
                "OpenAICredentialsSecretArn": OPENAI_SECRET_ARN,
                "LiveKitCredentialsSecretArn": LIVEKIT_SECRET_ARN,
                "AgentWorkerVersion": "test-release",
                "AgentWorkerHubDeviceTokenSecretArn": (
                    "arn:aws:secretsmanager:us-west-1:123456789012:secret:worker-token"
                ),
                "AgentWorkerDesiredCount": 1,
            }
        )

        with (
            mock.patch.dict(
                os.environ,
                {
                    "LIVEKIT_URL": "wss://livekit.example.test",
                    "ARTIFACT_CORS_ALLOWED_ORIGINS": "https://localhost:8084",
                    "COGNITO_DOMAIN_PREFIX": "marvain-cleanroom-test",
                },
                clear=True,
            ),
            mock.patch("marvain_cli.ops.run_cmd", return_value=0) as run_cmd,
        ):
            rc = sam_deploy(ctx, dry_run=True, guided=False)

        self.assertEqual(rc, 0)
        deploy_cmd = run_cmd.call_args_list[1].args[0]
        self.assertIn("LiveKitUrl=wss://livekit.example.test", deploy_cmd)
        self.assertIn("ArtifactCorsAllowedOrigins=https://localhost:8084", deploy_cmd)
        self.assertIn("CognitoDomainPrefix=marvain-cleanroom-test", deploy_cmd)

    def test_prepare_agent_worker_deployment_dry_run_is_explicit_and_non_mutating(self) -> None:
        env_cfg = {"sam": {"parameter_overrides": {}}}
        ctx = Ctx(
            config_path=Path("/tmp/marvain-cleanroom.yaml"),
            cfg={"envs": {"cleanroom": env_cfg}},
            env=ResolvedEnv(
                env="cleanroom",
                aws_profile="lsmc",
                aws_region="us-west-1",
                stack_name="marvain-cleanroom-20260712T103857Z",
                raw=env_cfg,
            ),
        )

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops.save_config_dict") as save_config,
        ):
            receipt = prepare_agent_worker_deployment(
                ctx,
                dry_run=True,
                worker_version="commit-123",
                image_tag=None,
            )

        save_config.assert_not_called()
        self.assertEqual(receipt["repository_name"], "marvain-cleanroom-20260712t103857z-agent-worker")
        self.assertEqual(receipt["packaging_stack_name"], "marvain-cleanroom-20260712T103857Z-packaging")
        self.assertEqual(
            receipt["worker_secret_name"],
            "marvain-cleanroom-20260712T103857Z/agent-worker-device-token",
        )
        self.assertEqual(receipt["openai_secret_name"], "marvain-cleanroom-20260712T103857Z/openai")
        self.assertEqual(receipt["livekit_secret_name"], "marvain-cleanroom-20260712T103857Z/livekit")
        self.assertEqual(receipt["project_tag"], "project=marvain")
        self.assertEqual(receipt["aws_region"], "us-west-1")

    def test_prepare_agent_worker_deployment_refuses_existing_config_state(self) -> None:
        env_cfg = {"sam": {"parameter_overrides": {"AgentWorkerVersion": "already-configured"}}}
        ctx = Ctx(
            config_path=Path("/tmp/marvain-cleanroom.yaml"),
            cfg={"envs": {"cleanroom": env_cfg}},
            env=ResolvedEnv(
                env="cleanroom",
                aws_profile="lsmc",
                aws_region="us-west-1",
                stack_name="marvain-cleanroom-test",
                raw=env_cfg,
            ),
        )

        with mock.patch("marvain_cli.ops._conda_preflight", return_value=0):
            with self.assertRaisesRegex(ConfigError, "refusing to overwrite existing deployment state"):
                prepare_agent_worker_deployment(
                    ctx,
                    dry_run=True,
                    worker_version="commit-123",
                    image_tag=None,
                )

    def test_publish_agent_worker_image_dry_run_uses_only_existing_pinned_deployment_config(self) -> None:
        ctx = self._existing_worker_ctx()
        commit = "b" * 40

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._resolve_exact_source_commit", return_value=commit),
            mock.patch("marvain_cli.ops.save_config_dict") as save_config,
        ):
            receipt = publish_agent_worker_image(ctx, source_commit=commit, dry_run=True)

        save_config.assert_not_called()
        self.assertTrue(receipt["dry_run"])
        self.assertEqual(receipt["source_commit"], commit)
        self.assertEqual(receipt["image_tag"], commit)
        self.assertEqual(receipt["repository_name"], "marvain-agent")

    def test_publish_agent_worker_image_refuses_nonexisting_stack_configuration(self) -> None:
        raw = {"sam": {"parameter_overrides": {"AgentWorkerVersion": "old-commit"}}}
        ctx = Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg={"envs": {"dev": raw}},
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw=raw),
        )
        commit = "b" * 40

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._resolve_exact_source_commit", return_value=commit),
            self.assertRaisesRegex(ConfigError, "sam.s3_bucket is required"),
        ):
            publish_agent_worker_image(ctx, source_commit=commit, dry_run=True)

    def test_publish_agent_worker_image_pins_digest_after_immutable_commit_build(self) -> None:
        from botocore.exceptions import ClientError

        ctx = self._existing_worker_ctx()
        commit = "b" * 40
        digest = "sha256:" + "c" * 64
        ecr = mock.Mock()
        ecr.describe_repositories.return_value = {
            "repositories": [
                {
                    "repositoryUri": "123456789012.dkr.ecr.us-west-1.amazonaws.com/marvain-agent",
                    "repositoryArn": "arn:aws:ecr:us-west-1:123456789012:repository/marvain-agent",
                    "imageTagMutability": "IMMUTABLE",
                }
            ]
        }
        ecr.list_tags_for_resource.return_value = {"tags": [{"Key": "project", "Value": "marvain"}]}
        ecr.describe_images.side_effect = [
            ClientError({"Error": {"Code": "ImageNotFoundException", "Message": "not found"}}, "DescribeImages"),
            {"imageDetails": [{"imageDigest": digest}]},
        ]
        ecr.get_authorization_token.return_value = {
            "authorizationData": [
                {
                    "authorizationToken": "QVdTOmRvY2tlci1wYXNzd29yZA==",
                    "proxyEndpoint": "https://123456789012.dkr.ecr.us-west-1.amazonaws.com",
                }
            ]
        }
        session = mock.Mock()
        session.client.return_value = ecr

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._resolve_exact_source_commit", return_value=commit),
            mock.patch("marvain_cli.ops.require_tools", return_value=[]),
            mock.patch("boto3.Session", return_value=session),
            mock.patch("marvain_cli.ops.run_cmd", return_value=0) as run_cmd,
            mock.patch("marvain_cli.ops.subprocess.run") as docker_login,
            mock.patch("marvain_cli.ops.save_config_dict") as save_config,
        ):
            receipt = publish_agent_worker_image(ctx, source_commit=commit, dry_run=False)

        self.assertFalse(receipt["dry_run"])
        self.assertEqual(receipt["image_uri"], f"123456789012.dkr.ecr.us-west-1.amazonaws.com/marvain-agent@{digest}")
        overrides = ctx.env.raw["sam"]["parameter_overrides"]
        self.assertEqual(overrides["AgentWorkerImageUri"], receipt["image_uri"])
        self.assertEqual(overrides["AgentWorkerVersion"], commit)
        save_config.assert_called_once_with(ctx.config_path, ctx.cfg)
        docker_login.assert_called_once()
        commands = [call.args[0] for call in run_cmd.call_args_list]
        self.assertTrue(any(command[:5] == ["git", "-C", mock.ANY, "worktree", "add"] for command in commands))
        self.assertTrue(any(command[:3] == ["docker", "buildx", "build"] for command in commands))
        self.assertTrue(any(command[:5] == ["git", "-C", mock.ANY, "worktree", "remove"] for command in commands))
        self.assertIn(
            ["docker", "push", f"123456789012.dkr.ecr.us-west-1.amazonaws.com/marvain-agent:{commit}"], commands
        )

    def test_publish_agent_worker_image_refuses_reused_immutable_tag(self) -> None:
        ctx = self._existing_worker_ctx()
        commit = "b" * 40
        ecr = mock.Mock()
        ecr.describe_repositories.return_value = {
            "repositories": [
                {
                    "repositoryUri": "123456789012.dkr.ecr.us-west-1.amazonaws.com/marvain-agent",
                    "repositoryArn": "arn:aws:ecr:us-west-1:123456789012:repository/marvain-agent",
                    "imageTagMutability": "IMMUTABLE",
                }
            ]
        }
        ecr.list_tags_for_resource.return_value = {"tags": [{"Key": "project", "Value": "marvain"}]}
        ecr.describe_images.return_value = {"imageDetails": [{"imageDigest": "sha256:" + "d" * 64}]}
        session = mock.Mock()
        session.client.return_value = ecr

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._resolve_exact_source_commit", return_value=commit),
            mock.patch("marvain_cli.ops.require_tools", return_value=[]),
            mock.patch("boto3.Session", return_value=session),
            mock.patch("marvain_cli.ops.run_cmd") as run_cmd,
            mock.patch("marvain_cli.ops.save_config_dict") as save_config,
            self.assertRaisesRegex(ConfigError, "already exists and is immutable"),
        ):
            publish_agent_worker_image(ctx, source_commit=commit, dry_run=False)

        run_cmd.assert_not_called()
        save_config.assert_not_called()

    def test_finalize_agent_worker_deployment_dry_run_is_non_mutating(self) -> None:
        agent_id = "11111111-1111-1111-1111-111111111111"
        device_id = "22222222-2222-2222-2222-222222222222"
        secret_arn = "arn:aws:secretsmanager:us-west-1:123456789012:secret:worker"
        env_cfg = {
            "sam": {"parameter_overrides": {"AgentWorkerHubDeviceTokenSecretArn": secret_arn}},
            "bootstrap": {"agent_id": agent_id, "device_id": device_id, "device_token": "local-token"},
            "resources": {
                "AgentWorkerClusterName": "cluster",
                "AgentWorkerServiceName": "service",
            },
        }
        ctx = Ctx(
            config_path=Path("/tmp/marvain-cleanroom.yaml"),
            cfg={"envs": {"cleanroom": env_cfg}},
            env=ResolvedEnv(
                env="cleanroom",
                aws_profile="lsmc",
                aws_region="us-west-1",
                stack_name="marvain-cleanroom-test",
                raw=env_cfg,
            ),
        )

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops.save_config_dict") as save_config,
        ):
            receipt = finalize_agent_worker_deployment(
                ctx,
                agent_id=agent_id,
                device_id=device_id,
                access_token=None,
                reconcile_only=False,
                dry_run=True,
            )

        save_config.assert_not_called()
        self.assertTrue(receipt["dry_run"])
        self.assertEqual(receipt["worker_secret_arn"], secret_arn)
        self.assertEqual(env_cfg["bootstrap"]["device_token"], "local-token")

    def test_finalize_agent_worker_deployment_rotates_audited_token_and_restarts_tagged_service(self) -> None:
        agent_id = "11111111-1111-1111-1111-111111111111"
        device_id = "22222222-2222-2222-2222-222222222222"
        secret_arn = "arn:aws:secretsmanager:us-west-1:123456789012:secret:worker"
        env_cfg = {
            "sam": {"parameter_overrides": {"AgentWorkerHubDeviceTokenSecretArn": secret_arn}},
            "bootstrap": {"agent_id": agent_id, "device_id": device_id, "device_token": "old-local-token"},
            "resources": {
                "AgentWorkerClusterName": "cluster",
                "AgentWorkerServiceName": "service",
            },
        }
        ctx = Ctx(
            config_path=Path("/tmp/marvain-cleanroom.yaml"),
            cfg={"envs": {"cleanroom": env_cfg}},
            env=ResolvedEnv(
                env="cleanroom",
                aws_profile="lsmc",
                aws_region="us-west-1",
                stack_name="marvain-cleanroom-test",
                raw=env_cfg,
            ),
        )
        secrets_manager = mock.Mock()
        secrets_manager.describe_secret.return_value = {
            "Tags": [{"Key": "project", "Value": "marvain"}],
        }
        secrets_manager.put_secret_value.return_value = {"VersionId": "version-2"}
        ecs = mock.Mock()
        ecs.describe_services.side_effect = [
            {
                "services": [
                    {
                        "serviceArn": "arn:aws:ecs:us-west-1:123456789012:service/cluster/service",
                        "tags": [{"key": "project", "value": "marvain"}],
                    }
                ]
            },
            {
                "services": [
                    {
                        "desiredCount": 1,
                        "runningCount": 1,
                        "deployments": [{"status": "PRIMARY", "rolloutState": "COMPLETED"}],
                    }
                ]
            },
        ]
        session = mock.Mock()
        session.client.side_effect = lambda name: secrets_manager if name == "secretsmanager" else ecs

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("boto3.Session", return_value=session),
            mock.patch(
                "marvain_cli.ops.hub_api_json",
                side_effect=[
                    {"device_id": device_id, "device_token": "rotated-worker-token"},
                    {"agent_id": agent_id, "persona_id": "persona-1"},
                ],
            ) as hub_call,
            mock.patch("marvain_cli.ops.resolve_user_access_token", return_value="access-token") as resolve_token,
            mock.patch("marvain_cli.ops.save_config_dict") as save_config,
        ):
            receipt = finalize_agent_worker_deployment(
                ctx,
                agent_id=agent_id,
                device_id=device_id,
                access_token=None,
                reconcile_only=False,
                dry_run=False,
                cognito_email="owner@example.test",
                password_stdin=True,
            )

        resolve_token.assert_called_once_with(
            ctx,
            access_token=None,
            cognito_email="owner@example.test",
            password_stdin=True,
            dry_run=False,
        )
        self.assertEqual(hub_call.call_count, 2)
        self.assertEqual(hub_call.call_args_list[0].kwargs["path"], f"/v1/devices/{device_id}/rotate-token")
        self.assertEqual(hub_call.call_args_list[1].kwargs["path"], f"/v1/agents/{agent_id}/personas/default")
        secrets_manager.put_secret_value.assert_called_once_with(
            SecretId=secret_arn,
            SecretString='{"device_token": "rotated-worker-token"}',
        )
        ecs.update_service.assert_called_once_with(cluster="cluster", service="service", forceNewDeployment=True)
        ecs.get_waiter.return_value.wait.assert_called_once_with(cluster="cluster", services=["service"])
        save_config.assert_called_once_with(ctx.config_path, ctx.cfg)
        self.assertNotIn("device_token", env_cfg["bootstrap"])
        self.assertEqual(env_cfg["bootstrap"]["device_token_secret_arn"], secret_arn)
        self.assertEqual(receipt["rollout_state"], "COMPLETED")

    def test_split_sql_ignores_comment_lines_and_splits(self) -> None:
        sql = """-- comment\nCREATE TABLE a(x int);\n\n-- another\nCREATE TABLE b(y int);"""
        stmts = _split_sql(sql)
        self.assertEqual(len(stmts), 2)
        self.assertTrue(stmts[0].startswith("CREATE TABLE a"))
        self.assertTrue(stmts[1].startswith("CREATE TABLE b"))

    def test_canonical_schema_splits_into_explicit_initialization_statements(self) -> None:
        statements = _split_sql(Path("sql/schema.sql").read_text(encoding="utf-8"))

        self.assertEqual(len(statements), 141)
        self.assertEqual(statements[0], "CREATE EXTENSION pgcrypto WITH SCHEMA public")
        self.assertEqual(statements[1], "CREATE EXTENSION vector WITH SCHEMA public")
        self.assertTrue(statements[-1].startswith("COMMENT ON COLUMN public.devices.provisioned_by"))

    def test_bootstrap_casts_uuid_params_for_rds_data_api(self) -> None:
        captured_sql: list[str] = []
        captured_params: list[list[dict]] = []

        def fake_rds_execute(*_args, **kwargs):
            captured_sql.append(str(kwargs.get("sql")))
            captured_params.append(kwargs.get("parameters") or [])
            idx = len(captured_sql)
            if idx == 1:
                v = "11111111-1111-1111-1111-111111111111"
            elif idx == 2:
                v = "22222222-2222-2222-2222-222222222222"
            else:
                v = "33333333-3333-3333-3333-333333333333"
            return {"records": [[{"stringValue": v}]]}

        cfg = {"envs": {"dev": {"bootstrap": {}}}}
        ctx = Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg=cfg,
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw={}),
        )

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._db_outputs", return_value=("db", "sec", "name")),
            mock.patch("marvain_cli.ops._rds_execute", side_effect=fake_rds_execute),
            mock.patch("marvain_cli.ops._eprint"),
            mock.patch("marvain_cli.ops.save_config_dict"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = bootstrap(
                ctx,
                dry_run=False,
                agent_name="Forge",
                space_name="home",
                device_name="dev",
                force=False,
            )

        self.assertEqual(rc, 0)
        self.assertTrue(any("INSERT INTO spaces" in s and "CAST(:a AS uuid)" in s for s in captured_sql))
        self.assertTrue(
            any(
                "INSERT INTO devices" in s and "CAST(:a AS uuid)" in s and "CAST(:c AS jsonb)" in s
                for s in captured_sql
            )
        )
        flattened_params = [p for params in captured_params for p in params]
        self.assertIn({"name": "c", "value": {"stringValue": '{"kind": "worker"}'}}, flattened_params)
        # Bootstrap now auto-creates agent_membership for the first user
        self.assertTrue(any("SELECT user_id FROM users" in s for s in captured_sql))
        self.assertTrue(any("INSERT INTO agent_memberships" in s for s in captured_sql))

    def test_bootstrap_registers_secret_backed_worker_token_without_exposing_plaintext(self) -> None:
        import hashlib

        token = "worker-token-must-not-be-printed"
        secret_arn = "arn:aws:secretsmanager:us-west-1:123456789012:secret:cleanroom-worker"
        captured_params: list[list[dict]] = []
        identifiers = iter(
            [
                "11111111-1111-1111-1111-111111111111",
                "22222222-2222-2222-2222-222222222222",
                "33333333-3333-3333-3333-333333333333",
                "44444444-4444-4444-4444-444444444444",
            ]
        )

        def fake_rds_execute(*_args, **kwargs):
            captured_params.append(kwargs.get("parameters") or [])
            if str(kwargs.get("sql", "")).startswith("SELECT user_id"):
                return {"records": []}
            return {"records": [[{"stringValue": next(identifiers)}]]}

        env_cfg = {
            "sam": {"parameter_overrides": {"AgentWorkerHubDeviceTokenSecretArn": secret_arn}},
            "bootstrap": {},
        }
        cfg = {"envs": {"cleanroom": env_cfg}}
        ctx = Ctx(
            config_path=Path("/tmp/marvain-cleanroom.yaml"),
            cfg=cfg,
            env=ResolvedEnv(
                env="cleanroom",
                aws_profile="lsmc",
                aws_region="us-west-1",
                stack_name="marvain-cleanroom-test",
                raw=env_cfg,
            ),
        )
        stdout = io.StringIO()

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._db_outputs", return_value=("db", "sec", "name")),
            mock.patch("marvain_cli.ops._fetch_secret_json", return_value={"device_token": token}),
            mock.patch("marvain_cli.ops._rds_execute", side_effect=fake_rds_execute),
            mock.patch("marvain_cli.ops._eprint"),
            mock.patch("marvain_cli.ops.save_config_dict"),
            contextlib.redirect_stdout(stdout),
        ):
            rc = bootstrap(
                ctx,
                dry_run=False,
                agent_name="Forge",
                space_name="home",
                device_name="worker",
                force=False,
                worker_device_token=True,
            )

        self.assertEqual(rc, 0)
        self.assertNotIn(token, stdout.getvalue())
        bootstrap_config = cfg["envs"]["cleanroom"]["bootstrap"]
        self.assertEqual(bootstrap_config["device_token_secret_arn"], secret_arn)
        self.assertNotIn("device_token", bootstrap_config)
        expected_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        flattened_params = [parameter for parameters in captured_params for parameter in parameters]
        self.assertIn({"name": "h", "value": {"stringValue": expected_hash}}, flattened_params)

    def test_examples_create_creates_agent_space_device_and_seeds_memories(self) -> None:
        captured_sql: list[str] = []
        captured_params: list[list[dict]] = []

        def fake_rds_execute(*_args, **kwargs):
            captured_sql.append(str(kwargs.get("sql")))
            captured_params.append(kwargs.get("parameters") or [])
            idx = len(captured_sql)
            if idx == 1:
                v = "aa111111-1111-1111-1111-111111111111"
            elif idx == 2:
                v = "bb222222-2222-2222-2222-222222222222"
            elif idx == 3:
                v = "cc333333-3333-3333-3333-333333333333"
            else:
                v = "dd444444-4444-4444-4444-444444444444"
            return {"records": [[{"stringValue": v}]]}

        cfg = {"envs": {"dev": {}}}
        ctx = Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg=cfg,
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw={}),
        )

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._db_outputs", return_value=("db", "sec", "name")),
            mock.patch("marvain_cli.ops._rds_execute", side_effect=fake_rds_execute),
            mock.patch("marvain_cli.ops._eprint"),
            mock.patch("marvain_cli.ops.save_config_dict") as mock_save,
            contextlib.redirect_stdout(io.StringIO()) as stdout,
        ):
            rc = examples_create(
                ctx,
                dry_run=False,
                agent_name="example-agent",
                space_name="example-space",
                device_name="test-dev",
                seed_memories=True,
            )

        self.assertEqual(rc, 0)
        # Verify agent, space, device creation SQL
        self.assertTrue(any("INSERT INTO agents" in s for s in captured_sql))
        self.assertTrue(any("INSERT INTO spaces" in s and "CAST(:a AS uuid)" in s for s in captured_sql))
        self.assertTrue(
            any(
                "INSERT INTO devices" in s and "CAST(:a AS uuid)" in s and "CAST(:c AS jsonb)" in s
                for s in captured_sql
            )
        )
        flattened_params = [p for params in captured_params for p in params]
        self.assertIn({"name": "c", "value": {"stringValue": '{"kind": "worker"}'}}, flattened_params)
        # Verify membership creation
        self.assertTrue(any("SELECT user_id FROM users" in s for s in captured_sql))
        self.assertTrue(any("INSERT INTO agent_memberships" in s for s in captured_sql))
        # Verify 3 example memories were seeded (without embeddings since no OpenAISecretArn)
        mem_inserts = [s for s in captured_sql if "INSERT INTO memories" in s]
        self.assertEqual(len(mem_inserts), 3)
        # Verify config bootstrap was updated
        mock_save.assert_called_once()
        self.assertEqual(cfg["envs"]["dev"]["bootstrap"]["agent_id"], "aa111111-1111-1111-1111-111111111111")
        self.assertEqual(cfg["envs"]["dev"]["bootstrap"]["device_name"], "test-dev")
        self.assertIn("device_token", cfg["envs"]["dev"]["bootstrap"])
        # Verify JSON output
        import json

        output = json.loads(stdout.getvalue())
        self.assertEqual(output["agent_name"], "example-agent")
        self.assertEqual(output["space_name"], "example-space")
        self.assertEqual(output["device_name"], "test-dev")
        self.assertTrue(output["membership_created"])
        self.assertEqual(output["memories_seeded"], 3)

    def test_sam_logs_since_uses_start_time_flag(self) -> None:
        emitted: list[str] = []

        def cap(msg: str) -> None:
            emitted.append(msg)

        ctx = Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg={"envs": {"dev": {}}},
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw={}),
        )

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._eprint", side_effect=cap),
        ):
            rc = sam_logs(ctx, dry_run=True, functions=["HubApiFunction"], tail=False, since="10m")
        self.assertEqual(rc, 0)
        joined = "\n".join(emitted)
        self.assertIn(" sam logs ", joined)
        self.assertIn(" -s ", joined)
        self.assertIn("10min ago", joined)
        self.assertNotIn("--since", joined)

    def test_sam_logs_default_dry_run_does_not_use_name_flag(self) -> None:
        emitted: list[str] = []

        def cap(msg: str) -> None:
            emitted.append(msg)

        ctx = Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg={"envs": {"dev": {}}},
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw={}),
        )

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._eprint", side_effect=cap),
        ):
            rc = sam_logs(ctx, dry_run=True, functions=None, tail=False, since=None)
        self.assertEqual(rc, 0)
        joined = "\n".join(emitted)
        self.assertIn(" sam logs ", joined)
        self.assertNotIn("--name", joined)

    def test_init_db_dry_run_uses_only_canonical_schema_by_default(self) -> None:
        emitted: list[str] = []

        def cap(msg: str) -> None:
            emitted.append(msg)

        ctx = Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg={"envs": {"dev": {}}},
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw={}),
        )

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._eprint", side_effect=cap),
        ):
            rc = init_db(ctx, dry_run=True, sql_file=None)

        self.assertEqual(rc, 0)
        joined = "\n".join(emitted)
        self.assertIn("initialize the database", joined)
        self.assertIn("sql/schema.sql", joined)
        self.assertEqual(joined.count("sql/schema.sql"), 1)
        self.assertNotIn("sql/0", joined)

    def test_init_db_rejects_missing_explicit_schema_file(self) -> None:
        ctx = Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg={"envs": {"dev": {}}},
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw={}),
        )

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            self.assertRaisesRegex(ConfigError, "Schema file does not exist"),
        ):
            init_db(ctx, dry_run=True, sql_file="/tmp/does-not-exist-marvain-schema.sql")

    def test_hub_claim_first_owner_dry_run_emits_http_request_without_leaking_token(self) -> None:
        emitted: list[str] = []

        def cap(msg: str) -> None:
            emitted.append(msg)

        ctx = Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg={"envs": {"dev": {"resources": {"HubRestApiBase": "https://example.com/dev"}}}},
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw={}),
        )

        with mock.patch("marvain_cli.ops._eprint", side_effect=cap):
            out = hub_claim_first_owner(
                ctx,
                agent_id="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                access_token="abcdef1234567890",
                hub_rest_api_base=None,
                dry_run=True,
            )

        self.assertEqual(out, {})
        joined = "\n".join(emitted)
        self.assertIn(
            "HTTP POST https://example.com/dev/v1/agents/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/claim_owner", joined
        )
        self.assertIn("Authorization: Bearer abcdef...", joined)
        self.assertNotIn("abcdef1234567890", joined)

    def test_cognito_create_user_dry_run_uses_configured_pool_id(self) -> None:
        emitted: list[str] = []

        def cap(msg: str) -> None:
            emitted.append(msg)

        ctx = Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg={"envs": {"dev": {"resources": {"CognitoUserPoolId": "pool-123"}}}},
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw={}),
        )

        with mock.patch("marvain_cli.ops._eprint", side_effect=cap):
            data = cognito_create_user(ctx, email="x@example.com", dry_run=True)

        self.assertEqual(data, {"Username": "x@example.com", "dry_run": True})
        joined = "\n".join(emitted)
        self.assertIn("Creating Cognito user: x@example.com in pool pool-123", joined)
        self.assertIn("[DRY RUN] cognito-idp.admin_create_user", joined)

    def test_get_user_pool_id_requires_config_and_does_not_fallback(self) -> None:
        ctx = Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg={"envs": {"dev": {"resources": {}}}},
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw={}),
        )

        with mock.patch("marvain_cli.ops.aws_stack_outputs", side_effect=AssertionError("should not be called")):
            with self.assertRaisesRegex(ConfigError, "CognitoUserPoolId not found in config"):
                _get_user_pool_id(ctx)


class TestGuiLifecycle(unittest.TestCase):
    """Unit tests for GUI lifecycle management functions."""

    def _make_ctx(self) -> Ctx:
        """Create a minimal test context with resources for GUI tests."""
        return Ctx(
            config_path=Path("/tmp/marvain.yaml"),
            cfg={
                "envs": {
                    "dev": {
                        "sam": {"parameter_overrides": {
                            "PlannerModel": "gpt-4.1-mini", "AuthAllowedEmailDomains": "example.test",
                        }},
                        "resources": {
                            "DbClusterArn": "arn:aws:rds:us-east-1:123456789012:cluster:test",
                            "DbSecretArn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:test",
                            "DbName": "testdb",
                            "CognitoUserPoolId": "us-east-1_test",
                            "CognitoAppClientId": "testclientid",
                            "CognitoDomain": "test.auth.us-east-1.amazoncognito.com",
                            "OAuthTransactionsTableName": "test-oauth-transactions",
                            "LiveKitUrl": "wss://livekit.example.test",
                            "LiveKitAgentName": "test-agent",
                            "SessionSecretArn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:session",
                            "OpenAISecretArn": OPENAI_SECRET_ARN,
                        },
                    }
                }
            },
            env=ResolvedEnv(env="dev", aws_profile="p", aws_region="r", stack_name="s", raw={}),
        )

    def test_pid_file_path_is_in_repo_root(self) -> None:
        """PID file should be in repo root with expected filename."""
        pid_file = _get_gui_pid_file()
        self.assertEqual(pid_file.name, GUI_PID_FILENAME)
        self.assertTrue(pid_file.parent.exists())

    def test_log_file_path_is_in_repo_root(self) -> None:
        """Log file should be in repo root with expected filename."""
        log_file = _get_gui_log_file()
        self.assertEqual(log_file.name, GUI_LOG_FILENAME)
        self.assertTrue(log_file.parent.exists())

    def test_tapdb_runtime_config_requires_an_explicit_local_binding(self) -> None:
        with mock.patch.dict(os.environ, MARVAIN_TAPDB_CONFIG_PATH=""):
            with self.assertRaisesRegex(ConfigError, "MARVAIN_TAPDB_CONFIG_PATH"):
                _tapdb_runtime_config()
        with tempfile.NamedTemporaryFile() as config:
            with mock.patch.dict(os.environ, MARVAIN_TAPDB_CONFIG_PATH=config.name):
                self.assertEqual(_tapdb_runtime_config(), Path(config.name).resolve())

    def test_write_and_read_pid_file(self) -> None:
        """Test PID file write/read/remove cycle."""
        test_pid = 99999
        try:
            _write_pid_file(test_pid)
            read_pid = _read_pid_file()
            self.assertEqual(read_pid, test_pid)
        finally:
            _remove_pid_file()
        # After removal, should return None
        self.assertIsNone(_read_pid_file())

    def test_read_pid_file_returns_none_when_missing(self) -> None:
        """Read should return None when PID file doesn't exist."""
        _remove_pid_file()  # Ensure it's gone
        self.assertIsNone(_read_pid_file())

    def test_is_process_running_false_for_nonexistent_pid(self) -> None:
        """Should return False for a PID that doesn't exist."""
        # Use a very high PID that's unlikely to exist
        self.assertFalse(_is_process_running(999999999))

    def test_is_port_in_use_false_for_unused_port(self) -> None:
        """Should return False for a port that's not in use."""
        # Use a random high port that's unlikely to be in use
        import random

        unused_port = random.randint(50000, 60000)
        self.assertFalse(_is_port_in_use(unused_port))

    def test_gui_status_dry_run_emits_message(self) -> None:
        """gui_status with dry_run should emit a message and return 0."""
        emitted: list[str] = []
        ctx = self._make_ctx()

        with mock.patch("marvain_cli.ops._eprint", side_effect=lambda m: emitted.append(m)):
            rc = gui_status(ctx, dry_run=True, port=GUI_DEFAULT_PORT)

        self.assertEqual(rc, 0)
        self.assertTrue(any("[dry-run]" in m for m in emitted))

    def test_gui_stop_dry_run_emits_message(self) -> None:
        """gui_stop with dry_run should emit a message and return 0."""
        emitted: list[str] = []
        ctx = self._make_ctx()

        with mock.patch("marvain_cli.ops._eprint", side_effect=lambda m: emitted.append(m)):
            rc = gui_stop(ctx, dry_run=True, port=GUI_DEFAULT_PORT)

        self.assertEqual(rc, 0)
        self.assertTrue(any("[dry-run]" in m for m in emitted))

    def test_gui_start_dry_run_emits_command(self) -> None:
        """gui_start with dry_run should emit the uvicorn command."""
        emitted: list[str] = []
        ctx = self._make_ctx()

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._is_port_in_use", return_value=False),
            mock.patch("marvain_cli.ops._eprint", side_effect=lambda m: emitted.append(m)),
            mock.patch("pathlib.Path.exists", return_value=True),
        ):
            rc = gui_start(ctx, dry_run=True, host=GUI_DEFAULT_HOST, port=GUI_DEFAULT_PORT, reload=True)

        self.assertEqual(rc, 0)
        joined = "\n".join(emitted)
        self.assertIn("[dry-run]", joined)
        self.assertIn("uvicorn", joined)

    def test_gui_start_requires_explicit_session_secret_source(self) -> None:
        """GUI start must not create local-only WS session secrets."""
        emitted: list[str] = []
        ctx = self._make_ctx()
        ctx.cfg["envs"]["dev"]["resources"].pop("SessionSecretArn")

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._is_port_in_use", return_value=False),
            mock.patch("marvain_cli.ops._eprint", side_effect=lambda m: emitted.append(m)),
            mock.patch("pathlib.Path.exists", return_value=True),
            mock.patch("marvain_cli.ops._tapdb_runtime_config", return_value=Path("/test-tapdb.json")),
            mock.patch("marvain_cli.ops._fetch_secret_json", return_value={"api_key": "test-openai-key"}),
            mock.patch.dict(os.environ, {
                "SESSION_SECRET_KEY": "", "SESSION_SECRET_ARN": "", "PUBLIC_BASE_URL": "https://testserver",
            }),
        ):
            rc = gui_start(ctx, dry_run=False, host=GUI_DEFAULT_HOST, port=GUI_DEFAULT_PORT, reload=True, https=False)

        self.assertEqual(rc, 2)
        self.assertIn("SESSION_SECRET_ARN or SESSION_SECRET_KEY is required", "\n".join(emitted))

    def test_gui_start_configures_openai_memory_classifier(self) -> None:
        ctx = self._make_ctx()
        process = mock.Mock(pid=1234)

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._is_port_in_use", return_value=False),
            mock.patch("marvain_cli.ops._tapdb_runtime_config", return_value=Path("/test-tapdb.json")),
            mock.patch("marvain_cli.ops._fetch_secret_json", return_value={"api_key": "test-openai-key"}),
            mock.patch.dict(os.environ, {"PUBLIC_BASE_URL": "https://testserver"}),
            mock.patch("marvain_cli.ops.subprocess.Popen", return_value=process) as popen,
            mock.patch("marvain_cli.ops._write_pid_file"),
            mock.patch("builtins.open", mock.mock_open()),
        ):
            rc = gui_start(ctx, dry_run=False, port=GUI_DEFAULT_PORT, reload=False, https=False)

        self.assertEqual(rc, 0)
        child_env = popen.call_args.kwargs["env"]
        self.assertEqual(child_env["MARVAIN_MEMORY_CLASSIFIER_PROVIDER"], "openai")
        self.assertEqual(child_env["MARVAIN_MEMORY_CLASSIFIER_MODEL"], "gpt-4.1-mini")
        self.assertEqual(child_env["OPENAI_API_KEY"], "test-openai-key")

    def test_gui_start_detects_port_conflict(self) -> None:
        """gui_start should fail when port is already in use."""
        emitted: list[str] = []
        ctx = self._make_ctx()

        with (
            mock.patch("marvain_cli.ops._conda_preflight", return_value=0),
            mock.patch("marvain_cli.ops._is_port_in_use", return_value=True),
            mock.patch("marvain_cli.ops._get_pid_on_port", return_value=12345),
            mock.patch("marvain_cli.ops._eprint", side_effect=lambda m: emitted.append(m)),
            mock.patch("pathlib.Path.exists", return_value=True),
        ):
            rc = gui_start(ctx, dry_run=False, host=GUI_DEFAULT_HOST, port=GUI_DEFAULT_PORT, reload=True)

        self.assertEqual(rc, 1)
        joined = "\n".join(emitted)
        self.assertIn("already in use", joined)
        self.assertIn("12345", joined)

    def test_gui_logs_dry_run_emits_tail_command(self) -> None:
        """gui_logs with dry_run should emit the tail command."""
        emitted: list[str] = []
        ctx = self._make_ctx()

        with mock.patch("marvain_cli.ops._eprint", side_effect=lambda m: emitted.append(m)):
            rc = gui_logs(ctx, dry_run=True, follow=False, lines=50)

        self.assertEqual(rc, 0)
        joined = "\n".join(emitted)
        self.assertIn("[dry-run]", joined)
        self.assertIn("tail", joined)

    def test_gui_logs_follow_dry_run_emits_tail_f(self) -> None:
        """gui_logs with follow=True should use tail -f."""
        emitted: list[str] = []
        ctx = self._make_ctx()

        with mock.patch("marvain_cli.ops._eprint", side_effect=lambda m: emitted.append(m)):
            rc = gui_logs(ctx, dry_run=True, follow=True, lines=50)

        self.assertEqual(rc, 0)
        joined = "\n".join(emitted)
        self.assertIn("tail -f", joined)

    def test_gui_restart_dry_run_emits_message(self) -> None:
        """gui_restart with dry_run should emit a message and return 0."""
        emitted: list[str] = []
        ctx = self._make_ctx()

        with mock.patch("marvain_cli.ops._eprint", side_effect=lambda m: emitted.append(m)):
            rc = gui_restart(ctx, dry_run=True, host=GUI_DEFAULT_HOST, port=GUI_DEFAULT_PORT, reload=True)

        self.assertEqual(rc, 0)
        self.assertTrue(any("[dry-run]" in m for m in emitted))

    def test_default_constants_have_expected_values(self) -> None:
        """Verify default constants are set correctly."""
        self.assertEqual(GUI_DEFAULT_HOST, "localhost")
        self.assertEqual(GUI_DEFAULT_PORT, 8084)
        self.assertEqual(GUI_PID_FILENAME, ".marvain-gui.pid")
        self.assertEqual(GUI_LOG_FILENAME, ".marvain-gui.log")


class TestDeviceDetection(unittest.TestCase):
    """Tests for USB and direct-attach device detection."""

    def test_detect_local_devices_returns_list(self) -> None:
        """detect_local_devices should return a list."""
        from marvain_cli.ops import detect_local_devices

        devices = detect_local_devices()
        self.assertIsInstance(devices, list)

    def test_detected_device_has_required_fields(self) -> None:
        """DetectedDevice should have all required fields."""
        from marvain_cli.ops import DetectedDevice

        device = DetectedDevice(
            device_type="video",
            name="Test Camera",
            path="/dev/video0",
            connection_type="usb",
        )
        self.assertEqual(device.device_type, "video")
        self.assertEqual(device.name, "Test Camera")
        self.assertEqual(device.path, "/dev/video0")
        self.assertEqual(device.connection_type, "usb")
        self.assertIsNone(device.vendor_id)
        self.assertIsNone(device.product_id)
        self.assertIsNone(device.serial)

    def test_list_detected_devices_filters_by_type(self) -> None:
        """list_detected_devices should filter by device_type."""
        from marvain_cli.ops import list_detected_devices

        # Get all devices (verify no error)
        list_detected_devices()

        # Filter by video
        video_devices = list_detected_devices(device_type="video")
        for d in video_devices:
            self.assertEqual(d["device_type"], "video")

        # Filter by audio_input
        audio_devices = list_detected_devices(device_type="audio_input")
        for d in audio_devices:
            self.assertEqual(d["device_type"], "audio_input")

    def test_list_detected_devices_filters_by_connection(self) -> None:
        """list_detected_devices should filter by connection_type."""
        from marvain_cli.ops import list_detected_devices

        # Filter by usb
        usb_devices = list_detected_devices(connection_type="usb")
        for d in usb_devices:
            self.assertEqual(d["connection_type"], "usb")

        # Filter by direct
        direct_devices = list_detected_devices(connection_type="direct")
        for d in direct_devices:
            self.assertEqual(d["connection_type"], "direct")

    def test_list_detected_devices_returns_dicts(self) -> None:
        """list_detected_devices should return list of dicts with expected keys."""
        from marvain_cli.ops import list_detected_devices

        devices = list_detected_devices()
        for d in devices:
            self.assertIsInstance(d, dict)
            self.assertIn("device_type", d)
            self.assertIn("name", d)
            self.assertIn("path", d)
            self.assertIn("connection_type", d)

    def test_detect_serial_ports_finds_patterns(self) -> None:
        """_detect_serial_ports should check common serial port patterns."""
        from marvain_cli.ops import _detect_serial_ports

        # This test just verifies the function runs without error
        # Actual detection depends on hardware
        ports = _detect_serial_ports()
        self.assertIsInstance(ports, list)

    def test_detect_video_devices_runs_without_error(self) -> None:
        """_detect_video_devices should run without error."""
        from marvain_cli.ops import _detect_video_devices

        devices = _detect_video_devices()
        self.assertIsInstance(devices, list)

    def test_detect_audio_devices_runs_without_error(self) -> None:
        """_detect_audio_devices should run without error."""
        from marvain_cli.ops import _detect_audio_devices

        devices = _detect_audio_devices()
        self.assertIsInstance(devices, list)

    def test_get_linux_video_connection_type_returns_valid_type(self) -> None:
        """_get_linux_video_connection_type should return 'usb' or 'direct'."""
        from marvain_cli.ops import _get_linux_video_connection_type

        # Test with a non-existent device path (should return 'direct' as fallback)
        result = _get_linux_video_connection_type("/dev/video999")
        self.assertIn(result, ["usb", "direct"])

    def test_get_linux_video_connection_type_usb_path_detection(self) -> None:
        """_get_linux_video_connection_type should detect USB from sysfs path."""
        import os
        import tempfile

        from marvain_cli.ops import _get_linux_video_connection_type

        # Create a mock sysfs structure with USB in the path
        with tempfile.TemporaryDirectory() as tmpdir:
            # Mock: /sys/class/video4linux/video0/device -> .../usb1/...
            video_dir = os.path.join(tmpdir, "sys", "class", "video4linux", "video0")
            usb_device_dir = os.path.join(tmpdir, "sys", "devices", "pci0000:00", "usb1", "1-2", "1-2:1.0")
            os.makedirs(video_dir, exist_ok=True)
            os.makedirs(usb_device_dir, exist_ok=True)

            # Create symlink: video0/device -> usb device path
            device_link = os.path.join(video_dir, "device")
            os.symlink(usb_device_dir, device_link)

            # Patch the sysfs base path for testing
            with (
                mock.patch("marvain_cli.ops.os.path.exists") as mock_exists,
                mock.patch("marvain_cli.ops.os.path.realpath") as mock_realpath,
            ):
                mock_exists.return_value = True
                # Simulate USB device path
                mock_realpath.return_value = "/sys/devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0"

                result = _get_linux_video_connection_type("/dev/video0")
                self.assertEqual(result, "usb")

    def test_get_linux_video_connection_type_non_usb_path(self) -> None:
        """_get_linux_video_connection_type should return 'direct' for non-USB devices."""
        from marvain_cli.ops import _get_linux_video_connection_type

        # Patch to simulate a PCI device (no 'usb' in path)
        with (
            mock.patch("marvain_cli.ops.os.path.exists") as mock_exists,
            mock.patch("marvain_cli.ops.os.path.realpath") as mock_realpath,
            mock.patch("marvain_cli.ops.os.path.islink") as mock_islink,
        ):
            mock_exists.return_value = True
            mock_islink.return_value = False
            # Simulate PCI device path (no 'usb' in path)
            mock_realpath.return_value = "/sys/devices/pci0000:00/0000:00:02.0/drm/card0"

            result = _get_linux_video_connection_type("/dev/video0")
            self.assertEqual(result, "direct")


if __name__ == "__main__":
    unittest.main()
