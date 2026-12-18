from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime
from enum import Enum
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cli_core_yo import output
from cli_core_yo.registry import Plan
from cli_core_yo.runtime import get_context
from click import ClickException
from typer import Argument, Exit, Option, confirm

from marvain_cli._registry import (
    EXEMPT,
    EXEMPT_MUTATING,
    MARVAIN_AWS_TAG,
    MARVAIN_SAM_TAG,
    CommandPlan,
    apply_plan,
    register_command,
    register_group_commands,
    required_policy,
)
from marvain_cli.config import ConfigError, find_config_path, render_config_yaml, sanitize_name_for_stack
from marvain_cli.ops import (
    GUI_DEFAULT_HOST,
    GUI_DEFAULT_PORT,
    Ctx,
    agent_export,
    agent_logs,
    agent_rebuild,
    agent_restart,
    agent_start,
    agent_status,
    agent_stop,
    bootstrap,
    cognito_create_user,
    cognito_delete_user,
    cognito_get_user,
    cognito_list_users,
    cognito_set_password,
    doctor,
    examples_create,
    finalize_agent_worker_deployment,
    gui_logs,
    gui_restart,
    gui_start,
    gui_status,
    gui_stop,
    hub_claim_first_owner,
    hub_grant_membership,
    hub_list_memberships,
    hub_register_device,
    hub_revoke_membership,
    hub_update_membership,
    init_db,
    init_tapdb,
    load_ctx,
    monitor_outputs,
    monitor_status,
    prepare_agent_worker_deployment,
    publish_agent_worker_image,
    read_password_stdin,
    sam_build,
    sam_build_simple,
    sam_deploy,
    sam_logs,
    status,
    teardown,
)

if TYPE_CHECKING:
    from cli_core_yo.registry import CommandRegistry
    from cli_core_yo.spec import CliSpec


def _invocation(name: str) -> str | None:
    value = get_context().invocation.get(name)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _load() -> Ctx:
    try:
        return load_ctx(
            config_override=_invocation("config_path"),
            env=_invocation("env"),
            profile=_invocation("profile"),
            region=_invocation("region"),
            stack=_invocation("stack"),
        )
    except ConfigError as exc:
        raise ClickException(str(exc)) from exc


def _exit(code: int) -> None:
    raise Exit(code=int(code))


def _json(data: object) -> None:
    if get_context().json_mode:
        output.emit_json(data)
        return
    output.print_text(json.dumps(data, indent=2, sort_keys=True, default=str))


def _plan_operation(operation: Callable[..., int], *args: Any, **options: Any) -> CommandPlan:
    """Keep the operation's local preview and defer execution to cli-core's apply phase."""
    context = get_context()
    if context.dry_run:
        code = operation(*args, dry_run=True, **options)
        if code:
            _exit(code)
    return Plan(
        partial(operation, *args, dry_run=False, **options),
        {"command": " ".join(context.command_path)},
    )


def _plan_receipt(
    operation: Callable[..., dict[str, Any]],
    ctx: Ctx,
    *,
    report: Callable[[dict[str, Any]], None] = _json,
    **options: Any,
) -> CommandPlan:
    """Only the operation's public dry-run receipt may appear in the preview."""
    preview = operation(ctx, dry_run=True, **options) if get_context().dry_run else {}

    def execute() -> None:
        report(operation(ctx, dry_run=False, **options))

    return Plan(execute, preview)


def _plan_setting(operation: Callable[..., None], label: str, **options: str) -> CommandPlan:
    ctx = _load()

    def update(*, dry_run: bool) -> None:
        try:
            operation(ctx, dry_run=dry_run, **options)
        except (ConfigError, OSError) as exc:
            raise ClickException(str(exc)) from exc

    def execute() -> None:
        update(dry_run=False)
        output.detail(f"Set {label} in {ctx.config_path}")

    if get_context().dry_run:
        update(dry_run=True)
    return Plan(execute, {"Would set": f"{label} in {ctx.config_path}"})


def deployment_inspect(
    target_profile: str = Option(..., "--target-profile", help="Explicit AWS profile for the selected target."),
    target_region: str = Option(..., "--target-region", help="Explicit AWS region for the selected target."),
    stack_name: str | None = Option(None, "--stack-name", help="Exact Marvain stack name, if already selected."),
) -> None:
    """Inspect the selected deployment account and region without changing resources."""
    from marvain_cli.deployment import inspect_target

    try:
        result = inspect_target(profile=target_profile, region=target_region, stack_name=stack_name)
    except (ConfigError, ValueError) as exc:
        raise ClickException(str(exc)) from exc
    _json(result)
    if result.get("errors"):
        raise Exit(code=1)


def deployment_source_inputs(
    source_config: str = Option(..., "--source-config", help="Absolute path to the source Marvain config."),
    source_env: str = Option(..., "--source-env", help="Explicit source environment."),
    livekit_url_source: str = Option(..., "--livekit-url-source", help="Select parameter_overrides or resources."),
    source_profile: str = Option(..., "--source-profile", help="Explicit source AWS profile."),
    source_region: str = Option(..., "--source-region", help="Explicit source AWS region."),
) -> None:
    """Show selected source secret ARNs and LiveKit URL without secret values."""
    from marvain_cli.deployment import source_inputs
    try:
        _json(source_inputs(source_config=source_config, source_env=source_env, livekit_url_source=livekit_url_source, source_profile=source_profile, source_region=source_region))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_launch_builder(
    public_key: str = Option(..., "--public-key", help="Absolute path to the selected ed25519 public key."),
    ssh_cidr: str = Option(..., "--ssh-cidr", help="Selected operator IPv4 /32."),
) -> None:
    """Create the selected isolated builder and image prerequisites."""
    from marvain_cli.deployment import launch_builder
    try:
        _json(launch_builder(ctx=_load(), public_key_path=public_key, ssh_cidr=ssh_cidr))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_live_occupancy() -> None:
    """Report current LiveKit occupancy before changing a live responder."""
    from marvain_cli.deployment import live_occupancy

    try:
        _json(live_occupancy(ctx=_load()))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_room_dispatches(room: str = Option(..., "--room", help="Exact LiveKit room from Live Session.")) -> None:
    """Read the LiveKit job and assigned worker for a single room."""
    from marvain_cli.deployment import room_dispatches

    try:
        _json(room_dispatches(ctx=_load(), room=room))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_worker_logs(
    since_minutes: int = Option(..., "--since-minutes", min=1, help="Read worker logs from this many minutes ago."),
) -> None:
    """Read hosted responder logs for the selected stack."""
    from marvain_cli.deployment import worker_logs
    try:
        _json(worker_logs(ctx=_load(), since_minutes=since_minutes))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_builder_status() -> None:
    """Read the prerequisite stack status and returned builder outputs."""
    from marvain_cli.deployment import builder_status
    try:
        _json(builder_status(ctx=_load()))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_complete_target(
    source_config: str = Option(..., "--source-config"), source_env: str = Option(..., "--source-env"),
    source_profile: str = Option(..., "--source-profile"), source_region: str = Option(..., "--source-region"),
    livekit_url_source: str = Option(..., "--livekit-url-source"),
    worker_desired_count: int = Option(..., "--worker-desired-count"),
) -> None:
    """Complete selected target prerequisites and copy the selected credentials."""
    from marvain_cli.deployment import complete_target
    try:
        _json(complete_target(ctx=_load(), source_config=source_config, source_env=source_env,
                              source_profile=source_profile, source_region=source_region,
                              livekit_url_source=livekit_url_source, worker_desired_count=worker_desired_count))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_publish_image(
    target_profile: str = Option(..., "--target-profile"), target_region: str = Option(..., "--target-region"),
    repository_uri: str = Option(..., "--repository-uri"), release_version: str = Option(..., "--release-version"),
    source_dir: str = Option(..., "--source-dir"), builder_instance_id: str = Option(..., "--builder-instance-id"),
    image_kind: str = Option(..., "--image-kind"),
) -> None:
    """Publish a final tagged worker or dot image on the selected EC2 builder."""
    from marvain_cli.deployment import publish_image
    try:
        _json(publish_image(profile=target_profile, region=target_region, repository_uri=repository_uri,
                            release_version=release_version, source_dir=source_dir,
                            builder_instance_id=builder_instance_id, image_kind=image_kind))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_create_dot_edge() -> None:
    """Create the selected dot edge with its runtime explicitly disabled."""
    from marvain_cli.deployment import deploy_dot_disabled
    try:
        _json(deploy_dot_disabled(ctx=_load()))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_dot_status() -> None:
    """Read the selected dot stack status and outputs."""
    from marvain_cli.deployment import dot_status
    try:
        _json(dot_status(ctx=_load()))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_repair_builder_push() -> None:
    """Update the selected builder role for ECR manifest access."""
    from marvain_cli.deployment import repair_builder_push
    try:
        _json(repair_builder_push(ctx=_load()))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_publish_built_image(
    target_profile: str = Option(..., "--target-profile"), target_region: str = Option(..., "--target-region"),
    repository_uri: str = Option(..., "--repository-uri"), release_version: str = Option(..., "--release-version"),
    builder_instance_id: str = Option(..., "--builder-instance-id"),
) -> None:
    """Push the already-built final image tag on its selected EC2 builder."""
    from marvain_cli.deployment import publish_built_image
    try:
        _json(publish_built_image(profile=target_profile, region=target_region, repository_uri=repository_uri,
                                  release_version=release_version, builder_instance_id=builder_instance_id))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_create_bootstrap_network() -> None:
    """Create narrow selected-builder connectivity for owner TapDB setup."""
    from marvain_cli.deployment import create_bootstrap_network
    try:
        _json(create_bootstrap_network(ctx=_load()))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_update_bootstrap_access(
    runtime_secret_arn: str = Option(..., "--runtime-secret-arn", help="TapDB runtime secret ARN."),
    execution_role_arn: str | None = Option(None, "--execution-role-arn", help="Approved CloudFormation service role."),
) -> CommandPlan:
    """Allow the existing EC2 builder to read the selected runtime secret via its bootstrap stack."""
    from marvain_cli.deployment import update_bootstrap_access

    ctx = _load()

    def execute() -> None:
        try:
            _json(update_bootstrap_access(
                ctx=ctx, runtime_secret_arn=runtime_secret_arn, execution_role_arn=execution_role_arn,
            ))
        except (ConfigError, OSError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "action": "update existing TapDB bootstrap secret access"})


def deployment_bootstrap_network_status() -> None:
    """Read the selected TapDB bootstrap network stack's controlling status."""
    from marvain_cli.deployment import bootstrap_network_status
    try:
        _json(bootstrap_network_status(ctx=_load()))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


class CanonicalStage(str, Enum):
    login = "login"
    schema = "schema"
    seed = "seed"
    research = "research"


def deployment_initialize_canonical(
    target_profile: str = Option(..., "--target-profile"),
    target_region: str = Option(..., "--target-region"),
    host: str = Option(..., "--host"),
    port: int = Option(..., "--port"),
    database: str = Option(..., "--database"),
    secret_arn: str = Option(..., "--secret-arn", help="TapDB operator secret ARN."),
    runtime_secret_arn: str = Option(..., "--runtime-secret-arn", help="TapDB runtime secret ARN."),
    runtime_username: str = Option(..., "--runtime-username", help="TapDB runtime database user."),
    dot_tenant_id: str | None = Option(None, "--dot-tenant-id", help="Agent UUID for the dedicated Dot runtime role."),
    builder_instance_id: str = Option(..., "--builder-instance-id"),
    registry_root: str = Option(..., "--registry-root"),
    cluster_identifier: str = Option(..., "--cluster-identifier"),
    stage: CanonicalStage = Option(CanonicalStage.schema, "--stage"),
    overwrite: bool = Option(False, "--overwrite/--no-overwrite", help="Replace templates during seed."),
) -> None:
    """Provision TapDB or install research templates on the existing MVN allocator."""
    from marvain_cli.deployment import initialize_canonical

    try:
        _json(
            initialize_canonical(
                profile=target_profile,
                region=target_region,
                host=host,
                port=port,
                database=database,
                secret_arn=secret_arn,
                runtime_secret_arn=runtime_secret_arn,
                runtime_username=runtime_username,
                dot_tenant_id=dot_tenant_id,
                builder_instance_id=builder_instance_id,
                registry_root=registry_root,
                cluster_identifier=cluster_identifier,
                stage=stage.value,
                overwrite=overwrite,
            )
        )
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_prepare_google_auth(source_secret_arn: str | None = Option(None, "--source-secret-arn"),
                                   credentials_file: str | None = Option(None, "--credentials-file")) -> None:
    """Import a selected secret or Google web client JSON credentials file."""
    from marvain_cli.deployment import prepare_google_auth
    try:
        _json(prepare_google_auth(ctx=_load(), source_secret_arn=source_secret_arn, credentials_file=credentials_file))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_google_auth_status(source_secret_arn: str | None = Option(None, "--source-secret-arn")) -> None:
    """Inspect selected Google OAuth and Cognito configuration without secret values."""
    from marvain_cli.deployment import google_auth_status
    try:
        _json(google_auth_status(ctx=_load(), source_secret_arn=source_secret_arn))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_start_builder() -> None:
    """Request a normal start of the selected dedicated EC2 builder."""
    from marvain_cli.deployment import start_builder
    try:
        _json(start_builder(ctx=_load()))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_stop_builder() -> None:
    """Request a normal stop of the selected dedicated EC2 builder."""
    from marvain_cli.deployment import stop_builder
    try:
        _json(stop_builder(ctx=_load()))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_builder_ssh_transport() -> None:
    """Open the selected builder's SSH stream for an OpenSSH ProxyCommand."""
    from marvain_cli.deployment import builder_ssh_transport

    try:
        builder_ssh_transport(ctx=_load())
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_builder_access() -> None:
    """Show the selected EC2 builder SSH endpoint, key name and allowed operator CIDRs."""
    from marvain_cli.deployment import builder_access

    try:
        _json(builder_access(ctx=_load()))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_release_baseline(destination: Path = Option(..., "--destination")) -> CommandPlan:
    """Record current recovery inputs privately before deploying a new revision."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import release_baseline

    ctx = _load()

    def execute() -> None:
        try:
            _json(release_baseline(ctx=ctx, destination=destination))
        except (BotoCoreError, ClientError, ConfigError, OSError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "destination": str(destination)})


def deployment_builder_power_state() -> None:
    """Read the selected builder's current EC2 lifecycle state."""
    from marvain_cli.deployment import builder_power_state
    try:
        _json(builder_power_state(ctx=_load()))
    except (ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_worker_scale(count: int = Option(..., "--count", min=0, max=10)) -> None:
    """Scale the selected hosted responder and wait for ECS stability."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import scale_hosted_worker

    try:
        _json(scale_hosted_worker(ctx=_load(), count=count))
    except (BotoCoreError, ClientError, ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_resource_ids() -> None:
    """List physical resources for scoped deployment policy authoring."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import deployment_resources

    try:
        _json(deployment_resources(ctx=_load()))
    except (BotoCoreError, ClientError, ConfigError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_adopt_writer_results(
    operator_config: str = Option(..., "--operator-config"),
    attribution: str = Option(..., "--attribution"),
    cluster: str = Option(..., "--cluster"),
    apply: bool = Option(False, "--apply", help="Apply after the old writers are quiesced, before activation."),
) -> CommandPlan:
    """Plan or adopt processed writer results from their original Marvain projections."""
    from agent_hub.semantic_tapdb import adopt_writer_results
    from marvain_cli.deployment import _require_operator

    ctx = _load()

    def execute() -> None:
        try:
            _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
            if not cluster.startswith(ctx.env.stack_name + "-auroracluster-"):
                raise ConfigError("Select the Aurora cluster for this Marvain stack")
            _json(adopt_writer_results(
                config_path=Path(operator_config), attribution_path=Path(attribution), cluster=cluster,
                profile=ctx.env.aws_profile, region=ctx.env.aws_region, apply=apply,
            ))
        except (ConfigError, OSError, ValueError, RuntimeError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "cluster": cluster, "apply": apply})


def deployment_migrate_research() -> CommandPlan:
    """Add research and inbox projections to an existing pre-research Marvain database once."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import migrate_research

    ctx = _load()

    def execute() -> None:
        try:
            _json(migrate_research(ctx=ctx))
        except (BotoCoreError, ClientError, ConfigError, OSError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "operation": "add_research_and_brief_tables"})


def deployment_grant_operational_access() -> CommandPlan:
    """Grant Marvain operational tables to its bootstrapped login."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import grant_operational_access

    ctx = _load()

    def execute() -> None:
        try:
            _json(grant_operational_access(ctx=ctx))
        except (BotoCoreError, ClientError, ConfigError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "role": "marvain_operational"})


def deployment_align_public_owner() -> CommandPlan:
    """Make the Marvain database owner the explicit owner of public for TapDB adoption."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import align_public_owner

    ctx = _load()

    def execute() -> None:
        try:
            _json(align_public_owner(ctx=ctx))
        except (BotoCoreError, ClientError, ConfigError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "schema": "public", "owner": "agenthub"})


def deployment_inventory_failures(since_minutes: int = Option(..., "--since-minutes", min=1)) -> None:
    """Find TapDB operator refusals in the last 1,000 lines of each recently written RDS log."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import inventory_failures

    try:
        _json(inventory_failures(ctx=_load(), since_minutes=since_minutes))
    except (BotoCoreError, ClientError, ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_create_database_secret(
    purpose: str = Option(..., "--purpose", help="operational or tapdb"),
    username: str = Option(..., "--username", help="Distinct PostgreSQL login for this purpose."),
) -> CommandPlan:
    """Provision a new Secrets Manager credential. No database login or grant is created here."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import create_database_secret

    ctx = _load()

    def execute() -> None:
        try:
            _json(create_database_secret(ctx=ctx, purpose=purpose, username=username))
        except (BotoCoreError, ClientError, ConfigError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "purpose": purpose, "username": username})


def deployment_migration_inputs(
    deployer_profile: str = Option(..., "--deployer-profile", help="Personal SSO deployment profile for IAM lookup."),
    execution_role_name: str = Option(..., "--execution-role-name"),
    target_version: str = Option(..., "--target-version"),
) -> None:
    """Read engine versions, available upgrade paths, secret names and the selected IAM role."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import migration_inputs

    try:
        result = migration_inputs(
            ctx=_load(), execution_role_name=execution_role_name, target_version=target_version,
            deployer_profile=deployer_profile,
        )
    except (BotoCoreError, ClientError, ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc
    _json(result)
    if "iam_error" in result:
        raise Exit(code=1)


def deployment_await_snapshot(snapshot: str = Option(..., "--snapshot")) -> None:
    """Wait for RDS to finish a pending Marvain cluster snapshot."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import await_cluster_snapshot

    try:
        _json(await_cluster_snapshot(ctx=_load(), snapshot=snapshot))
    except (BotoCoreError, ClientError, ConfigError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_migration_backlog() -> None:
    """Report Marvain delivery status and queue depth before switching template coordinates."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import migration_backlog

    try:
        _json(migration_backlog(ctx=_load()))
    except (BotoCoreError, ClientError, ConfigError, KeyError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_maintenance_traffic(
    record: str = Option(..., "--record"), phase: str = Option(..., "--phase"),
) -> CommandPlan:
    """Operate the selected Marvain stack in explicit ingress and consumer phases."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import maintenance_traffic

    ctx = _load()

    def execute() -> None:
        try:
            _json(maintenance_traffic(ctx=ctx, record=Path(record), phase=phase))
        except (BotoCoreError, ClientError, ConfigError, OSError, ValueError, KeyError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "record": record, "phase": phase})


def deployment_upgrade_aurora(
    cluster: str = Option(..., "--cluster"), version: str = Option(..., "--version-target"),
    cluster_group: str = Option(..., "--cluster-parameter-group"),
    instance_group: str = Option(..., "--instance-parameter-group"),
    apply: bool = Option(False, "--apply", help="Submit the irreversible engine upgrade immediately."),
) -> CommandPlan:
    """Request a major upgrade only after approved downtime and final source recovery capture."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import upgrade_aurora

    ctx = _load()
    arguments = dict(cluster=cluster, version=version, cluster_group=cluster_group, instance_group=instance_group)

    def execute() -> None:
        if not apply:
            _json({"stack": ctx.env.stack_name, "action": "plan", **arguments})
            return
        try:
            _json(upgrade_aurora(ctx=ctx, **arguments))
        except (BotoCoreError, ClientError, ConfigError, KeyError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "apply": apply, **arguments})


def deployment_await_upgrade(
    version: str = Option(..., "--version-target"),
    started_at: str = Option(..., "--started-at", help="ISO timestamp of the upgrade request with UTC offset"),
) -> None:
    """Observe the RDS engine change until available or failed."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import await_upgrade

    try:
        _json(await_upgrade(ctx=_load(), version=version, started_at=started_at))
    except (BotoCoreError, ClientError, ConfigError, ValueError, KeyError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_upgrade_events(
    started_at: str = Option(..., "--started-at", help="ISO timestamp of the upgrade request with UTC offset"),
) -> None:
    """Read the cluster and instance events for a provider upgrade attempt."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import upgrade_events

    try:
        _json(upgrade_events(ctx=_load(), started_at=started_at))
    except (BotoCoreError, ClientError, ConfigError, ValueError, KeyError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_upgrade_diagnostics(
    started_at: str = Option(..., "--started-at", help="ISO timestamp of the upgrade request with UTC offset"),
) -> None:
    """Report failure messages from RDS writer upgrade logs."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import upgrade_diagnostics

    try:
        _json(upgrade_diagnostics(ctx=_load(), started_at=started_at))
    except (BotoCoreError, ClientError, ConfigError, ValueError, KeyError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_aurora_capacity(
    cluster: str = Option(..., "--cluster"),
    minimum: float = Option(..., "--min-acu", help="Minimum Aurora Serverless v2 capacity in ACUs."),
    maximum: float = Option(..., "--max-acu", help="Maximum Aurora Serverless v2 capacity in ACUs."),
    apply: bool = Option(False, "--apply", help="Apply the selected capacity range immediately."),
) -> CommandPlan:
    """Capture the original capacity range or apply an explicit maintenance or restoration range."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import aurora_capacity

    ctx = _load()

    def execute() -> None:
        try:
            _json(aurora_capacity(ctx=ctx, cluster=cluster, minimum=minimum, maximum=maximum, apply=apply))
        except (BotoCoreError, ClientError, ConfigError, KeyError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "cluster": cluster, "apply": apply,
                          "min_acu": minimum, "max_acu": maximum})


def deployment_continue_rollback(
    record: str = Option(..., "--record", help="Absolute maintenance-inputs JSON path for the paused stack."),
    apply: bool = Option(False, "--apply", help="Resume the failed rollback without skipping resources."),
) -> CommandPlan:
    """Show the stack and role or continue its rollback after resolving the failure."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import continue_rollback

    ctx = _load()

    def execute() -> None:
        try:
            _json(continue_rollback(ctx=ctx, record=Path(record), apply=apply))
        except (BotoCoreError, ClientError, ConfigError, KeyError, OSError, ValueError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "record": record, "apply": apply})


def deployment_failures_cmd(
    started_at: str = Option(..., "--started-at", help="Start of the update or rollback with UTC offset."),
) -> None:
    """Read CloudFormation failure reasons for the selected operation interval."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import deployment_failures

    try:
        _json(deployment_failures(ctx=_load(), started_at=started_at))
    except (BotoCoreError, ClientError, ConfigError, ValueError) as exc:
        raise ClickException(str(exc)) from exc


def rollback_iam_events_cmd(
    started_at: str = Option(..., "--started-at", help="Start of the update or rollback with UTC offset."),
) -> None:
    """List the selected stack execution role's CloudTrail IAM actions since the specified time."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import rollback_iam_events

    try:
        _json(rollback_iam_events(ctx=_load(), started_at=started_at))
    except (BotoCoreError, ClientError, ConfigError, ValueError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_retirement_inventory() -> None:
    """List the selected stack family, database names and explicit deletion policies."""
    from botocore.exceptions import BotoCoreError, ClientError
    from marvain_cli.deployment import retirement_inventory
    try:
        _json(retirement_inventory(ctx=_load()))
    except (BotoCoreError, ClientError, ConfigError, KeyError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_retirement_consumers() -> None:
    """Identify cluster database users and regional stack references before retirement."""
    from botocore.exceptions import BotoCoreError, ClientError
    from marvain_cli.deployment import retirement_consumers
    try:
        _json(retirement_consumers(ctx=_load()))
    except (BotoCoreError, ClientError, ConfigError, KeyError, ValueError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_retirement_references(regions: list[str] = Option(..., "--scan-region")) -> None:
    """Find deployment references across explicit regions without emitting configuration values."""
    from botocore.exceptions import BotoCoreError, ClientError
    from marvain_cli.deployment import retirement_references
    try:
        _json(retirement_references(ctx=_load(), regions=regions))
    except (BotoCoreError, ClientError, ConfigError, KeyError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_retirement_network() -> None:
    """List VPC interfaces and active peering for this stack family."""
    from botocore.exceptions import BotoCoreError, ClientError
    from marvain_cli.deployment import retirement_network
    try:
        _json(retirement_network(ctx=_load()))
    except (BotoCoreError, ClientError, ConfigError, KeyError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_retire_assets(
    inventory: str = Option(..., "--inventory", help="Private retirement-inventory receipt."),
    apply: bool = Option(False, "--apply", help="Permanently delete release objects and images."),
) -> CommandPlan:
    """List or permanently remove the selected release stack's build assets after approval."""
    from botocore.exceptions import BotoCoreError, ClientError
    from marvain_cli.deployment import retire_build_assets

    ctx = _load()

    def execute() -> None:
        try:
            _json(retire_build_assets(ctx=ctx, inventory=Path(inventory), apply=apply))
        except (BotoCoreError, ClientError, ConfigError, KeyError, OSError, ValueError) as exc:
            raise ClickException(str(exc)) from exc

    return Plan(execute, {"stack": ctx.env.stack_name, "inventory": inventory, "apply": apply})


def deployment_maintenance_inputs() -> None:
    """Capture Aurora recovery settings, writer resources and original service states without pausing traffic."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import maintenance_inputs

    try:
        _json(maintenance_inputs(ctx=_load()))
    except (BotoCoreError, ClientError, ConfigError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_database_power(action: str = Option(..., "--action", help="start, stop or status")) -> None:
    """Start, temporarily stop or read the state of the selected Aurora cluster."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import database_power

    try:
        _json(database_power(ctx=_load(), action=action))
    except (BotoCoreError, ClientError, ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_database_schedule(
    logical_id: str = Option(..., "--logical-id"),
    enabled: bool = Option(..., "--enable/--disable"),
) -> None:
    """Enable or disable one explicitly selected stack-owned database schedule."""
    from botocore.exceptions import BotoCoreError, ClientError

    from marvain_cli.deployment import set_database_schedule

    try:
        _json(set_database_schedule(ctx=_load(), logical_id=logical_id, enabled=enabled))
    except (BotoCoreError, ClientError, ConfigError, OSError) as exc:
        raise ClickException(str(exc)) from exc


def deployment_update_builder() -> None:
    """Apply the release prerequisites to the existing builder stack."""
    from marvain_cli.deployment import update_builder_stack
    _json(update_builder_stack(ctx=_load()))


def deployment_browser_activation(
    phase: str = Option(..., "--phase", help="prepare, status or bind"),
    agent_id: str | None = Option(None, "--agent-id"),
    owner_email: str | None = Option(None, "--owner-email"),
    space_name: str | None = Option(None, "--space-name"),
    person_name: str | None = Option(None, "--person-name"),
) -> None:
    """Prepare/bind a private retain-all browser endpoint for an existing owner."""
    from marvain_cli.browser_activation import browser_activation
    _json(browser_activation(_load(), phase=phase, agent_id=agent_id, owner_email=owner_email,
                             space_name=space_name, person_name=person_name))


def deployment_prepare_release_config(
    destination: str = Option(..., "--destination"), version: str = Option(..., "--version"),
    worker_image: str = Option(..., "--worker-image"), recognition_image: str = Option(..., "--recognition-image"),
    operational_secret: str = Option(..., "--operational-secret"), tapdb_secret: str = Option(..., "--tapdb-secret"),
    tapdb_user: str = Option(..., "--tapdb-user"),
) -> CommandPlan:
    """Stage an isolated deployment config from a release and its runtime identities."""
    from marvain_cli.deployment import prepare_release_config

    return _plan_receipt(
        prepare_release_config, _load(), destination=destination, version=version,
        worker_image=worker_image, recognition_image=recognition_image, operational_secret=operational_secret,
        tapdb_secret=tapdb_secret, tapdb_user=tapdb_user,
    )


def deployment_set_parameter(
    name: str = Option(..., "--name", help="Parameter declared by the selected SAM template."),
    value: str = Option(..., "--value", help="Explicit non-secret parameter value or secret ARN."),
) -> CommandPlan:
    """Set one declared SAM deployment parameter in the selected config."""
    from marvain_cli.deployment import set_parameter

    return _plan_setting(set_parameter, name, name=name, value=value)


def deployment_set_packaging_bucket(
    bucket: str = Option(..., "--bucket", help="Explicit existing SAM packaging bucket name."),
) -> CommandPlan:
    """Set the SAM packaging bucket in the selected config."""
    from marvain_cli.deployment import set_packaging_bucket

    return _plan_setting(set_packaging_bucket, "SAM packaging bucket", bucket=bucket)


def config_path() -> None:
    """Print the resolved Marvain config path."""
    path = find_config_path(_invocation("config_path"))
    if path is None:
        _exit(1)
    output.print_text(str(path))


def config_init(
    write: str | None = Option(None, "--write", help="Write config to this path"),
    env: str = Option("dev", "--env"),
    region: str | None = Option(None, "--region"),
    stack: str | None = Option(None, "--stack"),
) -> CommandPlan:
    """Create a Marvain config file."""

    def git_user_name() -> str | None:
        try:
            raw = subprocess.check_output(["git", "config", "user.name"], stderr=subprocess.DEVNULL)
        except Exception:
            return None
        text = raw.decode("utf-8").strip()
        return text or None

    if write:
        write_path = Path(write).expanduser().resolve()
    else:
        xdg_home = Path(os.getenv("XDG_CONFIG_HOME") or (Path.home() / ".config")).expanduser()
        write_path = (xdg_home / "marvain" / "marvain-config.yaml").resolve()

    git_name = git_user_name() or os.getenv("USER") or "user"
    suggested_stack = f"marvain-{sanitize_name_for_stack(git_name)}-{env}"
    aws_region = region or os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or ""
    stack_name = stack or suggested_stack

    if not aws_region:
        raise ClickException("--region is required for config init")

    text = render_config_yaml(env=env, aws_region=aws_region, stack_name=stack_name)

    def write_config() -> None:
        write_path.parent.mkdir(parents=True, exist_ok=True)
        write_path.write_text(text, encoding="utf-8")
        output.print_text(f"Wrote config: {write_path}")
        output.print_text(f"Suggested device_name (bootstrap default): {socket.gethostname()}")

    return Plan(write_config, {"Would write config": str(write_path), "Suggested device_name": socket.gethostname()})


def config_validate() -> None:
    """Validate the active Marvain config."""
    _load()


def config_show() -> None:
    """Show the resolved Marvain config context."""
    ctx = _load()
    _json(
        {
            "aws_profile": ctx.env.aws_profile,
            "aws_region": ctx.env.aws_region,
            "config_path": str(ctx.config_path),
            "env": ctx.env.env,
            "env_config": ctx.env.raw,
            "stack_name": ctx.env.stack_name,
        }
    )


def build() -> CommandPlan:
    """Build the SAM application."""
    path = find_config_path(_invocation("config_path"))
    if path is None:
        return _plan_operation(sam_build_simple, template="template.yaml")
    return _plan_operation(sam_build, _load())


def deploy(
    preserve_failed_create: bool = Option(False, "--preserve-failed-create", help="Keep a failed first deployment available for an in-place repair."),
    guided: bool = Option(True, "--guided/--no-guided", help="Use SAM guided deploy"),
    no_confirm: bool = Option(False, "--no-confirm", help="Skip changeset confirmation"),
    prebuilt_template: str | None = Option(None, "--prebuilt-template", help="Absolute path to the selected SAM-built template."),
    execution_role_arn: str | None = Option(
        None, "--execution-role-arn", help="Approved CloudFormation role to apply the selected stack changes."
    ),
) -> CommandPlan:
    """Deploy the SAM application."""
    return _plan_operation(
        sam_deploy, _load(), guided=guided, no_confirm=no_confirm, prebuilt_template=prebuilt_template,
        preserve_failed_create=preserve_failed_create,
        execution_role_arn=execution_role_arn,
    )


def logs(
    function: list[str] = Option([], "--function", "-f", help="Function logical id"),
    tail: bool = Option(True, "--tail/--no-tail", help="Tail logs"),
    since: str | None = Option(None, "--since", help="Since, for example 10m or 1h"),
    output_file: str | None = Option(None, "--output-file", help="Append logs to this file"),
    suppress_sam_warnings: bool = Option(False, "--suppress-sam-warnings"),
) -> CommandPlan:
    """Show SAM logs."""
    return _plan_operation(
        sam_logs,
        _load(),
        functions=function or None,
        tail=tail,
        since=since,
        output_file=output_file,
        suppress_sam_warnings=bool(suppress_sam_warnings),
    )


def monitor_outputs_cmd(write_config: bool = Option(False, "--write-config")) -> CommandPlan:
    """Show CloudFormation outputs."""
    return _plan_operation(monitor_outputs, _load(), write_config=write_config)


def monitor_status_cmd() -> CommandPlan:
    """Show CloudFormation stack status."""
    return _plan_operation(monitor_status, _load())


def status_cmd() -> CommandPlan:
    """Show deployment status."""
    return _plan_operation(status, _load(), output_json=get_context().json_mode)


def teardown_cmd(
    yes: bool = Option(False, "--yes", help="Confirm deletion"),
    wait: bool = Option(True, "--wait/--no-wait", help="Wait for delete completion"),
) -> CommandPlan:
    """Delete the SAM stack."""
    return _plan_operation(teardown, _load(), yes=yes, wait=wait)


def doctor_cmd() -> CommandPlan:
    """Run Marvain diagnostics."""
    return _plan_operation(doctor, _load())


def gui_start_cmd(
    host: str = Option(GUI_DEFAULT_HOST, "--host", help="Host to bind to"),
    port: int = Option(GUI_DEFAULT_PORT, "--port", help="Port to bind to"),
    reload: bool = Option(True, "--reload/--no-reload", help="Enable auto-reload"),
    foreground: bool = Option(False, "--foreground", "-f", help="Run in foreground"),
    https: bool = Option(
        True, "--https/--no-https", help="Use --no-https only behind an HTTPS public base URL."
    ),
    cert: str | None = Option(None, "--cert", help="TLS certificate path"),
    key: str | None = Option(None, "--key", help="TLS private key path"),
) -> CommandPlan:
    """Start the local GUI server."""
    return _plan_operation(
        gui_start,
        _load(),
        host=host,
        port=port,
        reload=reload,
        foreground=foreground,
        https=https,
        cert=cert,
        key=key,
    )


def gui_stop_cmd(
    port: int = Option(GUI_DEFAULT_PORT, "--port", help="Port the GUI is running on"),
    force: bool = Option(False, "--force", help="Force kill"),
) -> CommandPlan:
    """Stop the local GUI server."""
    return _plan_operation(gui_stop, _load(), port=port, force=force)


def gui_restart_cmd(
    host: str = Option(GUI_DEFAULT_HOST, "--host", help="Host to bind to"),
    port: int = Option(GUI_DEFAULT_PORT, "--port", help="Port to bind to"),
    reload: bool = Option(True, "--reload/--no-reload", help="Enable auto-reload"),
    foreground: bool = Option(False, "--foreground", "-f", help="Run in foreground"),
    https: bool = Option(
        True, "--https/--no-https", help="Use --no-https only behind an HTTPS public base URL."
    ),
    cert: str | None = Option(None, "--cert", help="TLS certificate path"),
    key: str | None = Option(None, "--key", help="TLS private key path"),
) -> CommandPlan:
    """Restart the local GUI server."""
    return _plan_operation(
        gui_restart,
        _load(),
        host=host,
        port=port,
        reload=reload,
        foreground=foreground,
        https=https,
        cert=cert,
        key=key,
    )


def gui_status_cmd(port: int = Option(GUI_DEFAULT_PORT, "--port", help="Port to check")) -> CommandPlan:
    """Show GUI server status."""
    return _plan_operation(gui_status, _load(), port=port)


def gui_logs_cmd(
    follow: bool = Option(False, "--follow", "-f", help="Follow log output"),
    lines: int = Option(50, "--lines", "-n", help="Number of lines to show"),
) -> CommandPlan:
    """Show GUI server logs."""
    return _plan_operation(gui_logs, _load(), follow=follow, lines=lines)


def agent_start_cmd(foreground: bool = Option(False, "--foreground", "-f", help="Run in foreground")) -> CommandPlan:
    """Start the agent worker."""
    return _plan_operation(agent_start, _load(), foreground=foreground)


def agent_stop_cmd(force: bool = Option(False, "--force", help="Force kill")) -> CommandPlan:
    """Stop the agent worker."""
    return _plan_operation(agent_stop, _load(), force=force)


def agent_restart_cmd(foreground: bool = Option(False, "--foreground", "-f", help="Run in foreground")) -> CommandPlan:
    """Restart the agent worker."""
    return _plan_operation(agent_restart, _load(), foreground=foreground)


def agent_rebuild_cmd(foreground: bool = Option(False, "--foreground", "-f", help="Run in foreground")) -> CommandPlan:
    """Reset and restart the agent worker."""
    return _plan_operation(agent_rebuild, _load(), foreground=foreground)


def agent_status_cmd() -> CommandPlan:
    """Show agent worker status."""
    return _plan_operation(agent_status, _load())


def agent_logs_cmd(
    follow: bool = Option(False, "--follow", "-f", help="Follow log output"),
    lines: int = Option(50, "--lines", "-n", help="Number of lines to show"),
) -> CommandPlan:
    """Show agent worker logs."""
    return _plan_operation(agent_logs, _load(), follow=follow, lines=lines)


def agent_export_cmd(
    agent_id: str = Option(..., "--agent-id", help="Agent ID to export"),
    output_path: str | None = Option(None, "--output", "-o", help="Write export JSON to this path"),
) -> None:
    """Export agent-defining backup records."""
    data = agent_export(_load(), agent_id=agent_id, dry_run=False)
    if output_path is None:
        _json(data)
        return

    path = Path(output_path).expanduser().resolve()
    if path.exists():
        raise ClickException(f"Output path already exists: {path}")
    path.write_text(json.dumps(data, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
    if get_context().json_mode:
        output.emit_json(
            {
                "agent_id": data.get("agent_id"),
                "checksum": data.get("checksum"),
                "output_path": str(path),
                "schema": data.get("schema"),
            }
        )
        return
    output.print_text(f"Wrote agent export: {path}")
    output.print_text(f"Checksum: {data.get('checksum')}")


def init_db_cmd(
    sql_file: str | None = Option(
        None,
        "--sql-file",
        help="Use an explicit operator-supplied schema file instead of sql/schema.sql",
    ),
) -> CommandPlan:
    """Initialize a blank database from the canonical schema."""
    ctx = _load()

    def initialize(*, dry_run: bool) -> int:
        try:
            code = init_db(ctx, dry_run=dry_run, sql_file=sql_file)
        except subprocess.CalledProcessError as exc:
            raise ClickException(f"Database initialization command failed with exit code {exc.returncode}") from exc
        if code:
            raise ClickException(f"Database initialization failed with exit code {code}")
        return code

    return _plan_operation(initialize)


def init_tapdb_cmd(overwrite: bool = Option(True, "--overwrite/--no-overwrite")) -> CommandPlan:
    """Seed Marvain templates with operator access from MARVAIN_TAPDB_OPERATOR_CONFIG_PATH."""
    ctx = _load()

    def initialize(*, dry_run: bool) -> int:
        code = init_tapdb(ctx, dry_run=dry_run, overwrite=overwrite)
        if code:
            raise ClickException(f"TapDB template initialization failed with exit code {code}")
        return code

    return _plan_operation(initialize)


def bootstrap_cmd(
    agent_name: str | None = Option(None, "--agent-name"),
    space_name: str = Option("default", "--space-name"),
    device_name: str | None = Option(None, "--device-name"),
    force: bool = Option(False, "--force"),
    worker_device_token: bool = Option(
        False,
        "--worker-device-token",
        help="Register the token from AgentWorkerHubDeviceTokenSecretArn without exposing it locally",
    ),
) -> CommandPlan:
    """Bootstrap an agent, space, and device."""
    return _plan_operation(
        bootstrap,
        _load(),
        agent_name=agent_name,
        space_name=space_name,
        device_name=device_name,
        force=force,
        worker_device_token=worker_device_token,
    )


def agent_prepare_deployment_cmd(
    worker_version: str = Option(..., "--worker-version", help="Immutable source or release identity"),
    image_tag: str | None = Option(None, "--image-tag", help="Explicit immutable ECR tag; defaults to worker version"),
) -> CommandPlan:
    """Create and configure fresh ECR and worker-token prerequisites."""

    return _plan_receipt(
        prepare_agent_worker_deployment,
        _load(),
        worker_version=worker_version,
        image_tag=image_tag,
    )


def agent_publish_image_cmd(
    source_commit: str = Option(..., "--source-commit", help="Exact 40-character Git commit SHA to build and publish"),
) -> CommandPlan:
    """Publish one immutable worker image to the already-configured ECR repository."""

    return _plan_receipt(
        publish_agent_worker_image,
        _load(),
        source_commit=source_commit,
    )


def agent_finalize_deployment_cmd(
    agent_id: str = Option(..., "--agent-id", help="Configured bootstrap agent ID"),
    device_id: str = Option(..., "--device-id", help="Configured bootstrap worker device ID"),
    cognito_email: str | None = Option(
        None,
        "--cognito-email",
        help="Cognito email used only with --password-stdin",
    ),
    password_stdin: bool = Option(
        False,
        "--password-stdin",
        help="Read a password from stdin or a hidden TTY prompt without storing it",
    ),
    reconcile_only: bool = Option(
        False,
        "--reconcile-only",
        help="Verify an already-rotated worker secret/service and finish local config reconciliation",
    ),
) -> CommandPlan:
    """Rotate and bind the deployed worker device token without exposing it."""

    return _plan_receipt(
        finalize_agent_worker_deployment,
        _load(),
        agent_id=agent_id,
        device_id=device_id,
        access_token=None,
        reconcile_only=reconcile_only,
        cognito_email=cognito_email,
        password_stdin=password_stdin,
    )


def members_claim_owner(
    agent_id: str = Option(..., "--agent-id"),
    cognito_email: str | None = Option(
        None,
        "--cognito-email",
        help="Cognito email used only with --password-stdin",
    ),
    password_stdin: bool = Option(
        False,
        "--password-stdin",
        help="Read a password from stdin or a hidden TTY prompt without storing it",
    ),
    hub_rest_api_base: str | None = Option(None, "--hub-rest-api-base"),
) -> CommandPlan:
    """Claim first owner membership for an agent."""
    return _plan_receipt(
        hub_claim_first_owner,
        _load(),
        agent_id=agent_id,
        access_token=None,
        hub_rest_api_base=hub_rest_api_base,
        cognito_email=cognito_email,
        password_stdin=password_stdin,
    )


def devices_register(
    agent_id: str = Option(..., "--agent-id"),
    name: str | None = Option(None, "--name"),
    scopes: list[str] = Option([], "--scope", help="Repeatable"),
    access_token: str | None = Option(None, "--access-token", help="Cognito access token"),
    hub_rest_api_base: str | None = Option(None, "--hub-rest-api-base"),
) -> CommandPlan:
    """Register a device token through the Hub API."""
    return _plan_receipt(
        hub_register_device,
        _load(),
        agent_id=agent_id,
        name=name,
        scopes=(scopes if scopes else None),
        access_token=access_token,
        hub_rest_api_base=hub_rest_api_base,
    )


def devices_detect(
    device_type: str | None = Option(None, "--type", "-t", help="Filter device type"),
    connection_type: str | None = Option(None, "--connection", "-c", help="Filter connection"),
    output_format: str = Option("table", "--format", "-f", help="table or json"),
) -> None:
    """Detect USB and direct-attach devices."""
    from marvain_cli.ops import list_detected_devices

    devices = list_detected_devices(
        device_type=device_type, connection_type=connection_type, output_format=output_format
    )
    if output_format == "json":
        output.print_text(json.dumps(devices, indent=2))
        return
    if not devices:
        output.print_text("No devices detected.")
        return
    output.print_text(f"{'TYPE':<14} {'CONNECTION':<10} {'NAME':<40} {'PATH'}")
    output.print_text("-" * 90)
    for item in devices:
        name = item["name"][:38] + ".." if len(item["name"]) > 40 else item["name"]
        output.print_text(f"{item['device_type']:<14} {item['connection_type']:<10} {name:<40} {item['path']}")
    output.print_text(f"\nTotal: {len(devices)} device(s) detected")


def members_invite(
    email: str = Option(..., "--email", help="Email of the user to invite"),
    agent_id: str = Option(..., "--agent-id", help="Agent ID"),
    role: str = Option("member", "--role", help="Role"),
    relationship_label: str | None = Option(None, "--relationship-label"),
    access_token: str | None = Option(None, "--access-token", help="Cognito access token"),
    hub_rest_api_base: str | None = Option(None, "--hub-rest-api-base"),
) -> CommandPlan:
    """Invite a user to an agent."""
    return _plan_receipt(
        hub_grant_membership,
        _load(),
        agent_id=agent_id,
        email=email,
        role=role,
        relationship_label=relationship_label,
        access_token=access_token,
        hub_rest_api_base=hub_rest_api_base,
    )


def members_list(
    agent_id: str = Option(..., "--agent-id", help="Agent ID"),
    cognito_email: str | None = Option(
        None,
        "--cognito-email",
        help="Cognito email used only with --password-stdin",
    ),
    password_stdin: bool = Option(
        False,
        "--password-stdin",
        help="Read a password from stdin or a hidden TTY prompt without storing it",
    ),
    owner_count_only: bool = Option(
        False,
        "--owner-count-only",
        help="Return only the active owner-membership count",
    ),
    hub_rest_api_base: str | None = Option(None, "--hub-rest-api-base"),
) -> CommandPlan:
    """List agent members."""

    def report(data: dict[str, Any]) -> None:
        if not owner_count_only:
            _json(data)
            return
        memberships = data.get("memberships")
        if not isinstance(memberships, list):
            raise ClickException("Membership response did not contain a memberships list")
        if not all(isinstance(item, dict) for item in memberships):
            raise ClickException("Membership response contained a non-object membership")
        _json({"active_owner_memberships": sum(1 for item in memberships if item.get("role") == "owner")})

    return _plan_receipt(
        hub_list_memberships,
        _load(),
        agent_id=agent_id,
        access_token=None,
        hub_rest_api_base=hub_rest_api_base,
        cognito_email=cognito_email,
        password_stdin=password_stdin,
        report=report,
    )


def members_update(
    agent_id: str = Option(..., "--agent-id", help="Agent ID"),
    user_id: str = Option(..., "--user-id", help="User ID"),
    role: str = Option(..., "--role", help="New role"),
    relationship_label: str | None = Option(None, "--relationship-label"),
    access_token: str | None = Option(None, "--access-token", help="Cognito access token"),
    hub_rest_api_base: str | None = Option(None, "--hub-rest-api-base"),
) -> CommandPlan:
    """Update an agent member."""
    return _plan_receipt(
        hub_update_membership,
        _load(),
        agent_id=agent_id,
        user_id=user_id,
        role=role,
        relationship_label=relationship_label,
        access_token=access_token,
        hub_rest_api_base=hub_rest_api_base,
    )


def members_revoke(
    agent_id: str = Option(..., "--agent-id", help="Agent ID"),
    user_id: str = Option(..., "--user-id", help="User ID"),
    access_token: str | None = Option(None, "--access-token", help="Cognito access token"),
    hub_rest_api_base: str | None = Option(None, "--hub-rest-api-base"),
) -> CommandPlan:
    """Revoke an agent member."""
    return _plan_receipt(
        hub_revoke_membership,
        _load(),
        agent_id=agent_id,
        user_id=user_id,
        access_token=access_token,
        hub_rest_api_base=hub_rest_api_base,
    )


def cognito_create_user_cmd(
    email: str = Argument(..., help="Email address for the new user"),
    invite: bool = Option(False, "--invite", help="Have Cognito email the temporary password to the user."),
    password_stdin: bool = Option(
        False,
        "--password-stdin",
        help="Read a password from stdin or a hidden TTY prompt without storing it",
    ),
) -> CommandPlan:
    """Create a Cognito user."""
    if invite and password_stdin:
        raise ClickException("Choose an invitation or a preset password")
    ctx = _load()

    def create() -> None:
        password = read_password_stdin() if password_stdin else None
        user = cognito_create_user(ctx, email=email, temporary_password=None, suppress_invite=not invite, dry_run=False)
        if password is not None:
            cognito_set_password(ctx, email=email, password=password, permanent=True, dry_run=False)
        _json(user)

    if get_context().dry_run:
        cognito_create_user(ctx, email=email, temporary_password=None, suppress_invite=not invite, dry_run=True)
        if password_stdin:
            cognito_set_password(ctx, email=email, password="", permanent=True, dry_run=True)
    return Plan(create, {"Create user": email, "Set password": password_stdin, "Email invitation": invite})


def cognito_set_password_cmd(
    email: str = Argument(..., help="Email address of the user"),
    password_stdin: bool = Option(
        False,
        "--password-stdin",
        help="Read a password from stdin or a hidden TTY prompt without storing it",
    ),
) -> CommandPlan:
    """Set a Cognito user's password."""
    if not password_stdin:
        raise ClickException("cognito set-password requires --password-stdin")
    ctx = _load()

    def set_password() -> None:
        cognito_set_password(ctx, email=email, password=read_password_stdin(), permanent=True, dry_run=False)
        output.print_text(f"Password set for {email}")

    if get_context().dry_run:
        cognito_set_password(ctx, email=email, password="", permanent=True, dry_run=True)
    return Plan(set_password, {"Set password": email})


def _cognito_user_document(user: dict[str, Any]) -> dict[str, Any]:
    """Cognito returns datetime objects for creation and modification dates."""
    return {key: value.isoformat() if isinstance(value, datetime) else value for key, value in user.items()}


def cognito_list_users_cmd() -> None:
    """List Cognito users."""
    users = cognito_list_users(_load(), dry_run=False)
    if get_context().json_mode:
        output.emit_json([_cognito_user_document(user) for user in users])
        return
    for user in users:
        username = user.get("Username", "")
        status_value = user.get("UserStatus", "")
        attrs = {item["Name"]: item["Value"] for item in user.get("Attributes", [])}
        email = attrs.get("email", username)
        output.print_text(f"{email} (status={status_value})")


def cognito_get_user_cmd(email: str = Argument(..., help="Email address of the user")) -> None:
    """Get a Cognito user."""
    user = cognito_get_user(_load(), email=email, dry_run=False)
    if user:
        _json(_cognito_user_document(user))
        return
    output.error(f"User {email} not found")
    _exit(1)


def cognito_delete_user_cmd(
    email: str = Argument(..., help="Email address of the user to delete"),
    yes: bool = Option(False, "--yes", "-y", help="Skip confirmation"),
) -> CommandPlan:
    """Delete a Cognito user."""
    ctx = _load()

    def delete() -> None:
        if not yes and not confirm(f"Delete user {email}?"):
            output.print_text("Aborted")
            return
        cognito_delete_user(ctx, email=email, dry_run=False)

    if get_context().dry_run:
        cognito_delete_user(ctx, email=email, dry_run=True)
    return Plan(delete, {"Delete user": email})


def examples_create_cmd(
    agent_name: str = Option("example-agent", "--agent-name", help="Example agent name"),
    space_name: str = Option("example-space", "--space-name", help="Example space name"),
    device_name: str | None = Option(None, "--device-name", help="Device name"),
    seed_memories: bool = Option(True, "--seed-memories/--no-seed-memories", help="Seed example memories"),
) -> CommandPlan:
    """Create a reference example agent, space, and device."""
    return _plan_operation(
        examples_create,
        _load(),
        agent_name=agent_name,
        space_name=space_name,
        device_name=device_name,
        seed_memories=seed_memories,
    )


def test_cmd() -> CommandPlan:
    """Run the local unit test suite."""
    cmd = [sys.executable, "-m", "pytest"]
    repo_root = Path(__file__).resolve().parents[1]
    shared = repo_root / "layers" / "shared" / "python"
    pythonpath_parts = [str(repo_root), str(shared)]
    old_pythonpath = os.environ.get("PYTHONPATH")
    if old_pythonpath:
        pythonpath_parts.append(old_pythonpath)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(pythonpath_parts)
    return Plan(
        partial(subprocess.call, cmd, cwd=str(repo_root), env=env),
        {"command": f"PYTHONPATH={env['PYTHONPATH']} " + " ".join(cmd)},
    )


def recognition_install_service_cmd(
    python_executable: str = Option(..., "--python-executable", help="Absolute Python 3.12 executable path"),
    worker_source: str = Option(..., "--worker-source", help="Absolute recognition worker.py path"),
    wheelhouse: str = Option(..., "--wheelhouse", help="Absolute offline wheelhouse directory"),
    package_version: str = Option(..., "--package-version", help="Exact Marvain package version"),
    environment_source: str = Option(..., "--environment-source", help="Absolute populated environment file"),
    model_manifest_source: str = Option(..., "--model-manifest-source", help="Absolute pinned model manifest"),
    unit_source: str = Option(..., "--unit-source", help="Absolute checked-in systemd unit path"),
) -> CommandPlan:
    """Install the recognition worker service on an Amazon Linux 2023 host."""
    from marvain_cli.recognition_service import RecognitionInstallSpec, install_command_plan, run_install

    spec = RecognitionInstallSpec(
        service_user="marvain-recognition",
        service_group="marvain-recognition",
        unit_name="marvain-recognition.service",
        python_executable=Path(python_executable),
        install_root=Path("/opt/marvain-recognition"),
        worker_source=Path(worker_source),
        wheelhouse=Path(wheelhouse),
        package_version=package_version,
        environment_source=Path(environment_source),
        environment_destination=Path("/etc/marvain/recognition.env"),
        model_manifest_source=Path(model_manifest_source),
        model_manifest_destination=Path("/etc/marvain/recognition-models.json"),
        unit_source=Path(unit_source),
        unit_destination=Path("/etc/systemd/system/marvain-recognition.service"),
        health_path=Path("/var/lib/marvain-recognition/health.json"),
    ).validate()

    def install() -> None:
        results = run_install(spec)
        _json({"installed": True, "commands_completed": len(results), "unit_name": spec.unit_name})

    return Plan(install, {"dry_run": True, "commands": install_command_plan(spec, create_user=True, create_group=True)})


def _recognition_control(action: str) -> CommandPlan:
    from marvain_cli.recognition_service import control_command

    command = control_command(action=action, unit_name="marvain-recognition.service")

    def control() -> None:
        subprocess.run(command, check=True)
        _json({"ok": True, "action": action, "unit_name": "marvain-recognition.service"})

    return Plan(control, {"dry_run": True, "command": command})


def recognition_start_cmd() -> CommandPlan:
    """Start the recognition service."""
    return _recognition_control("start")


def recognition_stop_cmd() -> CommandPlan:
    """Stop the recognition service."""
    return _recognition_control("stop")


def recognition_restart_cmd() -> CommandPlan:
    """Restart the recognition service."""
    return _recognition_control("restart")


def recognition_status_cmd() -> None:
    """Report systemd and worker-health state."""
    from marvain_cli.recognition_service import run_commands, status_commands

    commands = status_commands(
        unit_name="marvain-recognition.service",
        health_path=Path("/var/lib/marvain-recognition/health.json"),
    )
    results = run_commands(commands)
    _json(
        {
            "unit": results[0].stdout,
            "health": json.loads(results[1].stdout),
        }
    )


def recognition_logs_cmd(
    lines: int = Option(200, "--lines", min=1, help="Journal lines to return"),
    follow: bool = Option(False, "--follow", help="Follow the journal"),
) -> None:
    """Read recognition service logs."""
    from marvain_cli.recognition_service import logs_command

    command = logs_command(unit_name="marvain-recognition.service", lines=lines, follow=follow)
    _exit(subprocess.call(command))


def guest_serve_cmd(credentials: Path = Option(..., "--credentials", help="Absolute path to a private guest login.")) -> None:
    """Run the invited AI's foreground MCP connector over stdio."""
    import asyncio

    from marvain_cli.guest import serve

    asyncio.run(serve(credentials))


def register(registry: CommandRegistry, spec: CliSpec) -> None:
    from marvain_cli.research import register_research

    _ = spec
    register_research(registry)
    register_group_commands(
        registry,
        "deployment",
        "Inspect and operate the selected deployment.",
        [
            ("inspect", deployment_inspect, required_policy(supports_json=True)),
            ("google-auth-status", deployment_google_auth_status, required_policy(supports_json=True)),
            ("prepare-google-auth", deployment_prepare_google_auth, required_policy(mutates_state=True, supports_json=True)),
            ("source-inputs", deployment_source_inputs, required_policy(supports_json=True)),
            ("launch-builder", deployment_launch_builder, required_policy(mutates_state=True)),
            ("builder-status", deployment_builder_status, required_policy(supports_json=True)),
            ("worker-logs", deployment_worker_logs, required_policy(supports_json=True)),
            ("room-dispatches", deployment_room_dispatches, required_policy(supports_json=True)),
            ("live-occupancy", deployment_live_occupancy, required_policy(supports_json=True)),
            ("start-builder", deployment_start_builder, required_policy(mutates_state=True, supports_json=True)),
            ("stop-builder", deployment_stop_builder, required_policy(mutates_state=True, supports_json=True)),
            ("builder-ssh-transport", deployment_builder_ssh_transport, required_policy()),
            ("builder-access", deployment_builder_access, required_policy(supports_json=True)),
            ("release-baseline", deployment_release_baseline,
             required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("builder-power-state", deployment_builder_power_state, required_policy(supports_json=True)),
            ("worker-scale", deployment_worker_scale, required_policy(mutates_state=True, long_running=True, supports_json=True)),
            ("database-power", deployment_database_power, required_policy(mutates_state=True, supports_json=True)),
            ("await-snapshot", deployment_await_snapshot, required_policy(supports_json=True, long_running=True)),
            ("migration-backlog", deployment_migration_backlog, required_policy(supports_json=True)),
            ("maintenance-traffic", deployment_maintenance_traffic, required_policy(mutates_state=True, supports_json=True, long_running=True), apply_plan),
            ("upgrade-aurora", deployment_upgrade_aurora,
             required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("await-upgrade", deployment_await_upgrade, required_policy(supports_json=True, long_running=True)),
            ("upgrade-events", deployment_upgrade_events, required_policy(supports_json=True)),
            ("upgrade-diagnostics", deployment_upgrade_diagnostics, required_policy(supports_json=True)),
            ("aurora-capacity", deployment_aurora_capacity, required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("continue-rollback", deployment_continue_rollback, required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("stack-failures", deployment_failures_cmd, required_policy(supports_json=True)),
            ("rollback-iam-events", rollback_iam_events_cmd, required_policy(supports_json=True)),
            ("retirement-inventory", deployment_retirement_inventory, required_policy(supports_json=True)),
            ("retirement-consumers", deployment_retirement_consumers, required_policy(supports_json=True)),
            ("retirement-references", deployment_retirement_references, required_policy(supports_json=True)),
            ("retirement-network", deployment_retirement_network, required_policy(supports_json=True)),
            ("retire-build-assets", deployment_retire_assets, required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("maintenance-inputs", deployment_maintenance_inputs, required_policy(supports_json=True)),
            ("migration-inputs", deployment_migration_inputs, required_policy(supports_json=True)),
            ("resource-ids", deployment_resource_ids, required_policy(supports_json=True)),
            ("inventory-failures", deployment_inventory_failures, required_policy(supports_json=True)),
            ("adopt-writer-results", deployment_adopt_writer_results,
             required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("migrate-research", deployment_migrate_research,
             required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("grant-operational-access", deployment_grant_operational_access,
             required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("align-public-owner", deployment_align_public_owner,
             required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("create-database-secret", deployment_create_database_secret,
             required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("database-schedule", deployment_database_schedule, required_policy(mutates_state=True, supports_json=True)),
            ("complete-target", deployment_complete_target, required_policy(mutates_state=True)),
            ("publish-image", deployment_publish_image, required_policy(mutates_state=True, long_running=True, supports_json=True)),
            ("repair-builder-push", deployment_repair_builder_push, required_policy(mutates_state=True, supports_json=True)),
            ("publish-built-image", deployment_publish_built_image, required_policy(mutates_state=True, long_running=True, supports_json=True)),
            ("create-dot-edge", deployment_create_dot_edge, required_policy(mutates_state=True, supports_json=True)),
            ("dot-status", deployment_dot_status, required_policy(supports_json=True)),
            ("create-bootstrap-network", deployment_create_bootstrap_network, required_policy(mutates_state=True, supports_json=True)),
            ("update-bootstrap-access", deployment_update_bootstrap_access,
             required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("bootstrap-network-status", deployment_bootstrap_network_status, required_policy(supports_json=True)),
            ("initialize-canonical", deployment_initialize_canonical, required_policy(mutates_state=True, long_running=True, supports_json=True)),
            ("prepare-release-config", deployment_prepare_release_config,
             required_policy(mutates_state=True, supports_json=True), apply_plan),
            ("set-parameter", deployment_set_parameter, required_policy(mutates_state=True), apply_plan),
            ("update-builder-stack", deployment_update_builder, required_policy(mutates_state=True, supports_json=True)),
            ("browser-activation", deployment_browser_activation, required_policy(mutates_state=True, supports_json=True)),
            ("set-packaging-bucket", deployment_set_packaging_bucket, required_policy(mutates_state=True), apply_plan),
        ],
    )
    register_group_commands(
        registry,
        "config",
        "Configuration management.",
        [
            ("path", config_path, EXEMPT),
            ("init", config_init, EXEMPT_MUTATING, apply_plan),
            ("validate", config_validate, required_policy()),
            ("show", config_show, required_policy(supports_json=True)),
        ],
    )
    register_command(
        registry,
        "build",
        build,
        required_policy(mutates_state=True, prereq_tags={MARVAIN_SAM_TAG}),
        apply=apply_plan,
    )
    register_command(
        registry,
        "deploy",
        deploy,
        required_policy(
            mutates_state=True,
            interactive=True,
            prereq_tags={MARVAIN_SAM_TAG},
        ),
        apply=apply_plan,
    )
    register_command(
        registry,
        "logs",
        logs,
        required_policy(mutates_state=True, long_running=True, prereq_tags={MARVAIN_SAM_TAG}),
        apply=apply_plan,
    )
    register_command(
        registry,
        "status",
        status_cmd,
        required_policy(mutates_state=True, supports_json=True, prereq_tags={MARVAIN_AWS_TAG}),
        apply=apply_plan,
    )
    register_command(
        registry,
        "teardown",
        teardown_cmd,
        required_policy(
            mutates_state=True,
            interactive=True,
            prereq_tags={MARVAIN_AWS_TAG},
        ),
        apply=apply_plan,
    )
    register_command(
        registry,
        "doctor",
        doctor_cmd,
        required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG, MARVAIN_SAM_TAG}),
        apply=apply_plan,
    )
    register_command(
        registry,
        "bootstrap",
        bootstrap_cmd,
        required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
        apply=apply_plan,
    )
    register_command(
        registry,
        "test",
        test_cmd,
        required_policy(mutates_state=True),
        apply=apply_plan,
    )
    from marvain_cli.smoke import smoke_gui_guide_cmd, smoke_v1_dev_cmd, smoke_v1_local_cmd

    register_group_commands(
        registry,
        "smoke",
        "V1 runtime smoke commands.",
        [
            ("v1-local", smoke_v1_local_cmd, required_policy(supports_json=True)),
            ("v1-dev", smoke_v1_dev_cmd, required_policy(mutates_state=True, supports_json=True, prereq_tags={MARVAIN_AWS_TAG})),
            ("gui-guide", smoke_gui_guide_cmd, required_policy(supports_json=True)),
        ],
    )
    register_group_commands(
        registry,
        "guest",
        "Invited AI connection for Live Session.",
        [("serve", guest_serve_cmd, required_policy(mutates_state=True, long_running=True))],
    )
    from marvain_cli.dot import serve_cmd as dot_serve_cmd

    register_group_commands(
        registry,
        "dot",
        "Dedicated dot MCP service.",
        [("serve", dot_serve_cmd, required_policy(mutates_state=True, long_running=True))],
    )
    from marvain_cli.simulate import two_devices_cmd

    register_group_commands(
        registry,
        "simulate",
        "Local deterministic simulation reports.",
        [
            ("two-devices", two_devices_cmd, required_policy(supports_json=True)),
        ],
    )
    from marvain_cli.failure import inject_cmd

    register_group_commands(
        registry,
        "failure",
        "Local deterministic failure-injection reports.",
        [
            ("inject", inject_cmd, required_policy(supports_json=True)),
        ],
    )
    register_group_commands(
        registry,
        "monitor",
        "Monitoring helpers.",
        [
            (
                "outputs",
                monitor_outputs_cmd,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
            (
                "status",
                monitor_status_cmd,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
        ],
    )
    register_group_commands(
        registry,
        "gui",
        "Local GUI server management.",
        [
            ("start", gui_start_cmd, required_policy(mutates_state=True, long_running=True), apply_plan),
            ("stop", gui_stop_cmd, required_policy(mutates_state=True), apply_plan),
            ("restart", gui_restart_cmd, required_policy(mutates_state=True, long_running=True), apply_plan),
            ("status", gui_status_cmd, required_policy(mutates_state=True), apply_plan),
            ("logs", gui_logs_cmd, required_policy(mutates_state=True, long_running=True), apply_plan),
        ],
    )
    register_group_commands(
        registry,
        "agent",
        "Agent worker management.",
        [
            (
                "publish-image",
                agent_publish_image_cmd,
                required_policy(
                    supports_json=True,
                    mutates_state=True,
                    long_running=True,
                    prereq_tags={MARVAIN_AWS_TAG},
                ),
                apply_plan,
            ),
            (
                "prepare-deployment",
                agent_prepare_deployment_cmd,
                required_policy(
                    supports_json=True,
                    mutates_state=True,
                    long_running=True,
                    prereq_tags={MARVAIN_AWS_TAG},
                ),
                apply_plan,
            ),
            (
                "finalize-deployment",
                agent_finalize_deployment_cmd,
                required_policy(
                    supports_json=True,
                    mutates_state=True,
                    long_running=True,
                    prereq_tags={MARVAIN_AWS_TAG},
                ),
                apply_plan,
            ),
            ("start", agent_start_cmd, required_policy(mutates_state=True, long_running=True), apply_plan),
            ("stop", agent_stop_cmd, required_policy(mutates_state=True), apply_plan),
            (
                "restart",
                agent_restart_cmd,
                required_policy(mutates_state=True, long_running=True),
                apply_plan,
            ),
            (
                "rebuild",
                agent_rebuild_cmd,
                required_policy(mutates_state=True, long_running=True),
                apply_plan,
            ),
            ("status", agent_status_cmd, required_policy(mutates_state=True), apply_plan),
            ("logs", agent_logs_cmd, required_policy(mutates_state=True, long_running=True), apply_plan),
            ("export", agent_export_cmd, required_policy(mutates_state=True, supports_json=True, prereq_tags={MARVAIN_AWS_TAG})),
            ("backup", agent_export_cmd, required_policy(mutates_state=True, supports_json=True, prereq_tags={MARVAIN_AWS_TAG})),
        ],
    )
    register_group_commands(
        registry,
        "recognition",
        "Recognition worker service management.",
        [
            (
                "install-service",
                recognition_install_service_cmd,
                required_policy(mutates_state=True, interactive=True),
                apply_plan,
            ),
            ("start", recognition_start_cmd, required_policy(mutates_state=True), apply_plan),
            ("stop", recognition_stop_cmd, required_policy(mutates_state=True), apply_plan),
            ("restart", recognition_restart_cmd, required_policy(mutates_state=True), apply_plan),
            ("status", recognition_status_cmd, required_policy(supports_json=True)),
            (
                "logs",
                recognition_logs_cmd,
                required_policy(long_running=True),
            ),
        ],
    )
    register_group_commands(
        registry,
        "init",
        "Initialization helpers.",
        [
            (
                "db",
                init_db_cmd,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
            (
                "tapdb",
                init_tapdb_cmd,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
        ],
    )
    register_group_commands(
        registry,
        "members",
        "Agent membership management.",
        [
            (
                "claim-owner",
                members_claim_owner,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
            (
                "invite",
                members_invite,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
            (
                "list",
                members_list,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
            (
                "update",
                members_update,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
            (
                "revoke",
                members_revoke,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
        ],
    )
    register_group_commands(
        registry,
        "devices",
        "Device token management and detection.",
        [
            (
                "register",
                devices_register,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
            ("detect", devices_detect, required_policy()),
        ],
    )
    register_group_commands(
        registry,
        "cognito",
        "Cognito user management commands.",
        [
            (
                "create-user",
                cognito_create_user_cmd,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
            (
                "set-password",
                cognito_set_password_cmd,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            ),
            ("list-users", cognito_list_users_cmd, required_policy(supports_json=True, prereq_tags={MARVAIN_AWS_TAG})),
            ("get-user", cognito_get_user_cmd, required_policy(supports_json=True, prereq_tags={MARVAIN_AWS_TAG})),
            (
                "delete-user",
                cognito_delete_user_cmd,
                required_policy(
                    mutates_state=True,
                    interactive=True,
                    prereq_tags={MARVAIN_AWS_TAG},
                ),
                apply_plan,
            ),
        ],
    )
    register_group_commands(
        registry,
        "examples",
        "Example configuration management.",
        [
            (
                "create",
                examples_create_cmd,
                required_policy(mutates_state=True, prereq_tags={MARVAIN_AWS_TAG}),
                apply_plan,
            )
        ],
    )
