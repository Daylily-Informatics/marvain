"""Inspect and operate an explicitly selected Marvain deployment target."""
from __future__ import annotations

from typing import Any
import json
import re
from pathlib import Path

from marvain_cli.config import ConfigError, save_config_dict

import boto3
from botocore.session import Session as BotocoreSession
from botocore.exceptions import BotoCoreError, ClientError


_REQUIRED_SOURCE_PARAMETERS = (
    "OperationalDbSecretArn", "TapdbRuntimeSecretArn", "TapdbRuntimeUsername",
    "LiveKitUrl", "OpenAICredentialsSecretArn", "LiveKitCredentialsSecretArn",
    "AgentWorkerImageUri", "AgentWorkerVersion", "AgentWorkerHubDeviceTokenSecretArn",
    "AgentWorkerDesiredCount", "ArtifactCorsAllowedOrigins", "MarvainV4BindingsSecretArn", "OpenAIEmbedModel",
    "DotEventsMode", "DotEventsSecretArn",
)


_DEPLOYMENT_ACCOUNTS = {"us-east-1": "670484050738", "us-east-2": "108782052779"}


def _deployment_account(region: str) -> str:
    if region not in _DEPLOYMENT_ACCOUNTS:
        raise ConfigError("Select a configured Marvain deployment region")
    return _DEPLOYMENT_ACCOUNTS[region]


def _require_operator(profile: str, region: str, *, target_region: str | None = None) -> None:
    """Select the operator by its explicit Identity Center account and role."""
    if target_region is None and region == "us-east-1":
        if profile != "marvain-daylily":
            raise ConfigError("Select the dedicated marvain-daylily role profile")
        selected = BotocoreSession(profile=profile).get_scoped_config()
        expected = f"arn:aws:iam::{_deployment_account(region)}:role/daylily-marvain-deployer"
        if selected.get("role_arn") != expected or selected.get("source_profile") != "daylily-service":
            raise ConfigError("Daylily requires the scoped Marvain deployment role")
        return
    if target_region is None:
        target_region = "us-east-2"
    if not profile or profile in {"lsmc", "default"} or region != target_region:
        raise ConfigError(f"Select a named personal PlatformPowerUser SSO profile in {target_region}")
    try:
        config = BotocoreSession(profile=profile).get_scoped_config()
    except BotoCoreError as exc:
        raise ConfigError(f"Cannot load selected SSO profile {profile}") from exc
    if config.get("sso_account_id") != "108782052779" or config.get("sso_role_name") != "PlatformPowerUser":
        raise ConfigError("Select the PlatformPowerUser SSO role for Marvain account 108782052779")


def _require_builder(profile: str, region: str) -> None:
    """Use the dedicated instance role after the builder has identified itself via IMDS."""
    if not profile or profile == "default" or region not in _DEPLOYMENT_ACCOUNTS:
        raise ConfigError("An explicit EC2 builder profile and deployment region are required")
    try:
        config = BotocoreSession(profile=profile).get_scoped_config()
    except BotoCoreError as exc:
        raise ConfigError(f"Cannot load selected EC2 profile {profile}") from exc
    builder_role = f"arn:aws:iam::{_deployment_account(region)}:role/marvain4-prod-release-prerequisites-builder-role"
    if config.get("credential_source") != "Ec2InstanceMetadata" or config.get("role_arn") != builder_role:
        raise ConfigError("Select the Marvain release builder's EC2 instance role profile")


def _livekit_connection(ctx: Any) -> tuple[str, str, str]:
    from marvain_cli.ops import _fetch_secret_json, aws_stack_outputs

    outputs = aws_stack_outputs(ctx, dry_run=False)
    url, arn = outputs.get("LiveKitUrl"), outputs.get("LiveKitSecretArn")
    if not url or not arn:
        raise ConfigError("The stack must expose LiveKitUrl and LiveKitSecretArn")
    credentials = _fetch_secret_json(arn, ctx.env.aws_profile, ctx.env.aws_region)
    if not credentials.get("api_key") or not credentials.get("api_secret"):
        raise ConfigError("The selected LiveKit credential is incomplete")
    return url, credentials["api_key"], credentials["api_secret"]


def live_occupancy(*, ctx: Any) -> dict[str, int]:
    """Count occupied rooms on the configured LiveKit project without displaying identities."""
    import asyncio

    from livekit import api

    async def occupancy():
        async with api.LiveKitAPI(*_livekit_connection(ctx)) as client:
            result = await client.room.list_rooms(api.ListRoomsRequest())
            return {"occupied_rooms": sum(room.num_participants > 0 for room in result.rooms),
                    "participants": sum(room.num_participants for room in result.rooms)}

    try:
        return asyncio.run(occupancy())
    except api.TwirpError as exc:
        raise ConfigError(f"Cannot determine LiveKit occupancy ({exc.code})") from None


def room_dispatches(*, ctx: Any, room: str) -> dict[str, Any]:
    """Read the provider's job assignments for one exact room, without participant metadata."""
    import asyncio

    from livekit import api

    if not room.strip():
        raise ConfigError("An exact LiveKit room is required")

    async def read_assignments() -> list[dict[str, Any]]:
        async with api.LiveKitAPI(*_livekit_connection(ctx)) as client:
            dispatches = await client.agent_dispatch.list_dispatch(room)
            return [
                {
                    "agent_name": dispatch.agent_name,
                    "dispatch_id": dispatch.id,
                    "jobs": [
                        {
                            "job_id": job.id,
                            "worker_id": job.state.worker_id,
                            "status": api.JobStatus.Name(job.state.status),
                            "has_error": bool(job.state.error),
                        }
                        for job in dispatch.state.jobs
                    ],
                }
                for dispatch in dispatches
            ]

    try:
        return {"room": room, "dispatches": asyncio.run(read_assignments())}
    except api.TwirpError as exc:
        raise ConfigError(f"LiveKit dispatch lookup failed ({exc.code})") from None


def worker_logs(*, ctx: Any, since_minutes: int) -> dict[str, Any]:
    """Read the selected ECS worker's CloudWatch log group."""
    from datetime import datetime, timedelta, timezone
    from marvain_cli.ops import aws_stack_outputs

    outputs = aws_stack_outputs(ctx, dry_run=False)
    group = outputs.get("AgentWorkerLogGroupName")
    if not group:
        raise ConfigError("Selected stack has no AgentWorkerLogGroupName output")
    client = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("logs")
    start = datetime.now(timezone.utc) - timedelta(minutes=since_minutes)
    events = []
    for page in client.get_paginator("filter_log_events").paginate(
        logGroupName=group, startTime=int(start.timestamp() * 1000),
    ):
        events.extend({"timestamp": event["timestamp"], "message": event["message"],
                       "stream": event["logStreamName"]} for event in page["events"])
    return {"log_group": group, "events": events}


def inspect_target(*, profile: str, region: str, stack_name: str | None) -> dict[str, Any]:
    """Inspect only the selected account and region; never fetch secret values."""
    _require_operator(profile, region)
    try:
        session = boto3.Session(profile_name=profile, region_name=region)
    except BotoCoreError as exc:
        raise ValueError(f"Cannot initialize selected AWS profile: {type(exc).__name__}") from exc
    result: dict[str, Any] = {"profile": profile, "region": region, "required_sam_parameters": _REQUIRED_SOURCE_PARAMETERS}
    errors: dict[str, str] = {}

    def capture(label: str, operation: Any) -> None:
        try:
            result[label] = operation()
        except (ClientError, BotoCoreError) as exc:
            code = exc.response.get("Error", {}).get("Code", type(exc).__name__) if isinstance(exc, ClientError) else type(exc).__name__
            errors[label] = str(code)

    def identity() -> dict[str, str]:
        caller = session.client("sts").get_caller_identity()
        return {"account": caller["Account"], "arn": caller["Arn"]}

    def region_state() -> dict[str, str]:
        response = session.client("ec2").describe_regions(RegionNames=[region], AllRegions=True)
        selected = response["Regions"][0]
        return {"region": selected["RegionName"], "opt_in_status": selected.get("OptInStatus", "unknown")}

    def instances(*, cluster: bool) -> list[dict[str, str]]:
        filters = [{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]
        filters.append({"Name": "tag-key", "Values": ["parallelcluster:cluster-name"]} if cluster else
                       {"Name": "tag:Name", "Values": ["*build*", "*Build*", "*deploy*", "*Deploy*"]})
        rows = []
        for page in session.client("ec2").get_paginator("describe_instances").paginate(Filters=filters):
            for reservation in page.get("Reservations", []):
                for item in reservation.get("Instances", []):
                    tags = {tag["Key"]: tag["Value"] for tag in item.get("Tags", [])}
                    rows.append({"instance_id": item["InstanceId"], "state": item["State"]["Name"],
                                 "instance_type": item["InstanceType"], "name": tags.get("Name", ""),
                                 "parallelcluster": tags.get("parallelcluster:cluster-name", "")})
        return rows

    def secrets_metadata() -> list[dict[str, str]]:
        found: dict[str, dict[str, str]] = {}
        for term in ("marvain", "openai", "livekit"):
            pages = session.client("secretsmanager").get_paginator("list_secrets").paginate(
                Filters=[{"Key": "name", "Values": [term]}]
            )
            for page in pages:
                for item in page.get("SecretList", []):
                    if "DeletedDate" not in item:
                        found[item["ARN"]] = {"name": item["Name"], "arn": item["ARN"]}
        return list(found.values())

    def exact_stack() -> dict[str, str]:
        selected = session.client("cloudformation").describe_stacks(StackName=stack_name)["Stacks"][0]
        return {"name": selected["StackName"], "status": selected["StackStatus"], "stack_id": selected["StackId"]}

    capture("identity", identity)
    capture("region_status", region_state)
    capture("parallelcluster_tagged_instances", lambda: instances(cluster=True))
    capture("builder_name_candidates", lambda: instances(cluster=False))
    capture("matching_secret_metadata", secrets_metadata)
    if stack_name:
        capture("exact_stack", exact_stack)
    result["inspection_limits"] = [
        "ParallelCluster detection covers EC2 instances with the parallelcluster:cluster-name tag, not all DYEC history.",
        "Builder candidates are name-filtered and do not establish authorization, software, or availability.",
        "Secret search covers name prefixes marvain, openai, or livekit; it does not read secret values.",
    ]
    if errors:
        result["errors"] = errors
    return result


def prepare_release_config(
    ctx: Any, *, destination: str, version: str, worker_image: str, recognition_image: str,
    operational_secret: str, tapdb_secret: str, tapdb_user: str, dry_run: bool,
) -> dict[str, str]:
    """Stage one explicit environment without copying login state, devices or old outputs."""
    import os

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    path = Path(destination)
    if not path.is_absolute() or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ConfigError("Provide an absolute destination and a numeric release tag")
    if operational_secret == tapdb_secret or tapdb_user in {"agenthub", "marvain_operational"}:
        raise ConfigError("Select distinct operational and TapDB runtime identities")
    for arn in (operational_secret, tapdb_secret):
        if not re.fullmatch(rf"arn:aws:secretsmanager:{ctx.env.aws_region}:{_deployment_account(ctx.env.aws_region)}:secret:[^:]+", arn):
            raise ConfigError("Select the deployment runtime secret ARNs")
    for image in (worker_image, recognition_image):
        if not re.fullmatch(rf"{_deployment_account(ctx.env.aws_region)}\.dkr\.ecr\.{ctx.env.aws_region}\.amazonaws\.com/[a-z0-9._/-]+@sha256:[0-9a-f]{{64}}", image):
            raise ConfigError("Select the published deployment ECR image digest URIs")
    sam = ctx.env.raw["sam"]
    parameters = {
        **sam["parameter_overrides"], "OperationalDbSecretArn": operational_secret,
        "TapdbRuntimeSecretArn": tapdb_secret, "TapdbRuntimeUsername": tapdb_user,
        "AgentWorkerImageUri": worker_image, "RecognitionImageUri": recognition_image,
        "AgentWorkerVersion": version,
    }
    env = {
        "aws_profile": ctx.env.aws_profile, "aws_region": ctx.env.aws_region, "stack_name": ctx.env.stack_name,
        "sam": {**sam, "parameter_overrides": parameters},
    }
    if not dry_run:
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
        os.close(fd)
        save_config_dict(path, {"default_env": ctx.env.env, "envs": {ctx.env.env: env}})
    return {"config": str(path), "version": version, "stack": ctx.env.stack_name,
            "status": "planned" if dry_run else "staged"}


def set_parameter(ctx: Any, *, name: str, value: str, dry_run: bool) -> None:
    """Set exactly one declared SAM parameter without printing its value."""
    sam = ctx.env.raw.get("sam")
    if not isinstance(sam, dict) or not isinstance(sam.get("parameter_overrides"), dict):
        raise ConfigError("Selected environment requires sam.parameter_overrides mapping")
    template_path = Path(str(sam.get("template") or "template.yaml"))
    if not template_path.is_absolute():
        template_path = Path(__file__).resolve().parents[1] / template_path
    text = template_path.read_text(encoding="utf-8")
    match = re.search(r"(?ms)^Parameters:\s*\n(.*?)(?=^[A-Za-z][A-Za-z0-9]*:\s*(?:\n|$))", text)
    if match is None:
        raise ConfigError("SAM template has no Parameters section")
    names = set(re.findall(r"(?m)^  ([A-Za-z][A-Za-z0-9]*):\s*$", match.group(1)))
    if name not in names:
        raise ConfigError("Parameter is not declared by the selected SAM template")
    if not value.strip():
        raise ConfigError("Parameter value is required")
    if "SecretArn" in name and not re.fullmatch(r"arn:[^:]+:secretsmanager:[^:]+:[0-9]{12}:secret:.+", value):
        raise ConfigError("Secret ARN parameter requires a Secrets Manager ARN, not credential material")
    if not dry_run:
        sam["parameter_overrides"][name] = value
        save_config_dict(ctx.config_path, ctx.cfg)


def set_packaging_bucket(ctx: Any, *, bucket: str, dry_run: bool) -> None:
    """Set the selected environment's explicit SAM packaging bucket."""
    sam = ctx.env.raw.get("sam")
    if not isinstance(sam, dict):
        raise ConfigError("Selected environment requires a sam mapping")
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket):
        raise ConfigError("A valid explicit S3 bucket name is required")
    if not dry_run:
        sam["s3_bucket"] = bucket
        save_config_dict(ctx.config_path, ctx.cfg)


def source_inputs(*, source_config: str, source_env: str, livekit_url_source: str, source_profile: str, source_region: str) -> dict[str, Any]:
    """Expose only selected non-secret source references for target preparation."""
    from marvain_cli.config import load_config_dict

    path = Path(source_config)
    if not path.is_absolute():
        raise ConfigError("source_config must be an absolute path")
    env = load_config_dict(path).get("envs", {}).get(source_env)
    if not isinstance(env, dict):
        raise ConfigError("source environment is not configured")
    sam = env.get("sam")
    params = sam.get("parameter_overrides") if isinstance(sam, dict) else None
    if not isinstance(params, dict):
        raise ConfigError("source SAM parameter overrides are not configured")
    keys = ("OpenAICredentialsSecretArn", "LiveKitCredentialsSecretArn", "LiveKitUrl")
    if livekit_url_source not in {"parameter_overrides", "resources"}:
        raise ConfigError("livekit_url_source must explicitly select parameter_overrides or resources")
    url_data = params if livekit_url_source == "parameter_overrides" else env.get("resources")
    if not isinstance(url_data, dict):
        raise ConfigError("selected LiveKit URL source is not configured")
    selected = {key: str(params.get(key) or "").strip() for key in keys[:2]}
    selected["LiveKitUrl"] = str(url_data.get("LiveKitUrl") or "").strip()
    missing = [key for key, value in selected.items() if not value]
    if missing:
        raise ConfigError("source config lacks explicit references: " + ", ".join(missing))
    for key in keys[:2]:
        if not re.fullmatch(r"arn:[^:]+:secretsmanager:[^:]+:[0-9]{12}:secret:.+", selected[key]):
            raise ConfigError(f"{key} is not a Secrets Manager ARN")
    profile, region = source_profile.strip(), source_region.strip()
    if not profile or profile == "default" or not region:
        raise ConfigError("source profile and region must be explicitly selected")
    return {"config_path": str(path), "environment": source_env, "profile": profile, "region": region, **selected}


def launch_builder(*, ctx: Any, public_key_path: str, ssh_cidr: str) -> dict[str, str]:
    """Create the explicitly selected, isolated builder prerequisites without rollback."""
    import ipaddress

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    key_path = Path(public_key_path)
    if not key_path.is_absolute():
        raise ConfigError("public key path must be absolute")
    public_key = key_path.read_text(encoding="utf-8").strip()
    if not public_key.startswith("ssh-ed25519 "):
        raise ConfigError("the selected builder key must be an ed25519 public key")
    try:
        network = ipaddress.ip_network(ssh_cidr, strict=True)
    except ValueError as exc:
        raise ConfigError("SSH access must be an explicit IPv4 /32") from exc
    if network.version != 4 or network.prefixlen != 32:
        raise ConfigError("SSH access must be an explicit IPv4 /32")
    env = ctx.env.raw
    deployment = env.setdefault("deployment", {})
    if not isinstance(deployment, dict):
        raise ConfigError("environment deployment field must be a mapping")
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    account = session.client("sts").get_caller_identity()["Account"]
    stack_name = f"{ctx.env.stack_name}-release-prerequisites"
    role_arn = f"arn:aws:iam::{account}:role/{stack_name}-builder-role"
    root = Path(__file__).resolve().parents[1]
    user_data = (root / "infrastructure" / "builder_bootstrap.sh").read_text(encoding="utf-8").replace(
        "__BUILDER_ROLE_ARN__", role_arn
    ).replace("__BUILDER_REGION__", ctx.env.aws_region)
    image_id = session.client("ssm").get_parameter(
        Name="/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
    )["Parameter"]["Value"]
    response = session.client("cloudformation").create_stack(
        StackName=stack_name,
        TemplateBody=(root / "infrastructure" / "deployment_prerequisites.yaml").read_text(encoding="utf-8"),
        Parameters=[{"ParameterKey": "BuilderImageId", "ParameterValue": image_id},
                    {"ParameterKey": "BuilderPublicKey", "ParameterValue": public_key},
                    {"ParameterKey": "BuilderSshCidr", "ParameterValue": str(network)},
                    {"ParameterKey": "BuilderUserData", "ParameterValue": user_data}],
        Capabilities=["CAPABILITY_NAMED_IAM"], DisableRollback=True,
        Tags=[{"Key": "project", "Value": "marvain"}],
    )
    env["aws_profile"], env["aws_region"] = ctx.env.aws_profile, ctx.env.aws_region
    deployment["prerequisite_stack_name"] = stack_name
    deployment["prerequisite_stack_id"] = response["StackId"]
    save_config_dict(ctx.config_path, ctx.cfg)
    return {"stack_name": stack_name, "stack_id": response["StackId"], "status": "create_submitted",
            "config_path": str(ctx.config_path)}


def builder_status(*, ctx: Any) -> dict[str, Any]:
    """Read the selected prerequisite stack's controlling status and outputs."""
    deployment = ctx.env.raw.get("deployment")
    if not isinstance(deployment, dict) or not deployment.get("prerequisite_stack_id"):
        raise ConfigError("selected config has no prerequisite stack receipt")
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    stack = session.client("cloudformation").describe_stacks(StackName=deployment["prerequisite_stack_id"])["Stacks"][0]
    return {"stack_id": stack["StackId"], "stack_name": stack["StackName"], "status": stack["StackStatus"],
            "reason": stack.get("StackStatusReason", ""),
            "outputs": {item["OutputKey"]: item["OutputValue"] for item in stack.get("Outputs", [])}}


def complete_target(*, ctx: Any, source_config: str, source_env: str, source_profile: str,
                    source_region: str, livekit_url_source: str, worker_desired_count: int) -> dict[str, Any]:
    """Persist prerequisite outputs and create only explicitly selected target secrets."""
    import json
    import secrets

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    if ctx.env.aws_region == "us-east-1":
        if (source_profile, source_region) != (ctx.env.aws_profile, ctx.env.aws_region):
            raise ConfigError("Daylily provider credentials must come from the selected Virginia account")
    else:
        _require_operator(source_profile, source_region, target_region="us-west-1")
    if worker_desired_count not in (0, 1):
        raise ConfigError("worker desired count must be explicitly 0 or 1")
    source = source_inputs(source_config=source_config, source_env=source_env, source_profile=source_profile,
                           source_region=source_region, livekit_url_source=livekit_url_source)
    state = builder_status(ctx=ctx)
    if state["status"] not in {"CREATE_COMPLETE", "UPDATE_COMPLETE"}:
        raise ConfigError(f"Prerequisite stack is {state['status']}; create must complete first")
    outputs = state["outputs"]
    for field in ("SourceBucket", "WorkerRepositoryUri", "DotRepositoryUri", "BuilderInstanceId", "BuilderPublicIp"):
        if not outputs.get(field):
            raise ConfigError(f"Prerequisite stack is missing required output {field}")
    target = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    target_account = target.client("sts").get_caller_identity()["Account"]
    for field in ("OpenAICredentialsSecretArn", "LiveKitCredentialsSecretArn"):
        parts = source[field].split(":")
        if parts[3] != source_region or parts[4] != target_account:
            raise ConfigError(f"{field} must refer to the selected source region and target account")
    source_client = boto3.Session(profile_name=source_profile, region_name=source_region).client("secretsmanager")
    target_client = target.client("secretsmanager")
    sam = ctx.env.raw.get("sam")
    if not isinstance(sam, dict) or not isinstance(sam.get("parameter_overrides"), dict):
        raise ConfigError("Selected environment requires sam.parameter_overrides mapping")
    params = sam["parameter_overrides"]
    deployment = ctx.env.raw["deployment"]
    deployment["worker_repository_uri"] = outputs["WorkerRepositoryUri"]
    deployment["dot_repository_uri"] = outputs["DotRepositoryUri"]
    deployment["builder_instance_id"] = outputs["BuilderInstanceId"]
    deployment["builder_public_ip"] = outputs["BuilderPublicIp"]
    sam["s3_bucket"] = outputs["SourceBucket"]
    params["LiveKitUrl"] = source["LiveKitUrl"]
    params["AgentWorkerDesiredCount"] = str(worker_desired_count)
    save_config_dict(ctx.config_path, ctx.cfg)

    def create_target(parameter: str, suffix: str, value: dict[str, Any]) -> None:
        if params.get(parameter):
            return
        response = target_client.create_secret(
            Name=f"{ctx.env.stack_name}/{suffix}", **value,
            Tags=[{"Key": "project", "Value": "marvain"}],
        )
        params[parameter] = response["ARN"]
        save_config_dict(ctx.config_path, ctx.cfg)

    for parameter, suffix in (("OpenAICredentialsSecretArn", "openai"),
                              ("LiveKitCredentialsSecretArn", "livekit")):
        if not params.get(parameter):
            value = source_client.get_secret_value(SecretId=source[parameter])
            if "SecretString" in value:
                secret_value = {"SecretString": value["SecretString"]}
            elif "SecretBinary" in value:
                secret_value = {"SecretBinary": value["SecretBinary"]}
            else:
                raise ConfigError(f"Source {parameter} has no secret value")
            create_target(parameter, suffix, secret_value)
    create_target("AgentWorkerHubDeviceTokenSecretArn", "agent-worker-device-token",
                  {"SecretString": json.dumps({"device_token": secrets.token_hex(32)})})
    create_target("MarvainV4BindingsSecretArn", "v4-bindings", {"SecretString": "{}"})
    return {"status": "prerequisites_ready", "config_path": str(ctx.config_path), "builder": outputs["BuilderInstanceId"],
            "builder_public_ip": outputs["BuilderPublicIp"], "packaging_bucket": outputs["SourceBucket"],
            "worker_repository_uri": outputs["WorkerRepositoryUri"], "dot_repository_uri": outputs["DotRepositoryUri"],
            "target_secret_arns": {key: params[key] for key in ("OpenAICredentialsSecretArn", "LiveKitCredentialsSecretArn",
                                                                  "AgentWorkerHubDeviceTokenSecretArn", "MarvainV4BindingsSecretArn")}}


def publish_image(*, profile: str, region: str, repository_uri: str, release_version: str,
                  source_dir: str, builder_instance_id: str, image_kind: str) -> dict[str, str]:
    """Build and publish the final image on the explicitly selected EC2 builder."""
    import base64
    import json
    import platform
    import subprocess
    import urllib.request

    if platform.system() != "Linux":
        raise ConfigError("Container images may be built only on the selected Linux EC2 builder")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", release_version):
        raise ConfigError("release_version must be an explicit numeric semver tag")
    if image_kind not in {"worker", "dot", "recognition"}:
        raise ConfigError("image_kind must be worker, dot or recognition")
    if not re.fullmatch(rf"{_deployment_account(region)}\.dkr\.ecr\.{region}\.amazonaws\.com/[a-z0-9][a-z0-9._/-]*", repository_uri):
        raise ConfigError("repository_uri must identify the selected deployment ECR repository")
    root = Path(source_dir)
    if not root.is_absolute() or not root.is_dir():
        raise ConfigError("source_dir must be the absolute path to the selected release archive")
    try:
        token_req = urllib.request.Request("http://169.254.169.254/latest/api/token", method="PUT",
                    headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
        with urllib.request.urlopen(token_req, timeout=5) as response:
            token = response.read().decode("ascii")
        identity_req = urllib.request.Request("http://169.254.169.254/latest/dynamic/instance-identity/document",
                    headers={"X-aws-ec2-metadata-token": token})
        with urllib.request.urlopen(identity_req, timeout=5) as response:
            identity = json.load(response)
    except Exception as exc:
        raise ConfigError("Selected EC2 builder identity is unavailable") from exc
    if identity.get("instanceId") != builder_instance_id or identity.get("region") != region:
        raise ConfigError("Current EC2 instance does not match the selected builder and region")
    _require_builder(profile, region)
    dockerfile = {"worker":"apps/agent_worker/Dockerfile", "dot":"apps/dot_service/Dockerfile",
                  "recognition":"functions/recognition_voice/Dockerfile"}[image_kind]
    argument = "MARVAIN_WORKER_VERSION" if image_kind == "worker" else "MARVAIN_RELEASE_VERSION"
    image_tag = f"{repository_uri}:{release_version}"
    session = boto3.Session(profile_name=profile, region_name=region)
    authorization = session.client("ecr").get_authorization_token(registryIds=[repository_uri.split(".", 1)[0]])
    entry = authorization["authorizationData"][0]
    username, password = base64.b64decode(entry["authorizationToken"]).decode("utf-8").split(":", 1)
    login = subprocess.run(["docker", "login", "--username", username, "--password-stdin", entry["proxyEndpoint"]],
                           input=password, text=True, capture_output=True, cwd=root)
    if login.returncode != 0:
        raise ConfigError("Docker registry login failed")
    built = subprocess.run(["docker", "build", "--file", dockerfile, "--build-arg", f"{argument}={release_version}",
                            "--tag", image_tag, "."], cwd=root)
    if built.returncode != 0:
        raise ConfigError("Final tagged container image build failed")
    pushed = subprocess.run(["docker", "push", image_tag], cwd=root, text=True, capture_output=True)
    if pushed.returncode != 0:
        raise ConfigError(f"Final image push failed: {pushed.stderr.strip()}")
    match = re.search(r"digest:\s*(sha256:[0-9a-f]{64})", pushed.stdout)
    if not match:
        raise ConfigError("Image push succeeded but did not return a digest")
    return {"kind": image_kind, "version": release_version, "image_uri": f"{repository_uri}@{match.group(1)}",
            "builder_instance_id": builder_instance_id, "status": "published"}


def deploy_dot_disabled(*, ctx: Any) -> dict[str, str]:
    """Create the dedicated dot edge in explicitly disabled runtime mode."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    deployment = ctx.env.raw.get("deployment")
    if not isinstance(deployment, dict) or not deployment.get("dot_repository_uri"):
        raise ConfigError("Dot repository receipt is required in the selected config")
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    cloudformation = session.client("cloudformation")
    hub = cloudformation.describe_stacks(StackName=ctx.env.stack_name)["Stacks"][0]
    outputs = {item["OutputKey"]: item["OutputValue"] for item in hub.get("Outputs", [])}
    mapping = {"VpcId": "MarvainVpcId", "PrivateSubnetAId": "MarvainPrivateSubnetAId",
               "PrivateSubnetBId": "MarvainPrivateSubnetBId", "EcsClusterName": "AgentWorkerClusterName",
               "AuroraSecurityGroupId": "MarvainAuroraSecurityGroupId", "AuroraEndpoint": "MarvainAuroraEndpoint",
               "AuroraPort": "MarvainAuroraPort", "AuroraDatabaseName": "MarvainAuroraDatabaseName",
               "AuroraClusterIdentifier": "MarvainAuroraClusterIdentifier",
               "SecretsEndpointSecurityGroupId": "MarvainSecretsEndpointSecurityGroupId"}
    missing = [name for name in mapping.values() if not outputs.get(name)]
    if missing:
        raise ConfigError("Selected Hub stack lacks required dot outputs: " + ", ".join(missing))
    params = [{"ParameterKey": key, "ParameterValue": outputs[value]} for key, value in mapping.items()]
    params.extend([{"ParameterKey": "DotRuntimeMode", "ParameterValue": "disabled"},
                   {"ParameterKey": "DotImageRepositoryUri", "ParameterValue": str(deployment["dot_repository_uri"])}])
    path = Path(__file__).resolve().parents[1] / "infrastructure" / "dot_service.yaml"
    name = f"{ctx.env.stack_name}-dot"
    result = cloudformation.create_stack(StackName=name, TemplateBody=path.read_text(encoding="utf-8"),
        Parameters=params, Capabilities=["CAPABILITY_IAM"], DisableRollback=True,
        Tags=[{"Key": "project", "Value": "marvain"}])
    deployment["dot_stack_id"] = result["StackId"]
    save_config_dict(ctx.config_path, ctx.cfg)
    return {"stack_name": name, "stack_id": result["StackId"], "status": "create_submitted"}


def dot_status(*, ctx: Any) -> dict[str, Any]:
    """Read the selected dot edge's controlling stack result and outputs."""
    deployment = ctx.env.raw.get("deployment")
    if not isinstance(deployment, dict) or not deployment.get("dot_stack_id"):
        raise ConfigError("selected config has no dot stack receipt")
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    stack = session.client("cloudformation").describe_stacks(StackName=deployment["dot_stack_id"])["Stacks"][0]
    return {"stack_id": stack["StackId"], "stack_name": stack["StackName"], "status": stack["StackStatus"],
            "reason": stack.get("StackStatusReason", ""),
            "outputs": {item["OutputKey"]: item["OutputValue"] for item in stack.get("Outputs", [])}}


def repair_builder_push(*, ctx: Any) -> dict[str, str]:
    """Submit the ECR push-permission repair without replacing builder inputs."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    deployment = ctx.env.raw.get("deployment")
    if not isinstance(deployment, dict) or not deployment.get("prerequisite_stack_id"):
        raise ConfigError("selected config has no prerequisite stack receipt")
    path = Path(__file__).resolve().parents[1] / "infrastructure" / "deployment_prerequisites.yaml"
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    response = session.client("cloudformation").update_stack(
        StackName=deployment["prerequisite_stack_id"], TemplateBody=path.read_text(encoding="utf-8"),
        Parameters=[{"ParameterKey": name, "UsePreviousValue": True} for name in
                    ("BuilderImageId", "BuilderPublicKey", "BuilderSshCidr", "BuilderUserData")],
        Capabilities=["CAPABILITY_NAMED_IAM"],
    )
    return {"stack_id": response["StackId"], "status": "update_submitted"}


def publish_built_image(*, profile: str, region: str, repository_uri: str, release_version: str,
                        builder_instance_id: str) -> dict[str, str]:
    """Push an already-built final tag on the selected builder, without rebuilding."""
    import base64
    import json
    import platform
    import subprocess
    import urllib.request

    if platform.system() != "Linux":
        raise ConfigError("Publication requires the selected Linux EC2 builder in the selected region")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", release_version):
        raise ConfigError("release_version must be an explicit numeric semver tag")
    if not re.fullmatch(rf"{_deployment_account(region)}\.dkr\.ecr\.{region}\.amazonaws\.com/[a-z0-9][a-z0-9._/-]*", repository_uri):
        raise ConfigError("repository_uri must identify the selected deployment ECR repository")
    try:
        request = urllib.request.Request("http://169.254.169.254/latest/api/token", method="PUT",
                  headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
        with urllib.request.urlopen(request, timeout=5) as response:
            token = response.read().decode("ascii")
        request = urllib.request.Request("http://169.254.169.254/latest/dynamic/instance-identity/document",
                  headers={"X-aws-ec2-metadata-token": token})
        with urllib.request.urlopen(request, timeout=5) as response:
            identity = json.load(response)
    except Exception as exc:
        raise ConfigError("Selected EC2 builder identity is unavailable") from exc
    if identity.get("instanceId") != builder_instance_id or identity.get("region") != region:
        raise ConfigError("Current EC2 instance does not match the selected builder and region")
    _require_builder(profile, region)
    session = boto3.Session(profile_name=profile, region_name=region)
    entry = session.client("ecr").get_authorization_token(registryIds=[repository_uri.split(".", 1)[0]])["authorizationData"][0]
    username, password = base64.b64decode(entry["authorizationToken"]).decode("utf-8").split(":", 1)
    login = subprocess.run(["docker", "login", "--username", username, "--password-stdin", entry["proxyEndpoint"]],
                           input=password, text=True, capture_output=True)
    if login.returncode != 0:
        raise ConfigError("Docker registry login failed")
    pushed = subprocess.run(["docker", "push", f"{repository_uri}:{release_version}"], text=True, capture_output=True)
    if pushed.returncode != 0:
        raise ConfigError(f"Existing final image push failed: {pushed.stderr.strip()}")
    match = re.search(r"digest:\s*(sha256:[0-9a-f]{64})", pushed.stdout)
    if not match:
        raise ConfigError("Image push succeeded but did not return a digest")
    return {"version": release_version, "image_uri": f"{repository_uri}@{match.group(1)}",
            "builder_instance_id": builder_instance_id, "status": "published"}


def create_bootstrap_network(*, ctx: Any) -> dict[str, str]:
    """Connect the selected builder to the selected Hub Aurora for TapDB setup."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    deployment = ctx.env.raw.get("deployment")
    if not isinstance(deployment, dict) or not deployment.get("prerequisite_stack_id"):
        raise ConfigError("selected config has no prerequisite stack receipt")
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    cloudformation = session.client("cloudformation")
    builder_stack = deployment["prerequisite_stack_id"]
    hub_stack = ctx.env.stack_name

    def resource(stack: str, logical_id: str) -> str:
        return str(cloudformation.describe_stack_resource(
            StackName=stack, LogicalResourceId=logical_id
        )["StackResourceDetail"]["PhysicalResourceId"])

    hub = cloudformation.describe_stacks(StackName=hub_stack)["Stacks"][0]
    outputs = {item["OutputKey"]: item["OutputValue"] for item in hub.get("Outputs", [])}
    for key in ("MarvainAuroraEndpoint", "MarvainAuroraPort", "MarvainAuroraDatabaseName", "MarvainAuroraSecretArn",
                "MarvainTapdbRuntimeSecretArn", "MarvainTapdbRuntimeUsername", "MarvainAuroraClusterIdentifier", "DbSecretArn"):
        if not outputs.get(key):
            raise ConfigError(f"Selected Hub stack lacks required output {key}")
    selected = {
        "BuilderVpcId": resource(builder_stack, "BuilderVpc"),
        "HubVpcId": resource(hub_stack, "HubVpc"),
        "BuilderRouteTableId": resource(builder_stack, "PublicRouteTable"),
        "HubPrivateRouteTableId": resource(hub_stack, "PrivateRouteTable"),
        "BuilderSecurityGroupId": resource(builder_stack, "BuilderSecurityGroup"),
        "AuroraSecurityGroupId": resource(hub_stack, "DbSecurityGroup"),
        "BuilderRoleName": resource(builder_stack, "BuilderRole"),
        "AuroraSecretArn": outputs["MarvainAuroraSecretArn"],
        "TapdbRuntimeSecretArn": outputs["MarvainTapdbRuntimeSecretArn"],
        "OperationalSecretArn": outputs["DbSecretArn"],
    }
    path = Path(__file__).resolve().parents[1] / "infrastructure" / "tapdb_bootstrap_network.yaml"
    name = f"{ctx.env.stack_name}-tapdb-bootstrap-network"
    result = cloudformation.create_stack(
        StackName=name, TemplateBody=path.read_text(encoding="utf-8"),
        Parameters=[{"ParameterKey": key, "ParameterValue": value} for key, value in selected.items()],
        Capabilities=["CAPABILITY_NAMED_IAM"], DisableRollback=True,
        Tags=[{"Key": "project", "Value": "marvain"}],
    )
    deployment["tapdb_bootstrap_network_stack_id"] = result["StackId"]
    deployment["tapdb_bootstrap"] = {
        "host": outputs["MarvainAuroraEndpoint"], "port": outputs["MarvainAuroraPort"],
        "database": outputs["MarvainAuroraDatabaseName"], "secret_arn": outputs["MarvainAuroraSecretArn"],
        "runtime_secret_arn": outputs["MarvainTapdbRuntimeSecretArn"],
        "operational_secret_arn": outputs["DbSecretArn"],
        "runtime_username": outputs["MarvainTapdbRuntimeUsername"],
        "cluster_identifier": outputs["MarvainAuroraClusterIdentifier"],
        "builder_instance_id": deployment.get("builder_instance_id"),
    }
    save_config_dict(ctx.config_path, ctx.cfg)
    return {"stack_name": name, "stack_id": result["StackId"], "status": "create_submitted"}


def update_bootstrap_access(
    *, ctx: Any, runtime_secret_arn: str, execution_role_arn: str | None,
) -> dict[str, str]:
    """Update the registered bootstrap stack before applying a new Hub release."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    deployment = ctx.env.raw.get("deployment")
    if not isinstance(deployment, dict) or not deployment.get("tapdb_bootstrap_network_stack_id"):
        raise ConfigError("Selected config has no existing TapDB bootstrap network receipt")
    if not re.fullmatch(rf"arn:aws:secretsmanager:{ctx.env.aws_region}:{_deployment_account(ctx.env.aws_region)}:secret:.+", runtime_secret_arn):
        raise ConfigError("Select the regional Marvain runtime secret ARN")
    stack_id = deployment["tapdb_bootstrap_network_stack_id"]
    previous = (
        "BuilderVpcId", "HubVpcId", "BuilderRouteTableId", "HubPrivateRouteTableId",
        "BuilderSecurityGroupId", "AuroraSecurityGroupId", "BuilderRoleName", "AuroraSecretArn",
    )
    parameters = [{"ParameterKey": key, "UsePreviousValue": True} for key in previous]
    operational = ctx.env.raw["sam"]["parameter_overrides"]["OperationalDbSecretArn"]
    parameters.append({"ParameterKey": "OperationalSecretArn", "ParameterValue": operational})
    parameters.append({"ParameterKey": "TapdbRuntimeSecretArn", "ParameterValue": runtime_secret_arn})
    template = Path(__file__).resolve().parents[1] / "infrastructure" / "tapdb_bootstrap_network.yaml"
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    options = {"RoleARN": execution_role_arn} if execution_role_arn is not None else {}
    try:
        result = session.client("cloudformation").update_stack(
            StackName=stack_id, TemplateBody=template.read_text(encoding="utf-8"),
            Parameters=parameters, Capabilities=["CAPABILITY_NAMED_IAM"], **options,
        )
    except (ClientError, BotoCoreError) as exc:
        raise ConfigError(f"TapDB bootstrap permission update failed: {exc}") from exc
    return {"stack_id": result["StackId"], "status": "update_submitted"}


def bootstrap_network_status(*, ctx: Any) -> dict[str, Any]:
    """Read the selected TapDB bootstrap connectivity stack's controlling status."""
    deployment = ctx.env.raw.get("deployment")
    if not isinstance(deployment, dict) or not deployment.get("tapdb_bootstrap_network_stack_id"):
        raise ConfigError("selected config has no TapDB bootstrap network receipt")
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    stack = session.client("cloudformation").describe_stacks(
        StackName=deployment["tapdb_bootstrap_network_stack_id"]
    )["Stacks"][0]
    return {"stack_id": stack["StackId"], "stack_name": stack["StackName"], "status": stack["StackStatus"],
            "reason": stack.get("StackStatusReason", ""),
            "outputs": {item["OutputKey"]: item["OutputValue"] for item in stack.get("Outputs", [])}}


def initialize_canonical(*, profile: str, region: str, host: str, port: int, database: str,
                         secret_arn: str, builder_instance_id: str, registry_root: str,
                         cluster_identifier: str, runtime_secret_arn: str, runtime_username: str,
                         stage: str = "schema", overwrite: bool = False, dot_tenant_id: str | None = None) -> dict[str, Any]:
    """Run the selected TapDB stage using its designated login."""
    if stage not in {"login", "schema", "seed", "research"}:
        raise ConfigError("TapDB initialization stage must be login, schema, seed or research")
    if overwrite and stage != "seed":
        raise ConfigError("--overwrite applies only to the seed stage")
    import json
    import os
    import platform
    import urllib.request

    if platform.system() != "Linux":
        raise ConfigError("TapDB initialization requires the selected Linux EC2 builder in the selected region")
    if secret_arn == runtime_secret_arn or not all(
        re.fullmatch(rf"arn:aws:secretsmanager:{region}:{_deployment_account(region)}:secret:.+", arn)
        for arn in (secret_arn, runtime_secret_arn)
    ):
        raise ConfigError("Distinct operator and runtime regional Aurora secret ARNs are required")
    root = Path(registry_root)
    if not root.is_absolute():
        raise ConfigError("registry_root must be the absolute path to the selected release template directory")
    try:
        request = urllib.request.Request("http://169.254.169.254/latest/api/token", method="PUT",
                  headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
        with urllib.request.urlopen(request, timeout=5) as response:
            token = response.read().decode("ascii")
        request = urllib.request.Request("http://169.254.169.254/latest/dynamic/instance-identity/document",
                  headers={"X-aws-ec2-metadata-token": token})
        with urllib.request.urlopen(request, timeout=5) as response:
            identity = json.load(response)
    except Exception as exc:
        raise ConfigError("Selected EC2 builder identity is unavailable") from exc
    if identity.get("instanceId") != builder_instance_id or identity.get("region") != region:
        raise ConfigError("Current EC2 instance does not match the selected builder and region")
    _require_builder(profile, region)
    session = boto3.Session(profile_name=profile, region_name=region)
    from uuid import UUID

    from agent_hub import semantic_tapdb

    secrets = session.client("secretsmanager")
    try:
        runtime = json.loads(secrets.get_secret_value(SecretId=runtime_secret_arn)["SecretString"])
        secret_username = runtime["username"]
        username = None
        if stage != "research":
            operator = json.loads(secrets.get_secret_value(SecretId=secret_arn)["SecretString"])
            username = operator["username"]
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigError("Aurora secrets must specify operator and runtime usernames") from exc
    if not runtime_username or secret_username != runtime_username or username == runtime_username:
        raise ConfigError("TapDB runtime credential must match the selected username and differ from the operator")
    try:
        additional_tenants = [str(UUID(dot_tenant_id))] if dot_tenant_id is not None else []
    except ValueError as exc:
        raise ConfigError("--dot-tenant-id must be the configured Dot agent UUID") from exc
    config = {
        "meta": {
            "config_version": 4, "client_id": "marvain", "database_name": database, "owner_repo_name": "marvain",
            "issuance_profile": semantic_tapdb.MARVAIN_TAPDB_ISSUANCE_PROFILE,
            "domain_registry_path": str(root / "domain_code_registry.json"),
            "prefix_ownership_registry_path": str(root / "prefix_ownership_registry.json"),
        },
        "safety": {"safety_tier": "production", "destructive_operations": "blocked"},
        "target": {
            "engine_type": "aurora", "host": host, "port": port, "ui_port": semantic_tapdb.tapdb_ui_port(),
            "database": database, "schema_name": "public", "user": runtime_username, "region": region,
            "aws_profile": profile, "iam_auth": "false", "secret_arn": runtime_secret_arn,
            "cluster_identifier": cluster_identifier, "ssl": "verify-full", "domain_code": "V",
            "sslrootcert": str(semantic_tapdb.MARVAIN_TAPDB_CA_BUNDLE),
            "allow_global_claims": True, "additional_tenant_ids": additional_tenants,
        },
    }
    if stage != "research":
        config["target"]["operator"] = {"user": username, "iam_auth": False, "secret_arn": secret_arn}
    # TapDB binds the runtime login to the exact resolved config path at schema apply.
    # Use the hosted identity on the selected Linux builder, without replacing a live file.
    path = semantic_tapdb.MARVAIN_TAPDB_HOSTED_CONFIG
    descriptor = os.open(path, os.O_EXCL | os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(config, output)
        if stage == "login":
            semantic_tapdb.bootstrap_aurora_login(
                config_path=path, cluster=cluster_identifier, profile=profile, region=region
            )
        elif stage == "schema":
            semantic_tapdb.initialize_aurora_schema(config_path=path)
        elif stage == "research":
            receipt = semantic_tapdb.author_research_templates(config_path=path, template_dir=root)
            return {"status": "research_templates_installed", "database": database,
                    "builder_instance_id": builder_instance_id, **receipt}
        else:
            semantic_tapdb.seed_aurora_templates(config_path=path, template_dir=root, overwrite=overwrite)
    except (RuntimeError, ValueError) as exc:
        raise ConfigError(str(exc)) from exc
    finally:
        path.unlink()
    status = {"login": "login_provisioned", "schema": "schema_initialized", "seed": "templates_seeded"}
    return {"status": status[stage], "database": database, "builder_instance_id": builder_instance_id}

def prepare_google_auth(*, ctx: Any, source_secret_arn: str | None, credentials_file: str | None) -> dict[str, str]:
    """Import one explicitly selected source of Google OAuth credentials."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    if ctx.env.stack_name != "marvain4-prod":
        raise ConfigError("Google auth preparation requires stack marvain4-prod")
    if bool(source_secret_arn) == bool(credentials_file):
        raise ConfigError("select exactly one of --source-secret-arn or --credentials-file")
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    stack = session.client("cloudformation").describe_stacks(StackName=ctx.env.stack_name)["Stacks"][0]
    outputs = {item["OutputKey"]: item["OutputValue"] for item in stack.get("Outputs", [])}
    if not outputs.get("GoogleOAuthSecretArn") or not outputs.get("CognitoIdpResponseUrl"):
        raise ConfigError("selected stack must expose GoogleOAuthSecretArn and CognitoIdpResponseUrl")
    if source_secret_arn:
        match = re.fullmatch(r"arn:aws:secretsmanager:([a-z0-9-]+):([0-9]{12}):secret:.+", source_secret_arn)
        if not match:
            raise ConfigError("source secret must be an explicit Secrets Manager ARN")
        if match.group(2) != session.client("sts").get_caller_identity()["Account"]:
            raise ConfigError("source secret must belong to the selected target account")
        try:
            source = session.client("secretsmanager", region_name=match.group(1)).get_secret_value(SecretId=source_secret_arn)
        except (ClientError, BotoCoreError) as exc:
            code = exc.response.get("Error", {}).get("Code", type(exc).__name__) if isinstance(exc, ClientError) else type(exc).__name__
            raise ConfigError(f"Cannot retrieve selected Google OAuth source secret: {code}") from exc
        try:
            payload = json.loads(source.get("SecretString", ""))
        except (TypeError, ValueError) as exc:
            raise ConfigError("Google OAuth source secret must contain a JSON object") from exc
        source_receipt = {"source_secret_arn": source_secret_arn}
    else:
        path = Path(credentials_file).expanduser().resolve()
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, UnicodeError) as exc:
            raise ConfigError("Google credentials file must contain valid JSON") from exc
        payload = document.get("web") if isinstance(document, dict) else None
        if not isinstance(payload, dict):
            raise ConfigError("Google credentials file must contain a web client object")
        source_receipt = {"credentials_file": str(path)}
    if not isinstance(payload, dict) or any(not isinstance(payload.get(key), str) or not payload[key].strip() for key in ("client_id", "client_secret")):
        raise ConfigError("Google OAuth credentials require nonempty client_id and client_secret")
    secret = {key: payload[key] for key in ("client_id", "client_secret")}
    session.client("secretsmanager").put_secret_value(SecretId=outputs["GoogleOAuthSecretArn"], SecretString=json.dumps(secret))
    return {"status": "copied", **source_receipt,
            "destination_secret_arn": outputs["GoogleOAuthSecretArn"], "client_id": payload["client_id"],
            "idp_response_url": outputs["CognitoIdpResponseUrl"]}


def google_auth_status(*, ctx: Any, source_secret_arn: str | None = None) -> dict[str, Any]:
    """Inspect the selected Cognito and Google secret configuration without exposing values."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    if ctx.env.stack_name != "marvain4-prod":
        raise ConfigError("Google auth inspection requires stack marvain4-prod")
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    stack = session.client("cloudformation").describe_stacks(StackName=ctx.env.stack_name)["Stacks"][0]
    outputs = {item["OutputKey"]: item["OutputValue"] for item in stack.get("Outputs", [])}
    required = ("GoogleOAuthSecretArn", "CognitoUserPoolId", "CognitoAppClientId", "CognitoDomain", "CognitoIdpResponseUrl")
    missing = [name for name in required if not outputs.get(name)]
    if missing:
        raise ConfigError(f"Selected stack is missing outputs: {', '.join(missing)}")
    secrets = session.client("secretsmanager")
    metadata = secrets.describe_secret(SecretId=outputs["GoogleOAuthSecretArn"])
    current = any("AWSCURRENT" in stages for stages in metadata.get("VersionIdsToStages", {}).values())
    fields: list[str] = []
    present = {"client_id": False, "client_secret": False}
    if current:
        result = secrets.get_secret_value(SecretId=outputs["GoogleOAuthSecretArn"], VersionStage="AWSCURRENT")
        try:
            payload = json.loads(result.get("SecretString", ""))
        except (TypeError, ValueError) as exc:
            raise ConfigError("Google OAuth secret must contain a JSON object") from exc
        if not isinstance(payload, dict):
            raise ConfigError("Google OAuth secret must contain a JSON object")
        fields = sorted(str(key) for key in payload)
        present = {key: isinstance(payload.get(key), str) and bool(payload[key].strip()) for key in present}
    cognito = session.client("cognito-idp")
    providers = []
    for page in cognito.get_paginator("list_identity_providers").paginate(UserPoolId=outputs["CognitoUserPoolId"]):
        providers.extend(item["ProviderName"] for item in page.get("Providers", []))
    client = cognito.describe_user_pool_client(UserPoolId=outputs["CognitoUserPoolId"], ClientId=outputs["CognitoAppClientId"])["UserPoolClient"]
    status = {"secret_arn": outputs["GoogleOAuthSecretArn"], "secret_current_version": current,
            "secret_fields": fields, "required_fields_present": present,
            "user_pool_id": outputs["CognitoUserPoolId"], "app_client_id": outputs["CognitoAppClientId"],
            "domain": outputs["CognitoDomain"], "idp_response_url": outputs["CognitoIdpResponseUrl"],
            "identity_providers": sorted(providers),
            "client_supported_identity_providers": client.get("SupportedIdentityProviders", [])}
    if source_secret_arn is not None:
        match = re.fullmatch(r"arn:aws:secretsmanager:([a-z0-9-]+):([0-9]{12}):secret:.+", source_secret_arn)
        if not match:
            raise ConfigError("source secret must be an explicit Secrets Manager ARN")
        account = session.client("sts").get_caller_identity()["Account"]
        if match.group(2) != account:
            raise ConfigError("source secret must belong to the selected target account")
        try:
            source_metadata = session.client("secretsmanager", region_name=match.group(1)).describe_secret(SecretId=source_secret_arn)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                raise
            status["source_secret"] = {"arn": source_secret_arn, "exists": False}
        else:
            deleted = source_metadata.get("DeletedDate")
            status["source_secret"] = {"arn": source_secret_arn, "exists": True,
                "deleted_date": deleted.isoformat() if deleted else None,
                "current_version": any("AWSCURRENT" in stages for stages in source_metadata.get("VersionIdsToStages", {}).values())}
    return status


def scale_hosted_worker(*, ctx: Any, count: int) -> dict[str, Any]:
    """Change only the selected hosted responder's ECS replica count."""
    from marvain_cli.ops import aws_stack_outputs

    outputs = aws_stack_outputs(ctx, dry_run=False)
    cluster = outputs.get("AgentWorkerClusterName")
    service_name = outputs.get("AgentWorkerServiceName")
    if not cluster or not service_name:
        raise ConfigError("Selected stack is missing its hosted worker cluster or service output")

    ecs = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("ecs")
    service = ecs.update_service(cluster=cluster, service=service_name, desiredCount=count)["service"]
    if service["runningCount"] != service["desiredCount"] or len(service["deployments"]) != 1:
        ecs.get_waiter("services_stable").wait(cluster=cluster, services=[service_name])
    return {"service": service["serviceName"], "desired": service["desiredCount"], "status": "stable"}


def _stack_resources(cfn: Any, stack: str) -> dict[str, tuple[str, str]]:
    return {
        row["LogicalResourceId"]: (row["ResourceType"], row["PhysicalResourceId"])
        for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack)
        for row in page["StackResourceSummaries"]
        if row["ResourceType"] in {
            "AWS::IAM::Role", "AWS::Lambda::Function", "AWS::ApiGateway::RestApi",
            "AWS::ApiGatewayV2::Api", "AWS::S3::Bucket", "AWS::Cognito::UserPool", "AWS::DynamoDB::Table",
            "AWS::Lambda::EventSourceMapping", "AWS::ECS::Service", "AWS::Events::Rule",
            "AWS::SQS::Queue", "AWS::RDS::DBCluster", "AWS::CloudWatch::Alarm",
            "AWS::StepFunctions::StateMachine", "AWS::ApiGateway::Resource", "AWS::ApiGatewayV2::Integration",
        }
    }


def deployment_resources(*, ctx: Any) -> dict[str, Any]:
    """Return exact stack resource identities for the administrator's deployment policy."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    cfn = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("cloudformation")
    resources = _stack_resources(cfn, ctx.env.stack_name)
    return {"stack": ctx.env.stack_name, "resources": {k: v[1] for k, v in resources.items()}}


_RESEARCH_MIGRATIONS = (
    "20261215_120000_research.sql",
    "20261215_120001_brief_delivery.sql",
)


def migrate_research(*, ctx: Any) -> dict[str, Any]:
    """Apply both additive projections atomically to an existing pre-research database."""
    from marvain_cli.ops import _db_outputs, _split_sql

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    directory = Path(__file__).resolve().parents[1] / "sql" / "migrations"
    statements = [
        statement for filename in _RESEARCH_MIGRATIONS
        for statement in _split_sql((directory / filename).read_text(encoding="utf-8"))
    ]
    cluster, owner_secret, database = _db_outputs(ctx, dry_run=False, owner=True)
    client = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("rds-data")
    target = {"resourceArn": cluster, "secretArn": owner_secret}
    tx = client.begin_transaction(**target, database=database)["transactionId"]
    try:
        for statement in statements:
            client.execute_statement(**target, database=database, transactionId=tx, sql=statement)
    except Exception:
        client.rollback_transaction(**target, transactionId=tx)
        raise
    result = client.commit_transaction(**target, transactionId=tx)
    return {"stack": ctx.env.stack_name, "database": database, "migrations": list(_RESEARCH_MIGRATIONS),
            "transaction_status": result["transactionStatus"]}


def grant_operational_access(*, ctx: Any) -> dict[str, str]:
    """Grant the Marvain app login only its existing operational tables."""
    from marvain_cli.ops import _db_outputs

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    cluster, owner_secret, database = _db_outputs(ctx, dry_run=False, owner=True)
    client = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("rds-data")
    # Static privileges are deliberate. Future TapDB tables share this schema.
    client.execute_statement(
        resourceArn=cluster, secretArn=owner_secret, database=database,
        sql="""DO $marvain$
        BEGIN
            IF current_user <> 'agenthub' OR current_user <> session_user THEN
                RAISE EXCEPTION 'Use the authenticated Marvain database owner';
            END IF;
            GRANT USAGE ON SCHEMA public TO marvain_operational;
            GRANT SELECT ON public.locations, public.memory_opinions TO marvain_operational;
            GRANT SELECT, INSERT, UPDATE ON
                public.agents, public.recognition_workers, public.users,
                public.action_auto_approve_policies, public.agent_constitutions, public.agent_lifecycle_requests,
                public.agent_memberships, public.agent_tokens, public.audit_state,
                public.people, public.personas, public.semantic_sync_status,
                public.agent_constitution_revisions, public.consent_grants, public.person_accounts,
                public.semantic_outbox, public.spaces, public.devices,
                public.integration_accounts, public.semantic_outbox_dispatch_attempts, public.semantic_outbox_reconciliations,
                public.sessions, public.actions, public.events,
                public.integration_sync_state, public.presence, public.action_policy_decisions,
                public.artifact_references, public.integration_messages, public.memory_candidates,
                public.recognition_worker_heartbeats, public.agent_backup_manifests, public.memories,
                public.recognition_observations, public.memory_annotations, public.memory_tombstones,
                public.recognition_hypotheses, public.recognition_decisions, public.biometric_projections,
                public.presence_assertions, public.recognition_no_matches, public.faceprints,
                public.voiceprints, public.identity_checks, public.biometric_projection_revocations,
                public.recognition_consent_changes,
                public.research_positions, public.research_index, public.research_passages, public.research_results,
                public.research_topics,
                public.brief_inbox, public.brief_preferences, public.brief_receipts
            TO marvain_operational;
        END $marvain$""",
    )
    return {"stack": ctx.env.stack_name, "role": "marvain_operational", "status": "operational_grants_applied"}


def align_public_owner(*, ctx: Any) -> dict[str, str]:
    """Name the current database owner explicitly on Marvain's shared schema."""
    from marvain_cli.ops import _db_outputs

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    cluster, owner_secret, database = _db_outputs(ctx, dry_run=False, owner=True)
    client = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("rds-data")
    # PostgreSQL 15+ creates public under pg_database_owner, whose single implicit
    # member owns this database. TapDB operator operations require that member's OID.
    # Never take a schema from a different owner, or change table owners or RLS.
    client.execute_statement(
        resourceArn=cluster, secretArn=owner_secret, database=database,
        sql="""DO $marvain$
        DECLARE owner_name name;
        BEGIN
            IF session_user <> current_user OR current_user <> 'agenthub' OR NOT EXISTS (
                SELECT 1 FROM pg_catalog.pg_database
                WHERE datname = current_database() AND datdba = current_user::regrole
            ) THEN
                RAISE EXCEPTION 'Use the authenticated Marvain database owner';
            END IF;
            SELECT pg_catalog.pg_get_userbyid(nspowner) INTO STRICT owner_name
            FROM pg_catalog.pg_namespace WHERE nspname = 'public';
            IF owner_name = 'pg_database_owner' THEN
                ALTER SCHEMA public OWNER TO CURRENT_USER;
            ELSIF owner_name <> current_user THEN
                RAISE EXCEPTION 'The public schema already has a different explicit owner';
            END IF;
        END $marvain$""",
    )
    return {"database": database, "cluster": cluster, "schema": "public", "owner": "agenthub"}


def inventory_failures(*, ctx: Any, since_minutes: int) -> dict[str, Any]:
    """Find TapDB's fixed operator refusal in recent writer logs without returning log lines."""
    from datetime import datetime, timedelta, timezone

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    cfn = session.client("cloudformation")
    writer = cfn.describe_stack_resource(
        StackName=ctx.env.stack_name, LogicalResourceId="AuroraInstance",
    )["StackResourceDetail"]["PhysicalResourceId"]
    client = session.client("rds")
    since = datetime.now(timezone.utc) - timedelta(minutes=since_minutes)
    signature = "TapDB operator requires an exact authenticated owner with complete FORCE-RLS policies"
    reports = []
    for page in client.get_paginator("describe_db_log_files").paginate(
        DBInstanceIdentifier=writer, FileLastWritten=int(since.timestamp() * 1000),
        FilenameContains="postgresql.log",
    ):
        for item in page["DescribeDBLogFiles"]:
            filename = item["LogFileName"]
            log = client.download_db_log_file_portion(
                DBInstanceIdentifier=writer, LogFileName=filename, NumberOfLines=1000,
            )
            for line in log["LogFileData"].splitlines():
                if "ERROR:" in line and signature in line:
                    reports.append({"log": filename, "error": "TapDB operator authority assertion failed"})
    return {"instance": writer, "operator_refusals": reports}


def create_database_secret(*, ctx: Any, purpose: str, username: str) -> dict[str, str]:
    """Create one application credential, without overwriting an existing version or exposing its value."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    if purpose not in {"operational", "tapdb"}:
        raise ConfigError("Select operational or tapdb")
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", username) or username.startswith(("pg_", "rds_")):
        raise ConfigError("Select a non-reserved PostgreSQL role name")
    if username == "agenthub":
        raise ConfigError("The Aurora owner cannot be a runtime user")
    client = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("secretsmanager")
    password = client.get_random_password(PasswordLength=40, ExcludePunctuation=True)["RandomPassword"]
    result = client.create_secret(
        Name=f"{ctx.env.stack_name}/{purpose}-runtime",
        Description=f"{ctx.env.stack_name} PostgreSQL {purpose} login",
        SecretString=json.dumps({"username": username, "password": password}),
        Tags=[{"Key": "project", "Value": "marvain"}],
    )
    return {"secret_arn": result["ARN"], "username": username, "purpose": purpose, "status": "secret_created"}


def migration_inputs(
    *, ctx: Any, execution_role_name: str, target_version: str, deployer_profile: str,
) -> dict[str, Any]:
    """Read RDS as the operator and the exact execution role as the restricted deployer."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    if not deployer_profile or deployer_profile in {"lsmc", "default"}:
        raise ConfigError("Select a named MarvainOhioDeployer SSO profile")
    deployer = BotocoreSession(profile=deployer_profile).get_scoped_config()
    if deployer.get("sso_account_id") != "108782052779" or deployer.get("sso_role_name") != "MarvainOhioDeployer":
        raise ConfigError("Select the MarvainOhioDeployer assignment for account 108782052779")
    role_session = boto3.Session(profile_name=deployer_profile, region_name=ctx.env.aws_region)
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    stack = session.client("cloudformation").describe_stacks(StackName=ctx.env.stack_name)["Stacks"][0]
    outputs = {row["OutputKey"]: row["OutputValue"] for row in stack["Outputs"]}
    cluster_id = outputs["DbClusterArn"].split(":cluster:")[-1]
    rds = session.client("rds")
    source = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    engine = source["Engine"]
    current = source["EngineVersion"]
    versions = rds.describe_db_engine_versions(Engine=engine, EngineVersion=current, IncludeAll=True)
    if len(versions["DBEngineVersions"]) != 1:
        raise ConfigError(f"No unique RDS engine record for {engine} {current}")
    upgrades = versions["DBEngineVersions"][0]["ValidUpgradeTarget"]
    available = rds.describe_db_engine_versions(Engine=engine, EngineVersion=target_version)
    result = {
        "stack": stack["StackName"], "current_execution_role": stack.get("RoleARN"),
        "cluster": cluster_id, "database": outputs["DbName"], "engine": engine,
        "source_version": current, "source_parameter_group": source["DBClusterParameterGroup"],
        "valid_upgrade_versions": [row["EngineVersion"] for row in upgrades],
        "target_version": target_version,
        "target_offered": bool(available["DBEngineVersions"]),
        "runtime_secrets": [item["Name"] for page in session.client("secretsmanager").get_paginator(
            "list_secrets").paginate(Filters=[{"Key": "name", "Values": [stack["StackName"] + "/"]}])
            for item in page["SecretList"] if item["Name"].startswith(stack["StackName"] + "/")],
        "requested_role": execution_role_name, "deployer_profile": deployer_profile,
    }
    try:
        role = role_session.client("iam").get_role(RoleName=execution_role_name)["Role"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            result["role_status"] = "absent"
        else:
            result["iam_error"] = exc.response["Error"]
    else:
        result["role_arn"] = role["Arn"]
        result["role_trust"] = role["AssumeRolePolicyDocument"]
    return result


def await_cluster_snapshot(*, ctx: Any, snapshot: str) -> dict[str, str]:
    """Finish the asynchronous provider operation referenced by a TapDB snapshot receipt."""
    from marvain_cli.ops import aws_stack_outputs

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    outputs = aws_stack_outputs(ctx, dry_run=False)
    cluster = outputs["DbClusterArn"].split(":cluster:")[-1]
    rds = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("rds")
    rds.get_waiter("db_cluster_snapshot_available").wait(
        DBClusterIdentifier=cluster, DBClusterSnapshotIdentifier=snapshot,
    )
    return {"stack": ctx.env.stack_name, "cluster": cluster, "snapshot": snapshot, "status": "available"}


def migration_backlog(*, ctx: Any) -> dict[str, Any]:
    """Report unresolved delivery states without exposing keys, message bodies or recognition data."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    stack = session.client("cloudformation").describe_stacks(StackName=ctx.env.stack_name)["Stacks"][0]
    outputs = {item["OutputKey"]: item["OutputValue"] for item in stack["Outputs"]}
    # The deployed pre-cutover stack owns transport credentials. Only inspect
    # Marvain's operational projections here, never the TapDB inbox.
    query = session.client("rds-data").execute_statement(
        resourceArn=outputs["DbClusterArn"], secretArn=outputs["DbSecretArn"], database=outputs["DbName"],
        sql="""SELECT s.status AS projection, o.status AS delivery, count(*) AS messages
               FROM public.semantic_sync_status s
               LEFT JOIN public.semantic_outbox o USING (semantic_sync_id)
               GROUP BY s.status, o.status ORDER BY s.status, o.status""",
        formatRecordsAs="JSON",
    )
    sqs = session.client("sqs")
    queues = {}
    attributes = {
        "available": "ApproximateNumberOfMessages", "in_flight": "ApproximateNumberOfMessagesNotVisible",
        "delayed": "ApproximateNumberOfMessagesDelayed",
    }
    for page in session.client("cloudformation").get_paginator("list_stack_resources").paginate(
        StackName=stack["StackId"]
    ):
        for row in page["StackResourceSummaries"]:
            if row["ResourceType"] == "AWS::SQS::Queue":
                counts = sqs.get_queue_attributes(
                    QueueUrl=row["PhysicalResourceId"], AttributeNames=list(attributes.values()),
                )["Attributes"]
                queues[row["LogicalResourceId"]] = {k: int(counts[v]) for k, v in attributes.items()}
    return {"stack": stack["StackId"], "semantic_delivery": json.loads(query["formattedRecords"]),
            "approximate_queue_counts": queues}


def maintenance_traffic(*, ctx: Any, record: Path, phase: str) -> dict[str, Any]:
    """Pause producers, then consumers. Restore recorded settings in the opposite order."""
    import time

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    if phase not in {"close-ingress", "pause-consumers", "resume-consumers", "open-ingress"}:
        raise ConfigError("Choose close-ingress, pause-consumers, resume-consumers or open-ingress")
    if not record.is_absolute():
        raise ConfigError("Provide the absolute maintenance-inputs record")
    original = json.loads(record.read_text(encoding="utf-8"))
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    cfn = session.client("cloudformation")
    stack = cfn.describe_stacks(StackName=ctx.env.stack_name)["Stacks"][0]
    if stack["StackId"] != original["stack"]:
        raise ConfigError("Maintenance record is for another stack")
    resources = _stack_resources(cfn, stack["StackId"])
    functions, events = session.client("lambda"), session.client("events")
    ingress = {"HubApiFunction", "WsConnectFunction", "WsDisconnectFunction", "WsMessageFunction"}
    producer = phase in {"close-ingress", "open-ingress"}
    pause = phase in {"close-ingress", "pause-consumers"}
    selected = original["reserved_concurrency"]
    done: list[str] = []

    def throttle() -> None:
        for name, previous in selected.items():
            if (name in ingress) != producer or previous == 0:
                continue
            function = resources[name][1]
            if pause:
                functions.put_function_concurrency(FunctionName=function, ReservedConcurrentExecutions=0)
            elif previous is None:
                functions.delete_function_concurrency(FunctionName=function)
            else:
                functions.put_function_concurrency(FunctionName=function, ReservedConcurrentExecutions=previous)
            done.append(name)

    def schedules() -> None:
        for name, state in original["rules"].items():
            if state != "ENABLED" or (name == "SemanticOutboxDispatcherSchedule") == producer:
                continue
            operation = events.disable_rule if pause else events.enable_rule
            operation(Name=resources[name][1])
            done.append(name)

    def mappings() -> None:
        target = "Disabled" if pause else "Enabled"
        for name, previous in original["mappings"].items():
            if previous["state"] != "Enabled":
                continue
            uid = resources[name][1]
            if uid != previous["uuid"]:
                raise ConfigError(f"Replaced mapping requires a new maintenance record: {name}")
            result = functions.update_event_source_mapping(UUID=uid, Enabled=not pause)
            while result["State"] in {"Enabling", "Disabling", "Updating"}:
                time.sleep(2)
                result = functions.get_event_source_mapping(UUID=uid)
            if result["State"] != target:
                raise ConfigError(f"{name} ended in {result['State']}")
            done.append(name)

    def responder() -> None:
        if original["responder"]["desiredCount"]:
            scale_hosted_worker(ctx=ctx, count=0 if pause else original["responder"]["desiredCount"])
            done.append("AgentWorkerService")

    if phase == "close-ingress":
        schedules()
        responder()
        throttle()
    elif phase == "pause-consumers":
        schedules()
        mappings()
        throttle()
    elif phase == "resume-consumers":
        throttle()
        mappings()
        schedules()
    else:
        throttle()
        responder()
        schedules()
    return {"stack": original["stack"], "phase": phase, "resources": done}


def upgrade_aurora(*, ctx: Any, cluster: str, version: str, cluster_group: str, instance_group: str) -> dict[str, str]:
    """Submit an explicitly authorized in-place major upgrade. RDS owns its asynchronous lifecycle."""
    from marvain_cli.ops import aws_stack_outputs

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    arn = aws_stack_outputs(ctx, dry_run=False)["DbClusterArn"]
    if arn != f"arn:aws:rds:{ctx.env.aws_region}:108782052779:cluster:{cluster}":
        raise ConfigError("Select the exact Aurora cluster belonging to this stack")
    rds = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("rds")
    result = rds.modify_db_cluster(
        DBClusterIdentifier=cluster, EngineVersion=version, AllowMajorVersionUpgrade=True, ApplyImmediately=True,
        DBClusterParameterGroupName=cluster_group, DBInstanceParameterGroupName=instance_group,
    )
    return {"cluster": cluster, "requested_version": version, "status": result["DBCluster"]["Status"],
            "request_id": result["ResponseMetadata"]["RequestId"]}


def await_upgrade(*, ctx: Any, version: str, started_at: str) -> dict[str, str]:
    """Wait for an accepted RDS engine change. Surface failed or cancelled upgrades."""
    from datetime import datetime
    from time import sleep

    from marvain_cli.ops import aws_stack_outputs

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    started = datetime.fromisoformat(started_at)
    if started.tzinfo is None:
        raise ConfigError("Specify the upgrade request time with an explicit UTC offset")
    cluster = aws_stack_outputs(ctx, dry_run=False)["DbClusterArn"].split(":cluster:")[-1]
    rds = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("rds")
    observed_upgrade = False
    while True:
        current = rds.describe_db_clusters(DBClusterIdentifier=cluster)["DBClusters"][0]
        state, actual = current["Status"], current["EngineVersion"]
        if state == "available" and actual == version:
            return {"cluster": cluster, "version": version, "status": state}
        if state.startswith(("failed", "incompatible", "inaccessible", "deleting", "restore-error")):
            raise ConfigError(f"Aurora upgrade ended in {state} for {cluster}")
        observed_upgrade |= state == "upgrading"
        pending = current.get("PendingModifiedValues") or {}
        if state == "available" and not pending.get("EngineVersion"):
            for page in rds.get_paginator("describe_events").paginate(
                SourceType="db-cluster", SourceIdentifier=cluster, StartTime=started,
            ):
                for event in page["Events"]:
                    message = event["Message"]
                    if re.search(r"upgrade|precheck", message, re.I) and re.search(
                        r"fail|cancel|abort|unable|can\s*not|could not|rolled back", message, re.I
                    ):
                        raise ConfigError(f"RDS reported an unsuccessful upgrade for {cluster}: {message}")
            if observed_upgrade:
                raise ConfigError(
                    f"{cluster} returned to {actual} without a pending upgrade to {version}. "
                    "Consult deployment upgrade-events and upgrade-diagnostics for this request."
                )
        sleep(30)


def upgrade_events(*, ctx: Any, started_at: str) -> dict[str, Any]:
    """Read the provider's dated outcomes for the cluster and its instances, including rolled-back attempts."""
    from datetime import datetime

    from marvain_cli.ops import aws_stack_outputs

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    started = datetime.fromisoformat(started_at)
    if started.tzinfo is None:
        raise ConfigError("Specify the upgrade request time with an explicit UTC offset")
    cluster = aws_stack_outputs(ctx, dry_run=False)["DbClusterArn"].split(":cluster:")[-1]
    rds = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("rds")
    current = rds.describe_db_clusters(DBClusterIdentifier=cluster)["DBClusters"][0]
    sources = [("db-cluster", cluster)]
    sources.extend(("db-instance", row["DBInstanceIdentifier"]) for row in current["DBClusterMembers"])
    history = []
    for kind, identifier in sources:
        for page in rds.get_paginator("describe_events").paginate(
            SourceType=kind, SourceIdentifier=identifier, StartTime=started,
        ):
            history.extend(
                {"date": event["Date"].isoformat(), "source": kind, "message": event["Message"]}
                for event in page["Events"]
            )
    return {"cluster": cluster, "status": current["Status"], "version": current["EngineVersion"],
            "events": sorted(history, key=lambda row: row["date"])}


def upgrade_diagnostics(*, ctx: Any, started_at: str) -> dict[str, Any]:
    """Limit Aurora upgrade diagnostics to provider upgrade logs and failure lines."""
    from datetime import datetime

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    started = datetime.fromisoformat(started_at)
    if started.tzinfo is None:
        raise ConfigError("Specify the upgrade request time with an explicit UTC offset")
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    writer = session.client("cloudformation").describe_stack_resource(
        StackName=ctx.env.stack_name, LogicalResourceId="AuroraInstance",
    )["StackResourceDetail"]["PhysicalResourceId"]
    rds = session.client("rds")
    reports = []
    for page in rds.get_paginator("describe_db_log_files").paginate(
        DBInstanceIdentifier=writer, FileLastWritten=int(started.timestamp() * 1000), FilenameContains="upgrade",
    ):
        for item in page["DescribeDBLogFiles"]:
            filename = item["LogFileName"]
            response = rds.download_db_log_file_portion(
                DBInstanceIdentifier=writer, LogFileName=filename, NumberOfLines=1000,
            )
            failures = []
            for line in response["LogFileData"].splitlines():
                if re.search(r"error:|fatal:|could not|failed|cannot|not supported|incompatible|failure|not allowed", line, re.I):
                    if not re.search(r"password|secret|token|credential|parameters:|statement:|command was:|connection string", line, re.I):
                        failures.append(line[:300])
            reports.append({"log": filename, "failures": failures[-8:]})
    return {"instance": writer, "logs": reports}


def aurora_capacity(
    *, ctx: Any, cluster: str, minimum: float, maximum: float, apply: bool,
) -> dict[str, Any]:
    """Plan or request a Serverless v2 range change for the selected stack only."""
    from marvain_cli.ops import aws_stack_outputs

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    arn = aws_stack_outputs(ctx, dry_run=False)["DbClusterArn"]
    if arn != f"arn:aws:rds:{ctx.env.aws_region}:108782052779:cluster:{cluster}":
        raise ConfigError("Select the exact Aurora cluster belonging to this stack")
    rds = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("rds")
    requested = {"MinCapacity": minimum, "MaxCapacity": maximum}
    if not apply:
        current = rds.describe_db_clusters(DBClusterIdentifier=cluster)["DBClusters"][0]
        return {
            "cluster": cluster, "version": current["EngineVersion"], "status": current["Status"],
            "original": current["ServerlessV2ScalingConfiguration"], "requested": requested,
            "pending": current.get("PendingModifiedValues"), "global_cluster": current.get("GlobalClusterIdentifier"),
        }
    result = rds.modify_db_cluster(
        DBClusterIdentifier=cluster, ApplyImmediately=True, ServerlessV2ScalingConfiguration=requested,
    )
    updated = result["DBCluster"]
    return {
        "cluster": cluster, "version": updated["EngineVersion"], "status": updated["Status"],
        "requested": requested, "capacity": updated["ServerlessV2ScalingConfiguration"],
        "request_id": result["ResponseMetadata"]["RequestId"],
    }


def continue_rollback(*, ctx: Any, record: Path, apply: bool) -> dict[str, str]:
    """Resume CloudFormation recovery on the paused stack using its attached execution role."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    if not record.is_absolute():
        raise ConfigError("Provide the absolute maintenance-inputs record")
    original = json.loads(record.read_text(encoding="utf-8"))
    cfn = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("cloudformation")
    stack = cfn.describe_stacks(StackName=ctx.env.stack_name)["Stacks"][0]
    if stack["StackId"] != original["stack"]:
        raise ConfigError("Maintenance record is for another stack")
    expected = f"arn:aws:iam::108782052779:role/{ctx.env.stack_name}-cloudformation-execution"
    if stack.get("RoleARN") != expected:
        raise ConfigError("The stack is not using its approved CloudFormation execution role")
    result = {"stack": stack["StackId"], "execution_role": expected, "status": stack["StackStatus"]}
    if not apply:
        return result
    if stack["StackStatus"] != "UPDATE_ROLLBACK_FAILED":
        raise ConfigError(f"Cannot continue rollback from {stack['StackStatus']}")
    response = cfn.continue_update_rollback(StackName=stack["StackId"])
    return {**result, "status": "submitted", "request_id": response["ResponseMetadata"]["RequestId"]}


def deployment_failures(*, ctx: Any, started_at: str) -> dict[str, Any]:
    """Return stack failures since the deployment start without exposing event resource properties."""
    from datetime import datetime

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    start = datetime.fromisoformat(started_at)
    if start.tzinfo is None:
        raise ConfigError("Supply a timestamp with a UTC offset")
    cfn = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("cloudformation")
    failures = []
    result = {"stack": ctx.env.stack_name, "failures": failures}
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=ctx.env.stack_name):
        for event in page["StackEvents"]:
            if event["Timestamp"] < start:
                return result
            if event["ResourceStatus"].endswith("_FAILED"):
                failures.append({
                    "time": event["Timestamp"].isoformat(), "logical_id": event["LogicalResourceId"],
                    "status": event["ResourceStatus"], "reason": event.get("ResourceStatusReason"),
                })
    return result


def rollback_iam_events(*, ctx: Any, started_at: str) -> dict[str, Any]:
    """Return IAM operations by the stack role without policy bodies or session identifiers."""
    from datetime import datetime

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    start = datetime.fromisoformat(started_at)
    if start.tzinfo is None:
        raise ConfigError("Supply a timestamp with a UTC offset")
    stack = ctx.env.stack_name
    # IAM is global. CloudTrail records its management events in us-east-1.
    trail = boto3.Session(profile_name=ctx.env.aws_profile, region_name="us-east-1").client("cloudtrail")
    issuer = f"arn:aws:iam::108782052779:role/{stack}-cloudformation-execution"
    operations = []
    for page in trail.get_paginator("lookup_events").paginate(
        StartTime=start, LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": "iam.amazonaws.com"}]
    ):
        for row in page["Events"]:
            event = json.loads(row["CloudTrailEvent"])
            who = event["userIdentity"].get("sessionContext", {}).get("sessionIssuer", {})
            if who.get("arn") != issuer:
                continue
            role = (event.get("requestParameters") or {}).get("roleName")
            if role and not role.startswith(stack + "-"):
                continue
            operations.append({"time": event["eventTime"], "action": event["eventName"],
                               "role": role, "request": event.get("requestID"), "error": event.get("errorCode")})
    return {"stack": stack, "operations": operations}


def retirement_inventory(*, ctx: Any) -> dict[str, Any]:
    """Inspect stack dispositions and database identities without returning templates or secrets."""
    import yaml
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    cfn = session.client("cloudformation")
    root = ctx.env.stack_name
    stacks = {}
    for page in cfn.get_paginator("describe_stacks").paginate():
        for stack in page["Stacks"]:
            name = stack["StackName"]
            if name != root and not name.startswith(root + "-"):
                continue
            key = stack["StackId"]
            template = cfn.get_template(StackName=key, TemplateStage="Processed")["TemplateBody"]
            if isinstance(template, str):
                template = yaml.load(template, Loader=yaml.BaseLoader)
            resources = {}
            for batch in cfn.get_paginator("list_stack_resources").paginate(StackName=key):
                for row in batch["StackResourceSummaries"]:
                    if row["ResourceStatus"] == "DELETE_COMPLETE":
                        continue
                    logical = row["LogicalResourceId"]
                    spec = template["Resources"][logical]
                    kind = row["ResourceType"]
                    policy = spec.get("DeletionPolicy")
                    if policy or kind in {"AWS::RDS::DBCluster", "AWS::RDS::DBInstance", "AWS::DynamoDB::Table",
                                         "AWS::S3::Bucket", "AWS::ECR::Repository", "AWS::Cognito::UserPool",
                                         "AWS::SecretsManager::Secret", "AWS::EC2::Instance", "AWS::ECS::Service"}:
                        entry = {"type": kind, "policy": policy, "id": row.get("PhysicalResourceId")}
                        if kind == "AWS::RDS::DBCluster":
                            db = session.client("rds").describe_db_clusters(
                                DBClusterIdentifier=row["PhysicalResourceId"])["DBClusters"][0]
                            entry.update({k: db.get(k) for k in ("DatabaseName", "EngineVersion", "MasterUsername",
                                         "DeletionProtection", "DBClusterArn", "Status", "HttpEndpointEnabled")})
                        resources[logical] = entry
            stacks[name] = {"stack_id": key, "status": stack["StackStatus"], "role": stack.get("RoleARN"),
                            "protected": stack["EnableTerminationProtection"], "resources": resources}
    return {"region": ctx.env.aws_region, "stacks": stacks}


def retirement_consumers(*, ctx: Any) -> dict[str, Any]:
    """Identify cluster login roles and sessions and regional stack references, excluding secret values."""
    from marvain_cli.ops import _db_outputs

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    cluster, secret, database = _db_outputs(ctx, dry_run=False, owner=True)
    client = session.client("rds-data")
    def query(sql: str) -> list[dict[str, Any]]:
        result = client.execute_statement(resourceArn=cluster, secretArn=secret, database=database,
                                          sql=sql, formatRecordsAs="JSON")
        return json.loads(result["formattedRecords"])

    cfn = session.client("cloudformation")
    stacks = [s for page in cfn.get_paginator("describe_stacks").paginate() for s in page["Stacks"]]
    selected = next(s for s in stacks if s["StackName"] == ctx.env.stack_name)
    identifiers = {cluster.split(":")[-1]}
    identifiers.update(o["OutputValue"] for o in selected["Outputs"]
                       if o["OutputKey"] in {"WsConnectionsTableName", "WsSubscriptionsTableName", "MarvainAuroraEndpoint"})
    references = {}
    for stack in stacks:
        params = {p["ParameterKey"]: p["ParameterValue"] for p in stack.get("Parameters", [])}
        matches = [k for k, value in params.items() if any(i in value for i in identifiers)]
        if matches:
            references[stack["StackName"]] = matches
    return {
        "cluster": cluster, "database": database, "stack_parameter_references": references,
        "databases": query("SELECT datname, pg_get_userbyid(datdba) AS owner FROM pg_database WHERE NOT datistemplate"),
        "logins": query("SELECT rolname, has_database_privilege(oid,current_database(),'CONNECT') AS can_connect "
                        "FROM pg_roles WHERE rolcanlogin ORDER BY rolname"),
        "sessions": query("SELECT datname, usename, application_name, state, count(*) AS sessions "
                          "FROM pg_stat_activity WHERE backend_type = 'client backend' AND pid <> pg_backend_pid() "
                          "GROUP BY datname, usename, application_name, state"),
        "schema_owners": query("SELECT nspname,pg_get_userbyid(nspowner) AS owner FROM pg_namespace "
                               "WHERE nspname NOT LIKE 'pg_%' AND nspname <> 'information_schema'"),
    }


def retirement_references(*, ctx: Any, regions: list[str]) -> dict[str, Any]:
    """Find named stacks and references to this deployment in selected regional inventories."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    root = ctx.env.stack_name
    origin = session.client("cloudformation").describe_stacks(StackName=root)["Stacks"][0]
    needles = {root, *(o["OutputValue"] for o in origin["Outputs"] if o["OutputKey"] in {
        "HubApiUrl", "CognitoUserPoolId", "WsApiEndpoint", "MarvainAuroraEndpoint",
        "WsConnectionsTableName", "WsSubscriptionsTableName", "DbClusterArn",
    })}
    for row in _stack_resources(session.client("cloudformation"), root).values():
        if row[0] in {"AWS::ApiGateway::RestApi", "AWS::ApiGatewayV2::Api", "AWS::Cognito::UserPool"}:
            needles.add(row[1])

    def matches(value: Any) -> bool:
        return any(n and n in str(value) for n in needles)

    result = {}
    for region in regions:
        cfn = session.client("cloudformation", region_name=region)
        own, references, functions, imports = [], [], [], []
        for page in cfn.get_paginator("describe_stacks").paginate():
            for stack in page["Stacks"]:
                name = stack["StackName"]
                if "marvain" in name.lower():
                    own.append((name, stack["StackStatus"]))
                if region == ctx.env.aws_region and (name == root or name.startswith(root + "-")):
                    for item in stack.get("Outputs", []):
                        if item.get("ExportName"):
                            for group in cfn.get_paginator("list_imports").paginate(ExportName=item["ExportName"]):
                                imports.extend(group["Imports"])
                elif matches(stack.get("Parameters", [])) or matches(stack.get("Outputs", [])):
                    references.append(name)
        for page in session.client("lambda", region_name=region).get_paginator("list_functions").paginate():
            for fn in page["Functions"]:
                if region == ctx.env.aws_region and fn["FunctionName"].startswith(root + "-"):
                    continue
                if matches(fn.get("Environment", {}).get("Variables", {})) or matches(fn.get("Layers", [])):
                    functions.append(fn["FunctionName"])
        result[region] = {"named_stacks": own, "stack_references": references,
                          "stack_importers": sorted(set(imports)), "lambda_references": functions}
    return result


def retirement_network(*, ctx: Any) -> dict[str, Any]:
    """List network attachments to VPCs owned by the selected stack family."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    cfn = session.client("cloudformation")
    ec2 = session.client("ec2")
    root = ctx.env.stack_name
    networks = {}
    for page in cfn.get_paginator("list_stacks").paginate():
        for stack in page["StackSummaries"]:
            name = stack["StackName"]
            if stack["StackStatus"] == "DELETE_COMPLETE" or (name != root and not name.startswith(root + "-")):
                continue
            for group in cfn.get_paginator("list_stack_resources").paginate(StackName=stack["StackId"]):
                for row in group["StackResourceSummaries"]:
                    if row["ResourceType"] == "AWS::EC2::VPC" and row.get("PhysicalResourceId"):
                        networks[row["PhysicalResourceId"]] = {"stack": name, "interfaces": [], "peers": []}
    for vpc, info in networks.items():
        for page in ec2.get_paginator("describe_network_interfaces").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}]
        ):
            for item in page["NetworkInterfaces"]:
                info["interfaces"].append({
                    "type": item["InterfaceType"], "description": item.get("Description"),
                    "instance": item.get("Attachment", {}).get("InstanceId"),
                    "groups": [g["GroupName"] for g in item["Groups"]],
                })
        for side in ("requester", "accepter"):
            for page in ec2.get_paginator("describe_vpc_peering_connections").paginate(
                Filters=[{"Name": side + "-vpc-info.vpc-id", "Values": [vpc]}]
            ):
                for peer in page["VpcPeeringConnections"]:
                    if peer["Status"]["Code"] == "active":
                        info["peers"].append(peer["VpcPeeringConnectionId"])
    return networks


def retire_build_assets(*, ctx: Any, inventory: Path, apply: bool) -> dict[str, Any]:
    """Empty only the inventoried release stack's source bucket and container repositories."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    name = ctx.env.stack_name + "-release-prerequisites"
    stack = json.loads(inventory.read_text())["stacks"][name]
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    cfn = session.client("cloudformation")
    resources = {}
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack["stack_id"]):
        for row in page["StackResourceSummaries"]:
            key = row["LogicalResourceId"]
            if key not in {"SourceBucket", "RecognitionRepository", "DotRepository", "WorkerRepository"}:
                continue
            resource = stack["resources"][key]
            if (resource["id"] != row["PhysicalResourceId"] or resource["policy"]
                    or not resource["id"].startswith(name + "-")):
                raise ConfigError(f"Release asset identity or retention mismatch for {key}")
            resources[key] = resource["id"]
    bucket = resources["SourceBucket"]
    repositories = [resources[k] for k in ("RecognitionRepository", "DotRepository", "WorkerRepository")]
    if not apply:
        return {"stack": stack["stack_id"], "targets": resources}
    s3 = session.client("s3")
    ecr = session.client("ecr")
    removed = {}
    for repo in repositories:
        digests = [image["imageDigest"] for page in ecr.get_paginator("describe_images").paginate(repositoryName=repo)
                   for image in page["imageDetails"]]
        removed[repo] = 0
        for i in range(0, len(digests), 100):
            response = ecr.batch_delete_image(repositoryName=repo,
                                              imageIds=[{"imageDigest": d} for d in digests[i:i + 100]])
            if response["failures"]:
                raise ConfigError(f"ECR deletion failed on {repo}: {response['failures']}")
            removed[repo] += len(response["imageIds"])
    removed[bucket] = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objects = [{"Key": item["Key"], "VersionId": item["VersionId"]}
                   for group in ("Versions", "DeleteMarkers") for item in page.get(group, [])]
        if objects:
            response = s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
            if response.get("Errors"):
                raise ConfigError(f"Release bucket deletion failed: {response['Errors'][0]['Code']}")
            removed[bucket] += len(response["Deleted"])
    return {"stack": stack["stack_id"], "deleted": removed}


def maintenance_inputs(*, ctx: Any) -> dict[str, Any]:
    """Read provider recovery limits and the exact resumption settings for Marvain's write paths."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    stack = session.client("cloudformation").describe_stacks(StackName=ctx.env.stack_name)["Stacks"][0]
    outputs = {item["OutputKey"]: item["OutputValue"] for item in stack["Outputs"]}
    rds = session.client("rds")
    cluster = rds.describe_db_clusters(DBClusterIdentifier=outputs["DbClusterArn"].split(":cluster:")[-1])["DBClusters"][0]
    baseline = {
        k: cluster.get(k) for k in (
            "DBClusterIdentifier", "DBClusterArn", "DbClusterResourceId", "Endpoint", "Status", "EngineVersion",
            "DBClusterParameterGroup", "StorageEncrypted", "BackupRetentionPeriod",
            "PreferredBackupWindow", "PreferredMaintenanceWindow", "PendingModifiedValues",
            "ReplicationSourceIdentifier", "ReadReplicaIdentifiers", "GlobalClusterIdentifier",
        )
    }
    for key in ("EarliestRestorableTime", "LatestRestorableTime"):
        baseline[key] = cluster[key].isoformat() if key in cluster else None
    instances = []
    for member in cluster["DBClusterMembers"]:
        instance = rds.describe_db_instances(DBInstanceIdentifier=member["DBInstanceIdentifier"])["DBInstances"][0]
        instances.append({
            "id": instance["DBInstanceIdentifier"], "writer": member["IsClusterWriter"],
            "class": instance["DBInstanceClass"], "parameters": instance["DBParameterGroups"],
            "state": instance["DBInstanceStatus"], "pending": instance["PendingModifiedValues"],
        })
    resources = _stack_resources(session.client("cloudformation"), stack["StackId"])
    events, functions = session.client("events"), session.client("lambda")
    rules, mappings, concurrency = {}, {}, {}
    for logical_id, (kind, identifier) in resources.items():
        if kind == "AWS::Events::Rule":
            rules[logical_id] = events.describe_rule(Name=identifier)["State"]
        elif kind == "AWS::Lambda::EventSourceMapping":
            mapping = functions.get_event_source_mapping(UUID=identifier)
            mappings[logical_id] = {"uuid": identifier, "state": mapping["State"], "queue": mapping["EventSourceArn"]}
        elif kind == "AWS::Lambda::Function":
            concurrency[logical_id] = functions.get_function_concurrency(FunctionName=identifier).get(
                "ReservedConcurrentExecutions"
            )
    response = session.client("ecs").describe_services(
        cluster=outputs["AgentWorkerClusterName"], services=[resources["AgentWorkerService"][1]]
    )
    if response.get("failures"):
        raise ConfigError(f"Cannot read responder service: {response['failures']}")
    worker = response["services"][0]
    tag_names = {"Name", "SystemOwner", "BusinessOwner", "Project", "CostCenter", "DataClassification", "ComplianceScope"}
    return {
        "stack": stack["StackId"], "status": stack["StackStatus"], "cluster": baseline, "instances": instances,
        "tags": {t["Key"]: t["Value"] for t in stack.get("Tags", []) + cluster.get("TagList", []) if t["Key"] in tag_names},
        "rules": rules, "mappings": mappings, "reserved_concurrency": concurrency,
        "responder": {k: worker[k] for k in ("serviceArn", "desiredCount", "runningCount", "taskDefinition")},
    }


def database_power(*, ctx: Any, action: str) -> dict[str, str]:
    """Operate the selected deployment's Aurora cluster without replacing it."""
    from marvain_cli.ops import aws_stack_outputs

    if action not in {"start", "stop", "status"}:
        raise ConfigError("Database action must be start, stop or status")
    outputs = aws_stack_outputs(ctx, dry_run=False)
    arn = outputs.get("DbClusterArn", "")
    match = re.fullmatch(r"arn:[^:]+:rds:[^:]+:[0-9]{12}:cluster:(.+)", arn)
    if match is None:
        raise ConfigError("Selected stack requires a DbClusterArn output")
    cluster_id = match.group(1)

    rds = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("rds")
    if action == "start":
        cluster = rds.start_db_cluster(DBClusterIdentifier=cluster_id)["DBCluster"]
    elif action == "stop":
        cluster = rds.stop_db_cluster(DBClusterIdentifier=cluster_id)["DBCluster"]
    else:
        cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    receipt = {"cluster": cluster["DBClusterIdentifier"], "status": cluster["Status"]}
    restart_at = cluster.get("AutomaticRestartTime")
    if restart_at is not None:
        receipt["automatic_restart_at"] = restart_at.isoformat()
    return receipt


def set_database_schedule(*, ctx: Any, logical_id: str, enabled: bool) -> dict[str, str]:
    """Set one selected stack-owned database schedule and report its prior state."""
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    resource = session.client("cloudformation").describe_stack_resource(
        StackName=ctx.env.stack_name, LogicalResourceId=logical_id
    )["StackResourceDetail"]
    if resource["ResourceType"] != "AWS::Events::Rule":
        raise ConfigError("Selected logical resource is not an EventBridge rule")

    events = session.client("events")
    name = resource["PhysicalResourceId"]
    rule = events.describe_rule(Name=name)
    previous_state = rule["State"]
    enabled_state = "ENABLED" if enabled else "DISABLED"
    if not rule.get("ScheduleExpression") or previous_state not in {"ENABLED", "DISABLED"}:
        raise ConfigError("Selected rule is not a standard EventBridge schedule")
    if previous_state != enabled_state:
        if enabled:
            events.enable_rule(Name=name)
        else:
            events.disable_rule(Name=name)
    return {"logical_id": logical_id, "name": name, "previous_state": previous_state, "state": enabled_state}


def start_builder(*, ctx: Any) -> dict[str, str]:
    """Request a normal start of the selected dedicated builder instance."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    deployment = ctx.env.raw.get("deployment")
    if not isinstance(deployment, dict) or not deployment.get("builder_instance_id"):
        raise ConfigError("selected config has no builder instance receipt")
    instance_id = str(deployment["builder_instance_id"])
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    response = session.client("ec2").start_instances(InstanceIds=[instance_id])
    started = response["StartingInstances"][0]
    return {"instance_id": started["InstanceId"], "previous_state": started["PreviousState"]["Name"],
            "current_state": started["CurrentState"]["Name"]}


def stop_builder(*, ctx: Any) -> dict[str, str]:
    """Request a normal stop of the selected dedicated builder instance."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    deployment = ctx.env.raw.get("deployment")
    if not isinstance(deployment, dict) or not deployment.get("builder_instance_id"):
        raise ConfigError("selected config has no builder instance receipt")
    instance_id = str(deployment["builder_instance_id"])
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    response = session.client("ec2").stop_instances(InstanceIds=[instance_id])
    stopped = response["StoppingInstances"][0]
    return {"instance_id": stopped["InstanceId"], "previous_state": stopped["PreviousState"]["Name"],
            "current_state": stopped["CurrentState"]["Name"]}


def builder_ssh_transport(*, ctx: Any) -> None:
    """Run the Session Manager SSH transport for the selected builder. SSH handles keys and host trust."""
    import os

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    instance = ctx.env.raw["deployment"]["builder_instance_id"]
    if not re.fullmatch(r"i-[a-f0-9]{17}", instance):
        raise ConfigError("An exact release builder instance ID is required")
    os.execlp("aws", "aws", "--profile", ctx.env.aws_profile, "--region", ctx.env.aws_region,
              "ssm", "start-session", "--target", instance, "--document-name", "AWS-StartSSHSession",
              "--parameters", "portNumber=22")


def builder_access(*, ctx: Any) -> dict[str, Any]:
    """Diagnose the selected builder's SSH route, without reading key material or user data."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    deployment = ctx.env.raw["deployment"]
    ec2 = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region).client("ec2")
    instance_id = deployment["builder_instance_id"]
    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    groups = ec2.describe_security_groups(GroupIds=[g["GroupId"] for g in instance["SecurityGroups"]])
    return {
        "instance_id": instance_id, "state": instance["State"]["Name"], "public_ip": instance.get("PublicIpAddress"),
        "key": instance["KeyName"], "access": [
            {"group": group["GroupId"], "operator_ipv4": network["CidrIp"]}
            for group in groups["SecurityGroups"] for rule in group["IpPermissions"]
            if rule["IpProtocol"] == "tcp" and rule["FromPort"] == rule["ToPort"] == 22
            for network in rule["IpRanges"]
        ],
    }


def release_baseline(*, ctx: Any, destination: Path) -> dict[str, Any]:
    """Keep a private recovery record of the original stack template and service selections."""
    import os

    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    if not destination.is_absolute():
        raise ConfigError("Provide an absolute path for the private release record")
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    cfn = session.client("cloudformation")
    stack = cfn.describe_stacks(StackName=ctx.env.stack_name)["Stacks"][0]
    template = cfn.get_template(StackName=stack["StackId"], TemplateStage="Original")["TemplateBody"]
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    params = {p["ParameterKey"]: p["ParameterValue"] for p in stack["Parameters"]}
    active = session.client("ecs").describe_services(
        cluster=outputs["AgentWorkerClusterName"], services=[outputs["AgentWorkerServiceName"]])
    if active["failures"]:
        raise ConfigError(f"Responder unavailable: {active['failures']}")
    service = active["services"][0]
    db = session.client("rds").describe_db_clusters(
        DBClusterIdentifier=outputs["MarvainAuroraClusterIdentifier"])["DBClusters"][0]
    baseline = {
        "stack": stack["StackId"], "last_update": stack.get("LastUpdatedTime"), "role": stack.get("RoleARN"),
        "worker_version": params["AgentWorkerVersion"], "worker_image": params["AgentWorkerImageUri"],
        "recognition_image": params["RecognitionImageUri"],
        "responder": {k: service[k] for k in ("serviceArn", "desiredCount", "runningCount", "taskDefinition")},
        "aurora": {k: db.get(k) for k in ("DBClusterIdentifier", "Status", "EngineVersion",
                                           "BackupRetentionPeriod", "LatestRestorableTime")},
    }
    configured = ctx.env.raw["sam"]["parameter_overrides"]
    baseline["changed_parameter_names"] = sorted(k for k, v in configured.items() if str(v) != params.get(k))
    if baseline["last_update"] is not None:
        baseline["last_update"] = baseline["last_update"].isoformat()
    if baseline["aurora"]["LatestRestorableTime"] is not None:
        baseline["aurora"]["LatestRestorableTime"] = baseline["aurora"]["LatestRestorableTime"].isoformat()
    with os.fdopen(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        json.dump({**baseline, "parameters": params, "template": template}, stream, default=str, indent=2)
    return {**baseline, "record": str(destination)}


def builder_power_state(*, ctx: Any) -> dict[str, str]:
    """Read lifecycle state for the selected dedicated builder instance."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    deployment = ctx.env.raw.get("deployment")
    if not isinstance(deployment, dict) or not deployment.get("builder_instance_id"):
        raise ConfigError("selected config has no builder instance receipt")
    instance_id = str(deployment["builder_instance_id"])
    session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
    response = session.client("ec2").describe_instances(InstanceIds=[instance_id])
    instance = response["Reservations"][0]["Instances"][0]
    return {"instance_id": instance["InstanceId"], "state": instance["State"]["Name"],
            "public_ip": str(instance.get("PublicIpAddress") or "")}


def update_builder_stack(*, ctx: Any) -> dict[str, str]:
    """Apply the selected release prerequisites, preserving failed creates for repair."""
    _require_operator(ctx.env.aws_profile, ctx.env.aws_region)
    deployment=ctx.env.raw["deployment"]
    session=boto3.Session(profile_name=ctx.env.aws_profile,region_name=ctx.env.aws_region)
    client=session.client("cloudformation")
    stack=client.describe_stacks(StackName=deployment["prerequisite_stack_id"])["Stacks"][0]
    parameters=[{"ParameterKey":p["ParameterKey"],"UsePreviousValue":True} for p in stack["Parameters"]]
    response=client.update_stack(StackName=stack["StackId"], DisableRollback=True,
        TemplateBody=(Path(__file__).resolve().parents[1]/"infrastructure"/"deployment_prerequisites.yaml").read_text(),
        Parameters=parameters,Capabilities=["CAPABILITY_NAMED_IAM"])
    return {"status":"update_submitted","stack_id":response["StackId"]}
