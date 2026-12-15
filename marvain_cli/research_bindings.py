"""Operator controls for one personal research source in the selected 4.x binding secret."""

from __future__ import annotations

import json
import re
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from cli_core_yo.registry import Plan
from click import ClickException
from typer import Argument, Option

from marvain_cli._registry import CommandPlan

if TYPE_CHECKING:
    from agent_hub.research.authority import Grant
    from marvain_cli.ops import Ctx
    from marvain_cli.research import ResearchHub


class Phase(str, Enum):
    status = "status"
    bind = "bind"
    amend = "amend"
    disconnect = "disconnect"
    revoke = "revoke"


def _binding_arn(ctx: Ctx) -> str:
    env = ctx.env
    if (
        env.raw.get("stack_name") != env.stack_name
        or env.raw.get("aws_profile") != env.aws_profile
        or env.raw.get("aws_region") != env.aws_region
    ):
        raise ClickException("Use a selected environment with matching explicit stack, profile and region.")
    try:
        arn = env.raw["sam"]["parameter_overrides"]["MarvainV4BindingsSecretArn"]
    except (KeyError, TypeError):
        raise ClickException("Set MarvainV4BindingsSecretArn on the selected environment.") from None
    if not isinstance(arn, str) or not re.fullmatch(
        rf"arn:aws:secretsmanager:{re.escape(env.aws_region)}:[0-9]{{12}}:secret:"
        rf"{re.escape(env.stack_name)}/v4-bindings-[a-zA-Z0-9]{{6}}",
        arn,
    ):
        raise ClickException("The configured 4.x binding ARN does not belong to the selected stack and region.")
    return arn


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Repeated field")
        result[key] = value
    return result


def _read_grant(path: Path, *, region: str, key: tuple[str, str, str]) -> Grant:
    from agent_hub.research.authority import Grant
    from agent_hub.research_sources import validate_scope

    try:
        contents = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
        grant = Grant.model_validate(contents)
        validate_scope(grant.provider, grant.scope)
    except (OSError, TypeError, ValueError):
        # Pydantic's default error includes input data. Never log an invalid grant or authorization header.
        raise ClickException("Supply one valid research grant JSON object with an approved provider scope.") from None
    if (str(grant.agent_id), grant.principal_euid, str(grant.source_id)) != key:
        raise ClickException("The grant must identify exactly the selected agent, human principal and source.")
    if grant.status != "active" or grant.region != region:
        raise ClickException("Supply an active grant in the selected region.")
    if not grant.external_account_id.strip() or not grant.credentials_secret_arn.strip():
        raise ClickException("The integration account must identify both the external account and its managed secret.")
    if set(grant.full_channels) - set(grant.channels):
        raise ClickException("Every full-copy destination needs a corresponding channel grant.")
    if grant.is_session:
        if (
            grant.export_version is not None or not grant.archive
            or grant.audiences != ["private"] or grant.channels != ["inbox"] or grant.full_channels
        ):
            raise ClickException("Native session grants require private inbox archival without export_version or copies.")
    elif grant.provider in {"marvain", "dot"}:
        if not grant.archive or not grant.export_version or not grant.export_version.strip():
            raise ClickException("An archived export requires an explicitly selected object version.")
    elif grant.export_version is not None:
        raise ClickException("Only Marvain and Dot exports accept export_version.")
    return grant


def _require_account(hub: ResearchHub, bindings: dict[str, Any], grant: Grant, arn: str) -> None:
    agent = str(grant.agent_id)
    human_users = {
        item["user_id"] for item in bindings["humans"]
        if item["principal_euid"] == grant.principal_euid and item["subject"]
    }
    if not human_users:
        raise ClickException("The selected principal is not a bound human in this environment.")
    members = hub.request(f"/v1/agents/{agent}/memberships")["memberships"]
    if not any(member["user_id"] in human_users for member in members):
        raise ClickException("The selected human has no current membership in this agent.")
    account = hub.request(f"/v1/agents/{agent}/integration_accounts/{grant.account_id}")["integration_account"]
    if (
        account["status"] != "active"
        or account["integration_account_id"] != str(grant.account_id)
        or account["agent_id"] != agent
        or account["provider"] != grant.provider
        or account["external_account_id"] != grant.external_account_id
        or account["credentials_secret_arn"] != grant.credentials_secret_arn
        or not grant.credentials_secret_arn.startswith(arn.rsplit("/", 1)[0] + "/integrations/")
    ):
        raise ClickException("An active account matching the selected agent, provider and secret is required.")


def _apply_one(
    bindings: dict[str, Any],
    *,
    phase: Phase,
    key: tuple[str, str, str],
    proposed: Grant | None,
) -> tuple[Grant | None, bool]:
    from agent_hub.research.authority import Grant

    sources = bindings.get("research_sources", [])
    if not isinstance(sources, list):
        raise ClickException("The research_sources field must be an array.")
    positions = [
        i for i, row in enumerate(sources)
        if (row["agent_id"], row["principal_euid"], row["source_id"]) == key
    ]
    if len(positions) > 1:
        raise ClickException("Ambiguous research source. Reconcile duplicate entries before editing.")
    prior = Grant.model_validate(sources[positions[0]]) if positions else None
    if phase is Phase.status:
        return prior, False
    if phase is Phase.bind:
        if prior and prior != proposed:
            raise ClickException("This source is already bound. Amend its existing grant explicitly.")
    elif not prior:
        raise ClickException("No research binding matches the selected agent, principal and source.")
    elif phase is Phase.amend:
        if prior.status == "revoked":
            raise ClickException("Use a new source ID and a new grant after revocation.")
        if (prior.provider, prior.account_id, prior.external_account_id) != (
            proposed.provider, proposed.account_id, proposed.external_account_id
        ):
            raise ClickException("A different integration account requires a new source ID.")
    elif phase is Phase.disconnect:
        if prior.status == "revoked":
            raise ClickException("A revoked source cannot be disconnected.")
        proposed = prior.model_copy(update={"status": "disconnected", "read": False})
    elif phase is Phase.revoke:
        proposed = prior.model_copy(update={"status": "revoked", "read": False, "reuse": False})
    if prior == proposed:
        return prior, False
    row = proposed.model_dump(mode="json")
    if positions:
        sources[positions[0]] = row
    else:
        sources.append(row)
    bindings["research_sources"] = sources
    return proposed, True


def _promote(secrets: Any, arn: str, current: str, bindings: dict[str, Any]) -> str:
    # Publishing a plain PutSecretValue would silently replace unrelated concurrent changes.
    write = secrets.put_secret_value(
        SecretId=arn,
        SecretString=json.dumps(bindings, allow_nan=False, separators=(",", ":")),
        VersionStages=["MARVAIN_RESEARCH_CANDIDATE"],
    )
    secrets.update_secret_version_stage(
        SecretId=arn,
        VersionStage="AWSCURRENT",
        RemoveFromVersionId=current,
        MoveToVersionId=write["VersionId"],
    )
    return write["VersionId"]


def _operate(
    ctx: Ctx, *, phase: Phase, key: tuple[str, str, str], grant_file: Path | None,
) -> dict[str, Any]:
    from marvain_cli.research import ResearchHub

    arn = _binding_arn(ctx)
    proposed = _read_grant(grant_file, region=ctx.env.aws_region, key=key) if grant_file else None
    try:
        session = boto3.Session(profile_name=ctx.env.aws_profile, region_name=ctx.env.aws_region)
        secrets = session.client("secretsmanager")
        value = secrets.get_secret_value(SecretId=arn, VersionStage="AWSCURRENT")
        version = value["VersionId"]
        bindings = json.loads(value["SecretString"], object_pairs_hook=_unique_object)
        if not isinstance(bindings, dict):
            raise ClickException("The selected binding secret must contain one JSON object.")
        grant, changed = _apply_one(bindings, phase=phase, key=key, proposed=proposed)
        if proposed is not None:
            _require_account(ResearchHub.selected(ctx), bindings, proposed, arn)
        if changed:
            version = _promote(secrets, arn, version, bindings)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        raise ClickException(f"Research binding operation failed ({code}). Review the current version before retrying.") from None
    except BotoCoreError:
        raise ClickException("AWS could not return a research binding receipt. Check the selected profile and session.") from None
    except (TypeError, KeyError, AttributeError, ValueError):
        raise ClickException("Invalid selected binding or Hub account data. No receipt is available.") from None
    return {
        "operation": phase.value,
        "agent_id": key[0],
        "source_id": key[2],
        "changed": changed,
        "status": grant.status if grant else "unbound",
        "bindings_secret_version": version,
    }


def research_bindings(
    phase: Phase = Argument(..., help="Inspect or change exactly one source binding."),
    agent_id: UUID = Option(..., "--agent-id"),
    principal_euid: str = Option(..., "--principal-euid", help="Bound human principal issued by TapDB."),
    source_id: UUID = Option(..., "--source-id"),
    grant_file: Path | None = Option(None, "--grant-file", help="Absolute path to one active grant for bind or amend."),
) -> CommandPlan:
    """Manage one selected human research grant in the configured 4.x bindings secret."""
    from marvain_cli.commands import _json, _load

    if not principal_euid or principal_euid != principal_euid.strip():
        raise ClickException("Supply the exact bound human principal.")
    if (phase in {Phase.bind, Phase.amend}) != (grant_file is not None):
        raise ClickException("Only bind and amend require --grant-file.")
    if grant_file is not None and not grant_file.is_absolute():
        raise ClickException("--grant-file must be an absolute path.")
    key = (str(agent_id), principal_euid, str(source_id))

    def execute() -> None:
        _json(_operate(_load(), phase=phase, key=key, grant_file=grant_file))

    return Plan(execute, {"operation": phase.value, "agent_id": key[0], "source_id": key[2]})
