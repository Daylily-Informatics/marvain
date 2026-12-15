"""Resolve explicit research authority independently of login, device and agent membership."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID, uuid5

import boto3
from pydantic import AwareDatetime, BaseModel, ConfigDict, StrictBool

from agent_hub import research_sources as sources
from agent_hub.integrations.store import get_integration_account
from agent_hub.v4_runtime import load_bindings

Channel = Literal["inbox", "dot", "email", "slack", "satellite", "sms", "push"]
Audience = Literal["private", "shared", "team"]


class Denied(Exception):
    """The requested item is unavailable to this caller."""


class Conflict(Exception):
    """A retry does not identify the same operation or cursor."""


def identity(agent_id: str, *parts: Any) -> str:
    """Operational idempotency and partition keys, never semantic object identifiers."""
    return str(uuid5(UUID(agent_id), json.dumps(parts, sort_keys=True, separators=(",", ":"))))


class Grant(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: UUID
    agent_id: UUID
    principal_euid: str
    provider: str
    account_id: UUID
    external_account_id: str
    credentials_secret_arn: str
    scope: dict[str, Any]
    region: str
    status: Literal["active", "disconnected", "revoked"]
    expires_at: AwareDatetime | None
    read: StrictBool
    archive: StrictBool
    reuse: StrictBool
    after_disconnect: StrictBool
    combine: StrictBool
    audiences: list[Audience]
    channels: list[Channel]
    full_channels: list[Literal["email", "slack"]]
    sensitive: StrictBool
    existence_sensitive: StrictBool
    processor: Literal["local", "openai"]
    purpose: Literal["research"]
    # Exports are explicitly selected S3 object versions, never embedded in credentials.
    export_version: str | None = None

    @property
    def is_session(self) -> bool:
        return self.provider == "marvain" and "session_id" in self.scope

    @property
    def source_key(self) -> str:
        # A change of scope, principal, processor or disclosure rights cannot relabel old evidence.
        return identity(str(self.agent_id), "research", self.model_dump(
            mode="json", exclude={"status", "read", "reuse", "expires_at", "export_version"}))

    def available(self, *, collect: bool, audience: str = "private") -> bool:
        if self.status == "revoked" or self.region != os.environ["AWS_REGION"]:
            return False
        if self.expires_at and self.expires_at <= datetime.now(timezone.utc):
            return False
        if collect:
            return self.status == "active" and self.read
        return (self.archive and self.reuse and audience in self.audiences
                and (self.status == "active" or self.after_disconnect))


def grants(db, agent_id: str, principal: str) -> dict[str, Grant]:
    """A missing grant means no authority. Missing or ambiguous identity is an error."""
    data = load_bindings()
    if "research_sources" not in data:
        return {}
    result = {}
    for raw in data["research_sources"]:
        if raw["agent_id"] != agent_id or raw["principal_euid"] != principal:
            continue
        g = Grant.model_validate(raw)
        if str(g.source_id) in result:
            raise ValueError("Conflicting research source bindings")
        if g.provider not in sources.PROVIDERS or not g.external_account_id.strip():
            raise ValueError("Invalid source identity")
        sources.validate_scope(g.provider, g.scope)
        if g.status == "active":
            account = get_integration_account(db, integration_account_id=str(g.account_id))
            if (account is None or account.status != "active" or account.agent_id != agent_id
                    or account.provider != g.provider or account.external_account_id != g.external_account_id
                    or account.credentials_secret_arn != g.credentials_secret_arn):
                g = g.model_copy(update={"status": "revoked"})
        result[str(g.source_id)] = g
    return result


def require_collect(db, agent_id: str, principal: str, source_id: str) -> Grant:
    grant = grants(db, agent_id, principal).get(source_id)
    if not grant or not grant.available(collect=True):
        raise Denied()
    return grant


def eligible(db, agent_id: str, principal: str, audience: str) -> dict[str, Grant]:
    return {g.source_key: g for g in grants(db, agent_id, principal).values()
            if g.available(collect=False, audience=audience)}


def credentials(g: Grant, s3, bucket: str) -> dict:
    # Read fresh. Changing a mutable integration account cannot redirect a source to a new secret.
    secret = boto3.client("secretsmanager").get_secret_value(SecretId=g.credentials_secret_arn)
    data = json.loads(secret["SecretString"])
    if data["research_external_account_id"] != g.external_account_id or data["research_provider"] != g.provider:
        raise Denied()
    if g.provider in {"dot", "marvain"}:
        if not g.export_version or not g.archive:
            raise Denied()
        obj = s3.get_object(Bucket=bucket, Key=f"research/exports/{g.source_id}.json",
                            VersionId=g.export_version)
        return {**json.loads(obj["Body"].read()), "export_version": g.export_version}
    return {k: v for k, v in data.items() if k not in {"research_external_account_id", "research_provider"}}
