"""Marvain-owned TapDB semantic boundary.

All Marvain code outside this module should treat TapDB as a semantic object
and lineage service through this adapter or the mounted TapDB web/DAG APIs.
This adapter intentionally uses the established TapDB/Bloom package patterns
for template-backed instance creation, linking, ORM queries, template seeding,
EUID lookup, and graph payloads.
"""

from __future__ import annotations

import hmac
import json
import os
import re
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Protocol
from uuid import UUID, uuid4

MARVAIN_TAPDB_DOMAIN_CODE = "V"
MARVAIN_TAPDB_OWNER_REPO = "marvain"
MARVAIN_TAPDB_ISSUANCE_PROFILE = {"version": 1, "mode": "canonical"}
MARVAIN_TAPDB_CA_BUNDLE = Path(__file__).resolve().parent / "certs" / "rds-ca-bundle.pem"
MARVAIN_TAPDB_HOSTED_CONFIG = Path("/tmp/marvain-tapdb.json")
_MERIDIAN_PREFIX_RE = re.compile(r"^[0-9A-HJ-KMNP-TV-Z]{1,4}$")
EXTERNAL_REFERENCE_TEMPLATE = "reference/external_identifier/opaque/1.0/"
INBOX_RECEIPT_REFERENCE_SYSTEM = "marvain-tapdb-inbox"


MARVAIN_TAPDB_TEMPLATE_ROOT = (
    Path(os.environ["MARVAIN_TAPDB_TEMPLATE_ROOT"])
    if "MARVAIN_TAPDB_TEMPLATE_ROOT" in os.environ
    else (Path(__file__).parent / "../../../../tapdb_templates").resolve()
)
MARVAIN_TAPDB_TEMPLATE_DIR = MARVAIN_TAPDB_TEMPLATE_ROOT
MARVAIN_TAPDB_DOMAIN_REGISTRY = MARVAIN_TAPDB_TEMPLATE_ROOT / "domain_code_registry.json"
MARVAIN_TAPDB_PREFIX_REGISTRY = MARVAIN_TAPDB_TEMPLATE_ROOT / "prefix_ownership_registry.json"

TEMPLATE_CODES: dict[str, str] = {
    "agent": "marvain/agent/companion/1.0/",
    "person": "marvain/person/human/1.0/",
    "animal": "marvain/actor/animal/1.0/",
    "actor_association": "marvain/recognition/actor_association/1.0/",
    "principal": "marvain/identity/principal/1.0/",
    "agent_run": "marvain/identity/agent_run/1.0/",
    "embodiment": "marvain/identity/embodiment/1.0/",
    "episode": "marvain/episode/encounter/1.0/",
    "memory_correction": "marvain/memory/correction/1.0/",
    "work_handoff": "marvain/work/handoff/1.0/",
    "account": "marvain/account/user/1.0/",
    "location": "marvain/location/physical_site/1.0/",
    "space": "marvain/space/physical_room/1.0/",
    "scene": "marvain/scene/situated/1.0/",
    "device": "marvain/device/satellite/1.0/",
    "capability": "marvain/device/capability/1.0/",
    "session": "marvain/session/conversation/1.0/",
    "event_transcript": "marvain/event/transcript/1.0/",
    "event_sensor": "marvain/event/sensor/1.0/",
    "memory_candidate": "marvain/memory/candidate/1.0/",
    "memory_committed": "marvain/memory/committed/1.0/",
    "memory_tombstone": "marvain/memory/tombstone/1.0/",
    "recognition_observation": "marvain/recognition/observation/1.0/",
    "recognition_hypothesis": "marvain/recognition/identity_hypothesis/1.0/",
    "presence_assertion": "marvain/presence/assertion/1.0/",
    "consent_grant": "marvain/policy/consent_grant/1.0/",
    "artifact_reference": "marvain/artifact/reference/1.0/",
    "action_proposal": "marvain/action/proposal/1.0/",
    "action_approval": "marvain/action/approval/1.0/",
    "action_execution": "marvain/action/execution/1.0/",
    "action_result": "marvain/action/result/1.0/",
    "persona": "marvain/persona/agent_persona/1.0/",
}


# Immutable coordinates from release 4.0.23. Map only these exact definitions
# in Marvain's read model. Never infer a template from an issued identifier.
_HISTORICAL_MVN = {
    "MVN/actor/animal/1.0/": "marvain/actor/animal/1.0/",
    "MVN/identity/principal/1.0/": "marvain/identity/principal/1.0/",
    "MVN/identity/agent_run/1.0/": "marvain/identity/agent_run/1.0/",
    "MVN/identity/embodiment/1.0/": "marvain/identity/embodiment/1.0/",
    "MVN/episode/encounter/1.0/": "marvain/episode/encounter/1.0/",
    "MVN/memory/correction/1.0/": "marvain/memory/correction/1.0/",
    "MVN/recognition/actor_association/1.0/": "marvain/recognition/actor_association/1.0/",
    "MVN/work/handoff/1.0/": "marvain/work/handoff/1.0/",
    "MVN/agent/companion/1.0/": "marvain/agent/companion/1.0/",
    "MVN/person/human/1.0/": "marvain/person/human/1.0/",
    "MVN/account/user/1.0/": "marvain/account/user/1.0/",
    "MVN/location/physical_site/1.0/": "marvain/location/physical_site/1.0/",
    "MVN/space/physical_room/1.0/": "marvain/space/physical_room/1.0/",
    "MVN/device/satellite/1.0/": "marvain/device/satellite/1.0/",
    "MVN/device/capability/1.0/": "marvain/device/capability/1.0/",
    "MVN/session/conversation/1.0/": "marvain/session/conversation/1.0/",
    "MVN/event/transcript/1.0/": "marvain/event/transcript/1.0/",
    "MVN/event/sensor/1.0/": "marvain/event/sensor/1.0/",
    "MVN/memory/candidate/1.0/": "marvain/memory/candidate/1.0/",
    "MVN/memory/committed/1.0/": "marvain/memory/committed/1.0/",
    "MVN/memory/tombstone/1.0/": "marvain/memory/tombstone/1.0/",
    "MVN/recognition/observation/1.0/": "marvain/recognition/observation/1.0/",
    "MVN/recognition/identity_hypothesis/1.0/": "marvain/recognition/identity_hypothesis/1.0/",
    "MVN/presence/assertion/1.0/": "marvain/presence/assertion/1.0/",
    "MVN/policy/consent_grant/1.0/": "marvain/policy/consent_grant/1.0/",
    "MVN/artifact/reference/1.0/": "marvain/artifact/reference/1.0/",
    "MVN/action/proposal/1.0/": "marvain/action/proposal/1.0/",
    "MVN/action/approval/1.0/": "marvain/action/approval/1.0/",
    "MVN/action/execution/1.0/": "marvain/action/execution/1.0/",
    "MVN/action/result/1.0/": "marvain/action/result/1.0/",
    "MVN/persona/agent_persona/1.0/": "marvain/persona/agent_persona/1.0/",
    "MVN/scene/situated/1.0/": "marvain/scene/situated/1.0/",
}
_HISTORICAL_XRF = "XRF/external_identifier/tapdb_object/1.0/"
_PRIOR_SOURCE_CODES = {current: original for original, current in _HISTORICAL_MVN.items()}


def source_template_params(template: str) -> dict[str, str]:
    """Read both source cohorts in one scoped query, preserving ambiguity errors."""
    return {"template": template, "historical_template": _PRIOR_SOURCE_CODES[template]}


def require_current_template(template: str) -> str:
    if template not in TEMPLATE_CODES.values():
        raise ValueError("New Marvain objects require a current application template")
    return template


@dataclass(frozen=True)
class SemanticObject:
    """TapDB semantic instance summary returned to Marvain callers."""

    semantic_id: str
    template_code: str
    name: str
    properties: dict[str, Any] = field(default_factory=dict)
    lifecycle_state: str = "created"


@dataclass(frozen=True)
class SemanticEdge:
    """TapDB lineage edge summary returned to Marvain callers."""

    edge_id: str
    parent_semantic_id: str
    child_semantic_id: str
    relationship_type: str


@dataclass(frozen=True)
class GraphObjectWrite:
    key: str
    template_code: str
    name: str
    properties: dict[str, Any]
    lifecycle_state: str


@dataclass(frozen=True)
class GraphObjectRef:
    key: str | None = None
    semantic_id: str | None = None

    def __post_init__(self) -> None:
        if bool(self.key) == bool(self.semantic_id):
            raise ValueError("graph reference requires exactly one new key or persisted semantic_id")


@dataclass(frozen=True)
class GraphLinkWrite:
    parent: GraphObjectRef
    child: GraphObjectRef
    relationship_type: str


class SemanticReadView(Protocol):
    def get_object(self, semantic_id: str) -> SemanticObject: ...
    def linked_objects(self, semantic_id: str, *, relationship_type: str,
                       incoming: bool = False) -> tuple[SemanticObject, ...]: ...
    def operational_session_status(self, *, session_id: str, agent_id: str, space_id: str) -> str | None: ...


@dataclass(frozen=True)
class TemplateValidationResult:
    templates_loaded: int
    issues: list[str]


class TapdbSemanticStore(Protocol):
    """Narrow interface used by Marvain domain services."""

    def create_object(
        self,
        *,
        template_code: str,
        name: str,
        properties: dict[str, Any],
        lifecycle_state: str,
    ) -> SemanticObject: ...

    def link_objects(
        self,
        *,
        parent_semantic_id: str,
        child_semantic_id: str,
        relationship_type: str,
    ) -> SemanticEdge: ...

    def graph_for(self, semantic_id: str, *, max_depth: int = 3) -> dict[str, Any]: ...

    def create_graph(self, *, objects: tuple[GraphObjectWrite, ...],
                     links: tuple[GraphLinkWrite, ...]) -> dict[str, SemanticObject]: ...

    def read_view(self) -> Any: ...


def validate_marvain_template_pack() -> TemplateValidationResult:
    from daylily_tapdb.issuance import IssuanceProfile
    from daylily_tapdb.templates.loader import validate_template_configs

    templates, issues = validate_template_configs(
        MARVAIN_TAPDB_TEMPLATE_DIR, strict=True,
        issuance_profile=IssuanceProfile.from_mapping(MARVAIN_TAPDB_ISSUANCE_PROFILE),
    )
    return TemplateValidationResult(
        templates_loaded=len(templates),
        issues=[
            f"{issue.level}: {issue.source_file or '<unknown>'}: {issue.template_code or '<pack>'}: {issue.message}"
            for issue in issues
        ],
    )


def _marvain_operator_config(*, config_path: Path, cluster: str, profile: str, region: str) -> dict[str, Any]:
    from daylily_tapdb.cli.db_config import get_db_config

    if not config_path.is_absolute():
        raise ValueError("Operator config requires an absolute path")
    cfg = get_db_config(config_path=config_path)
    expected = {
        "engine_type": "aurora", "cluster_identifier": cluster, "region": region, "aws_profile": profile,
        "client_id": "marvain", "domain_code": MARVAIN_TAPDB_DOMAIN_CODE, "owner_repo_name": MARVAIN_TAPDB_OWNER_REPO,
        "schema_name": "public", "database": "agenthub", "operator_user": "agenthub",
    }
    for name, value in expected.items():
        if cfg[name] != value:
            raise ValueError(f"Marvain operator target mismatch for {name}")
    return cfg


def bind_hosted_runtime(
    *, config_path: Path, receipt: Path, cluster: str, profile: str, region: str, apply: bool,
) -> dict[str, Any]:
    """Use the hosted scope identity with the operator's explicit private connection settings."""
    from daylily_tapdb.runtime_principal import bind_runtime_principal

    cfg = _marvain_operator_config(config_path=config_path, cluster=cluster, profile=profile, region=region)
    if cfg["user"] != "marvain_tapdb_runtime" or cfg["issuance_profile"] != MARVAIN_TAPDB_ISSUANCE_PROFILE:
        raise ValueError("Select the dedicated Marvain runtime and hosted issuance profile")
    if not cfg["allow_global_claims"] or cfg["tenant_id"]:
        raise ValueError("Marvain Hub and writer require their configured global scope")
    hosted = dict(cfg, config_path=str(MARVAIN_TAPDB_HOSTED_CONFIG))
    result = bind_runtime_principal(hosted, apply=apply, receipt_path=receipt)
    return {
        "cluster": cluster, "operator_config": str(config_path), "status": result["status"],
        "scope": result["scope"], "role": cfg["user"], "grant_count": len(result["grants"]),
        "receipt": str(receipt.with_name(receipt.stem + ".result.json") if apply else receipt),
        "database_revokes": result["database_revokes"],
    }


def seed_preserved_templates(
    *, config_path: Path, attribution_path: Path, cluster: str, profile: str, region: str, apply: bool,
) -> dict[str, Any]:
    """Seed core and Marvain definitions before the separate receipt-bound runtime bind."""
    from daylily_tapdb.issuance import profile_from_config
    from daylily_tapdb.runtime_principal import operator_connection
    from daylily_tapdb.security_context import (
        Attribution, TapdbTransactionContext, apply_transaction_context, assert_operator_role,
    )
    from daylily_tapdb.templates.loader import (
        find_tapdb_core_config_dir, resolve_seed_config_dirs, seed_templates, validate_template_configs,
    )
    from sqlalchemy.orm import Session

    cfg = _marvain_operator_config(config_path=config_path, cluster=cluster, profile=profile, region=region)
    if not attribution_path.is_absolute() or cfg["issuance_profile"] != MARVAIN_TAPDB_ISSUANCE_PROFILE:
        raise ValueError("Require an absolute attribution path and the hosted issuance profile")
    actor = Attribution(**json.loads(attribution_path.read_text(encoding="utf-8")))
    issuance = profile_from_config(cfg)
    templates, issues = validate_template_configs(
        resolve_seed_config_dirs(MARVAIN_TAPDB_TEMPLATE_DIR), strict=True, issuance_profile=issuance,
    )
    errors = [issue.message for issue in issues if issue.level == "error"]
    if errors or not templates:
        raise ValueError(f"Cannot load the preserved installation's template pack: {errors}")
    result = {"cluster": cluster, "templates": len(templates), "operation_id": actor.operation_id}
    if not apply:
        return {**result, "status": "planned"}
    context = TapdbTransactionContext(
        config_identity=cfg["config_path"], schema_name=cfg["schema_name"], domain_code=cfg["domain_code"],
        owner_repo_name=cfg["owner_repo_name"], tenant_id=None, actor=actor.service_identity, attribution=actor,
    )
    with operator_connection(cfg, isolation_level="REPEATABLE READ") as connection:
        assert_operator_role(connection, schema_name=cfg["schema_name"], operator_user=cfg["operator_user"])
        apply_transaction_context(connection, context, assert_runtime_role=False)
        with Session(bind=connection) as session, session.begin():
            summary = seed_templates(
                session, templates, overwrite=False, core_config_dir=find_tapdb_core_config_dir(),
                domain_code=cfg["domain_code"], owner_repo_name=cfg["owner_repo_name"],
                domain_registry_path=Path(cfg["domain_registry_path"]),
                prefix_registry_path=Path(cfg["prefix_ownership_registry_path"]),
                issuance_profile=issuance, governance_authorization=cfg.get("governance_authorization"),
            )
    return {**result, "status": "applied", "inserted": summary.inserted, "skipped": summary.skipped}


def adopt_writer_results(
    *, config_path: Path, attribution_path: Path, cluster: str, profile: str, region: str, apply: bool,
) -> dict[str, Any]:
    """Carry forward processed writer results before traffic resumes, in one operator transaction."""
    from daylily_tapdb.models.outbox import inbox_message
    from daylily_tapdb.runtime_principal import operator_connection
    from daylily_tapdb.security_context import (
        Attribution, TapdbTransactionContext, apply_transaction_context, assert_operator_role,
    )
    from sqlalchemy import select, text
    from sqlalchemy.orm import Session

    if not config_path.is_absolute() or not attribution_path.is_absolute():
        raise ValueError("Operator config and attribution require absolute paths")
    cfg = _marvain_operator_config(config_path=config_path, cluster=cluster, profile=profile, region=region)
    attribution = Attribution(**json.loads(attribution_path.read_text(encoding="utf-8")))
    context = TapdbTransactionContext(
        config_identity=cfg["config_path"], schema_name=cfg["schema_name"], domain_code=cfg["domain_code"],
        owner_repo_name=cfg["owner_repo_name"], tenant_id=cfg["tenant_id"] or None,
        allow_global_rows=cfg["allow_global_claims"], additional_tenant_ids=tuple(cfg["additional_tenant_ids"]),
        actor=attribution.service_identity, attribution=attribution,
    )
    selected = select(inbox_message).where(
        inbox_message.domain_code == cfg["domain_code"],
        inbox_message.issuer_app_code == cfg["owner_repo_name"],
        inbox_message.source_domain_code == cfg["domain_code"],
        inbox_message.source_issuer_app_code == cfg["owner_repo_name"],
        inbox_message.source_destination == "tapdb_writer",
        inbox_message.status == "processed",
    )
    changed = present = 0
    with operator_connection(cfg, isolation_level="REPEATABLE READ", read_only=not apply) as connection:
        assert_operator_role(connection, schema_name=cfg["schema_name"], operator_user=cfg["operator_user"])
        apply_transaction_context(connection, context, assert_runtime_role=False)
        # 4.0 committed the operational projection and receipt together. Reuse
        # that exact agent/key pair, never a target inferred from a payload.
        projections = {
            (str(row.agent_id), str(row.idempotency_key)): row.tapdb_euid
            for row in connection.execute(text("""
                SELECT agent_id, idempotency_key, tapdb_euid FROM public.semantic_sync_status
                WHERE status = 'written' AND tapdb_euid IS NOT NULL
            """))
        }
        with Session(bind=connection) as session, session.begin():
            for message in session.scalars(selected):
                key = str(message.message_machine_uuid)
                agent = message.payload["agent_id"]
                result = projections.get((agent, key))
                if message.payload["idempotency_key"] != key or not result:
                    raise ValueError(f"Cannot adopt writer receipt {key} without its exact written projection")
                metadata = message.json_addl or {}
                if "marvain_written_id" in metadata:
                    if metadata["marvain_written_id"] != result:
                        raise ValueError(f"Conflicting existing result on writer receipt {key}")
                    present += 1
                    continue
                if apply:
                    message.json_addl = {**metadata, "marvain_written_id": result}
                changed += 1
    return {
        "status": "applied" if apply else "planned", "cluster": cluster,
        "operation_id": attribution.operation_id, "already_adopted": present,
        "adopted" if apply else "to_adopt": changed,
    }


def initialize_aurora_schema(*, config_path: Path) -> None:
    """TapDB owns schema, fresh baseline, issuer and runtime grants in one operation."""
    from daylily_tapdb.cli.context import request_config_path
    from daylily_tapdb.cli.db import db_schema_apply

    with request_config_path(config_path):
        db_schema_apply(reinitialize=False, claim_template_prefix=False)


def seed_aurora_templates(*, config_path: Path, template_dir: Path, overwrite: bool, dry_run: bool = False) -> None:
    """Seeding needs the operator. TapDB owns template validation, issuance and grants."""
    from daylily_tapdb.cli.context import request_config_path
    from daylily_tapdb.cli.db import seed_templates

    with request_config_path(config_path):
        seed_templates(config_path=template_dir, skip_existing=not overwrite, dry_run=dry_run)


def tapdb_ui_port() -> int:
    from daylily_tapdb.cli import DEFAULT_UI_PORT

    return DEFAULT_UI_PORT


def write_hosted_tapdb_runtime_config(
    *, host_session_secret: str | None = None, dot_tenant_id: UUID | None = None,
) -> Path:
    """Write one explicit runtime target. Only Hub embeds the host-authenticated GUI."""
    names = (
        "MARVAIN_TAPDB_TEMPLATE_ROOT",
        "MARVAIN_TAPDB_CONFIG_PATH", "TAPDB_DB_HOST", "TAPDB_DB_PORT", "TAPDB_DB_NAME",
        "TAPDB_DB_SECRET_ARN", "TAPDB_DB_USERNAME", "TAPDB_CLUSTER_IDENTIFIER", "AWS_REGION",
        "MERIDIAN_DOMAIN_CODE", "TAPDB_OWNER_REPO", "TAPDB_SSLROOTCERT",
    )
    values = {name: os.environ.get(name, "").strip() for name in names}
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise RuntimeError(f"TapDB hosted runtime requires: {', '.join(missing)}")
    database = values["TAPDB_DB_NAME"]
    config = {
        "meta": {
            "config_version": 4,
            "client_id": "marvain",
            "database_name": database,
            "issuance_profile": MARVAIN_TAPDB_ISSUANCE_PROFILE,
            "owner_repo_name": values["TAPDB_OWNER_REPO"],
            "domain_registry_path": str(MARVAIN_TAPDB_DOMAIN_REGISTRY),
            "prefix_ownership_registry_path": str(MARVAIN_TAPDB_PREFIX_REGISTRY),
        },
        "safety": {"safety_tier": "production", "destructive_operations": "blocked"},
        "target": {
            "engine_type": "aurora",
            "host": values["TAPDB_DB_HOST"],
            "port": values["TAPDB_DB_PORT"],
            "ui_port": str(tapdb_ui_port()),
            "database": database,
            "schema_name": "public",
            "allow_global_claims": True,
            "additional_tenant_ids": [str(dot_tenant_id)] if dot_tenant_id is not None else [],
            "user": values["TAPDB_DB_USERNAME"],
            "region": values["AWS_REGION"],
            "iam_auth": "false",
            "secret_arn": values["TAPDB_DB_SECRET_ARN"],
            "cluster_identifier": values["TAPDB_CLUSTER_IDENTIFIER"],
            "ssl": "verify-full",
            "sslrootcert": values["TAPDB_SSLROOTCERT"],
            "domain_code": values["MERIDIAN_DOMAIN_CODE"],
        },
    }
    if host_session_secret is not None:
        config["admin"] = {
            "security": {"production_like": True},
            "session": {
                "secret": hmac.digest(host_session_secret.encode(), b"marvain:tapdb:admin:v1", "sha256").hex(),
            },
        }
    path = Path(values["MARVAIN_TAPDB_CONFIG_PATH"])
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump(config, output)
    return path


def mount_tapdb_api(app: Any, *, auth_dependency: Callable[..., Any], host_session_secret: str) -> None:
    """Install authenticated DAG routes on the headless API, independent of the GUI."""
    from daylily_tapdb.web import DagV2Limits, mount_tapdb_dag_surfaces

    source = os.environ["MARVAIN_TAPDB_CONFIG_SOURCE"]
    if source == "hosted":
        path = write_hosted_tapdb_runtime_config(host_session_secret=host_session_secret)
    elif source == "file":
        path = Path(os.environ["MARVAIN_TAPDB_CONFIG_PATH"])
    else:
        raise RuntimeError("MARVAIN_TAPDB_CONFIG_SOURCE must be hosted or file")
    result = mount_tapdb_dag_surfaces(
        app, config_path=str(path), service_id="marvain", display_name="TapDB",
        auth_dependency=auth_dependency,
        limits=DagV2Limits(max_depth=8, max_nodes=1_000, max_search_page_size=100),
    )
    if not result.mounted:
        raise RuntimeError(f"TapDB DAG v2 mount failed: {result.diagnostic}")


class DaylilyTapdbSemanticStore:
    """Production TapDB repository boundary using established TapDB/Bloom patterns."""

    def __init__(self, *, config_path: Path, service: str, operation_id: str) -> None:
        from daylily_tapdb.cli.db_config import get_db_config
        from daylily_tapdb.connection import TAPDBConnection
        from daylily_tapdb.factory.instance import InstanceFactory
        from daylily_tapdb.security_context import Attribution, configured_graph_tenant_scope
        from daylily_tapdb.templates.manager import TemplateManager

        cfg = get_db_config(config_path=config_path)
        self.domain_code = cfg["domain_code"]
        self.owner_repo_name = cfg["owner_repo_name"]
        self.graph_scope = configured_graph_tenant_scope(cfg)
        self.connection = TAPDBConnection(
            db_hostname=f"{cfg['host']}:{cfg['port']}",
            db_hostaddr=cfg.get("hostaddr"),
            db_user=cfg["user"],
            db_name=cfg["database"],
            db_pass=cfg["password"],
            engine_type=cfg["engine_type"],
            region=cfg["region"],
            iam_auth=cfg["iam_auth"].lower() == "true",
            secret_arn=cfg["secret_arn"] or None,
            aws_profile=cfg["aws_profile"] or None,
            sslrootcert=cfg["sslrootcert"],
            server_port=int(cfg["server_port"]) if "server_port" in cfg else None,
            domain_code=self.domain_code,
            owner_repo_name=self.owner_repo_name,
            schema_name=cfg["schema_name"],
            tenant_id=cfg["tenant_id"] or None,
            additional_tenant_ids=tuple(cfg["additional_tenant_ids"]),
            allow_global_rows=cfg["allow_global_claims"],
            config_identity=cfg["config_path"],
            issuance_profile=cfg["issuance_profile"],
            connection_role="runtime",
            app_username=service,
            attribution=Attribution(
                actor_kind="service", actor_issuer=self.owner_repo_name, actor_subject=service,
                service_identity=service, request_id=str(uuid4()), operation_id=operation_id,
            ),
        )
        self.template_manager = TemplateManager(config_path=MARVAIN_TAPDB_TEMPLATE_DIR)
        self.factory = InstanceFactory(self.template_manager, domain_code=self.domain_code)

    @staticmethod
    def _template_code(obj: Any) -> str:
        return (
            "/".join(
                str(getattr(obj, field_name, "") or "").strip("/")
                for field_name in ("category", "type", "subtype", "version")
            )
            + "/"
        )

    @classmethod
    def _semantic_object_from_instance(cls, instance: Any, *, lineage: Any = None) -> SemanticObject:
        json_addl = getattr(instance, "json_addl", None) or {}
        properties = json_addl.get("properties") if isinstance(json_addl, dict) else {}
        if not isinstance(properties, dict):
            properties = {}
        template_code = cls._template_code(instance)
        lifecycle = instance.bstatus
        if template_code in _HISTORICAL_MVN or template_code == _HISTORICAL_XRF:
            if (instance.domain_code, instance.issuer_app_code) != (MARVAIN_TAPDB_DOMAIN_CODE, MARVAIN_TAPDB_OWNER_REPO):
                raise ValueError("Historical object is outside Marvain's issuer scope")
            if template_code == _HISTORICAL_XRF:
                # Old targets carry their own assertion properties. Do not
                # reinterpret them as a current claim, or resolve copied IDs.
                if (lineage is None or lineage.is_deleted or lineage.child_instance_uid != instance.uid
                        or lineage.relationship_type not in {"has_external_reference", "HAS_PROCESSING_EXECUTION"}):
                    raise ValueError("Historical references require their original active lineage")
                identifier = properties.get("external_identifier")
                if not isinstance(identifier, dict) or not all(
                    isinstance(identifier.get(k), str) and identifier[k].strip() for k in ("system", "target_euid")
                ):
                    raise ValueError("Historical reference is missing its persisted issuer or target")
                template_code = EXTERNAL_REFERENCE_TEMPLATE
            else:
                template_code = _HISTORICAL_MVN[template_code]
        elif (template_code == EXTERNAL_REFERENCE_TEMPLATE and properties.get("namespace") == "marvain"
                and properties.get("kind") == "external-identifier"):
            # Issuers can be URLs. Preserve the exact issuer and opaque subject
            # without putting a URL into TapDB's lowercase namespace token.
            system, target = json.loads(properties["value"])
            properties = {"external_identifier": {
                "system": system, "target_euid": target, "href": properties["canonical_uri"],
            }}
            if lineage is not None:
                assertion = lineage.json_addl["properties"]
                if assertion["assertion_authority"] != MARVAIN_TAPDB_OWNER_REPO:
                    raise ValueError("Marvain reference has an unexpected assertion authority")
                provenance = json.loads(assertion["assertion_provenance"])
                lifecycle = provenance["lifecycle_state"]
                properties.update(provenance["metadata"])
        return SemanticObject(
            semantic_id=str(getattr(instance, "euid", "")),
            template_code=template_code,
            name=str(getattr(instance, "name", "")),
            properties=dict(properties),
            lifecycle_state=str(lifecycle),
        )

    @staticmethod
    def _external_target(system: str, target: str, href: str | None = None) -> Any:
        from daylily_tapdb.external_references import ExternalIdentifierTarget

        if not all(isinstance(token, str) and token and token == token.strip() for token in (system, target)):
            raise ValueError("External references require an exact issuer and identifier")
        return ExternalIdentifierTarget(
            namespace="marvain", kind="external-identifier",
            value=json.dumps([system, target], ensure_ascii=False, separators=(",", ":")),
            scope="public_global", canonical_uri=href,
        )

    def attach_external_reference(
        self, session: Any, source: Any, *, properties: dict[str, Any], lifecycle_state: str, relationship_type: str,
    ) -> Any:
        """Claim a typed identifier and assert its source-specific facts on the native lineage."""
        from daylily_tapdb.external_references import ExternalLinkSpec, ExternalReferenceService

        identifier = properties["external_identifier"]
        metadata = {k: v for k, v in properties.items() if k not in {"root_euid", "external_identifier", "href"}}
        spec = ExternalLinkSpec(
            target=self._external_target(identifier["system"], identifier["target_euid"], identifier.get("href")),
            relationship_type=relationship_type,
            assertion_authority=self.owner_repo_name,
            asserted_at=datetime.now(timezone.utc),
            assertion_provenance=json.dumps(
                {"lifecycle_state": lifecycle_state, "metadata": metadata}, sort_keys=True, separators=(",", ":"),
            ),
        )
        return ExternalReferenceService(session).attach(
            source, spec, expected_source_revision=source.record_revision,
        )

    @classmethod
    def from_environment(
        cls, *, service: str = "marvain.hub", operation_id: str | None = None,
    ) -> "DaylilyTapdbSemanticStore":
        return cls(
            config_path=Path(os.environ["MARVAIN_TAPDB_CONFIG_PATH"]),
            service=service,
            operation_id=str(uuid4()) if operation_id is None else operation_id,
        )

    def ensure_schema(self) -> bool:
        raise RuntimeError("TapDB schema initialization must be performed by TapDB public CLI/API before Marvain use")

    def ensure_identity_prefixes(self, *, template_categories: set[str]) -> int:
        for item in template_categories:
            self._validate_prefix(item)
        raise RuntimeError("TapDB identity prefix initialization must be performed by TapDB public CLI/API")

    @staticmethod
    def _validate_prefix(value: str) -> str:
        normalized = str(value).strip().upper()
        if not _MERIDIAN_PREFIX_RE.fullmatch(normalized):
            raise ValueError(f"TapDB instance prefix is not Meridian-safe: {value!r}")
        return normalized

    def create_object(
        self,
        *,
        template_code: str,
        name: str,
        properties: dict[str, Any],
        lifecycle_state: str,
    ) -> SemanticObject:
        with self.connection.session_scope(commit=True) as session:
            instance = self.factory.create_instance(
                session,
                template_code=require_current_template(template_code),
                name=name,
                properties={**properties, "lifecycle_state": lifecycle_state},
                create_children=False,
            )
            instance.bstatus = lifecycle_state
            session.flush()
            return SemanticObject(
                semantic_id=str(instance.euid),
                template_code=self._template_code(instance),
                name=str(instance.name),
                properties=dict((instance.json_addl or {}).get("properties") or {}),
                lifecycle_state=str(instance.bstatus),
            )

    def create_graph_in_session(
        self, session: Any, *, objects: tuple[GraphObjectWrite, ...], links: tuple[GraphLinkWrite, ...],
    ) -> dict[str, SemanticObject]:
        """Write a semantic graph in the caller's TapDB transaction.

        Keys are operation-local symbols, never canonical identifiers. The
        caller owns commit and, when retried, idempotency. Existing endpoints
        are resolved through TapDB's object lookup service.
        """
        from daylily_tapdb.services.object_lookup import find_object_by_euid

        keys = [item.key for item in objects]
        if not keys or any(not key.strip() for key in keys) or len(set(keys)) != len(keys):
            raise ValueError("graph requires unique nonempty object keys")
        instances: dict[str, Any] = {}
        references: dict[str, GraphObjectWrite] = {}
        for item in objects:
            if item.template_code == EXTERNAL_REFERENCE_TEMPLATE:
                references[item.key] = item
                continue
            instance = self.factory.create_instance(
                session, template_code=require_current_template(item.template_code), name=item.name,
                properties={**item.properties, "lifecycle_state": item.lifecycle_state}, create_children=False,
            )
            instance.bstatus = item.lifecycle_state
            instances[item.key] = instance
        session.flush()

        def resolve(ref: GraphObjectRef) -> Any:
            if ref.key is not None:
                if ref.key not in instances:
                    raise KeyError(f"unknown graph object key: {ref.key}")
                return instances[ref.key]
            obj, record_type = find_object_by_euid(session, ref.semantic_id)
            if obj is None or record_type != "instance":
                raise KeyError(f"unknown TapDB instance: {ref.semantic_id}")
            return obj

        written_references: dict[str, SemanticObject] = {}
        for link in links:
            if not link.relationship_type.strip():
                raise ValueError("graph relationship_type is required")
            if link.child.key in references:
                reference = references[link.child.key]
                result = self.attach_external_reference(
                    session, resolve(link.parent), properties=reference.properties,
                    lifecycle_state=reference.lifecycle_state, relationship_type=link.relationship_type,
                )
                written_references[reference.key] = self._semantic_object_from_instance(
                    result.reference, lineage=result.lineage,
                )
                continue
            self.factory.link_instances(session, resolve(link.parent), resolve(link.child),
                                        relationship_type=link.relationship_type)
        if references.keys() != written_references.keys():
            raise ValueError("External references require an explicit source and relationship")
        session.flush()
        return {key: self._semantic_object_from_instance(instance) for key, instance in instances.items()} | written_references

    def create_graph(
        self, *, objects: tuple[GraphObjectWrite, ...], links: tuple[GraphLinkWrite, ...],
    ) -> dict[str, SemanticObject]:
        """Commit one graph atomically; callers handle retry idempotency."""
        with self.connection.session_scope(commit=True) as session:
            return self.create_graph_in_session(session, objects=objects, links=links)

    def commit_inbox_graph(
        self,
        *,
        tenant_id: UUID,
        command_id: UUID,
        command_fingerprint: str,
        build: Callable[[SemanticReadView], tuple[GraphObjectWrite, tuple[GraphLinkWrite, ...]]],
    ) -> SemanticObject:
        """Authorize and commit one command graph, returning its durable primary result."""
        from daylily_tapdb.outbox.inbox import (
            get_inbox_message_by_machine_uuid,
            mark_inbox_processed,
            mark_inbox_processing,
            receive_message,
        )

        payload = {"command_fingerprint": command_fingerprint}
        with self.connection.session_scope(commit=True) as session:
            primary, links = build(self._read_view_for_session(session))
            receipt = receive_message(
                session,
                message_machine_uuid=command_id,
                payload=payload,
                tenant_id=tenant_id,
                domain_code=self.domain_code,
                issuer_app_code=self.owner_repo_name,
                source_domain_code=self.domain_code,
                source_issuer_app_code=self.owner_repo_name,
                source_destination="marvain_dot_mcp",
            )
            receipt_id = str(receipt.receipt_machine_uuid)
            name = f"{INBOX_RECEIPT_REFERENCE_SYSTEM}:{receipt_id}"
            if receipt.status == "processed":
                existing = get_inbox_message_by_machine_uuid(session, command_id)
                if existing is None:
                    raise RuntimeError("TapDB inbox receipt is missing its command record")
                if existing.tenant_id != tenant_id or existing.payload != payload:
                    raise ValueError("The request key belongs to a different command")
                return self._inbox_graph_result(session, receipt_id=receipt_id)
            if receipt.status != "received":
                raise RuntimeError(f"TapDB inbox command has non-retryable status: {receipt.status}")

            # This command namespace commits receipt, graph and processed state together.
            mark_inbox_processing(session, command_id)
            reference = GraphObjectWrite(
                key="inbox_receipt", template_code=EXTERNAL_REFERENCE_TEMPLATE, name=name,
                properties={"root_euid": receipt_id, "external_identifier": {
                    "system": INBOX_RECEIPT_REFERENCE_SYSTEM, "target_euid": receipt_id, "href": None,
                    "base_url": None, "graph_data_path": None, "object_detail_path_template": None,
                    "auth_mode": "none",
                }}, lifecycle_state="recorded",
            )
            reference_link = GraphLinkWrite(GraphObjectRef(key=primary.key), GraphObjectRef(key=reference.key),
                                            "has_external_reference")
            result = self.create_graph_in_session(session, objects=(primary, reference), links=(*links, reference_link))
            mark_inbox_processed(session, command_id)
            return result[primary.key]

    def _inbox_graph_result(self, session: Any, *, receipt_id: str) -> SemanticObject:
        """Resolve the result of a processed command through its exact receipt reference."""
        from daylily_tapdb.external_references import ExternalReferenceService
        from daylily_tapdb.models.instance import generic_instance

        current = ExternalReferenceService(session).resolve(
            self._external_target(INBOX_RECEIPT_REFERENCE_SYSTEM, receipt_id)
        )
        historical = session.query(generic_instance).filter_by(
            is_deleted=False, domain_code=self.domain_code, issuer_app_code=self.owner_repo_name,
            category="XRF", type="external_identifier", subtype="tapdb_object", version="1.0",
        ).filter(generic_instance.json_addl["properties"]["external_identifier"].contains({
            "system": INBOX_RECEIPT_REFERENCE_SYSTEM, "target_euid": receipt_id,
        })).one_or_none()
        candidates = [item for item in (current, historical) if item is not None and not item.is_deleted]
        if len(candidates) != 1:
            raise RuntimeError("Processed TapDB message requires exactly one active receipt reference")
        edge = candidates[0].child_of_lineages.filter_by(
            is_deleted=False, relationship_type="has_external_reference",
        ).one()
        return self._semantic_object_from_instance(edge.parent_instance)

    @contextmanager
    def read_view(self) -> Iterator[SemanticReadView]:
        """Read related canonical instances through TapDB in one transaction."""
        with self.connection.session_scope(commit=False) as session:
            yield self._read_view_for_session(session)

    def _read_view_for_session(self, session: Any) -> SemanticReadView:
        from daylily_tapdb.models.lineage import generic_instance_lineage
        from daylily_tapdb.services.object_lookup import find_object_by_euid
        from sqlalchemy.orm import joinedload

        store = self
        class View:
            def __init__(self) -> None:
                # A view lives only for this transaction. Recall repeatedly follows
                # the same objects and policy edges; retain that resolved graph here.
                self.instances: dict[str, Any] = {}
                self.relations: dict[tuple[str, bool], dict[str, tuple[SemanticObject, ...]]] = {}

            def _find(self, semantic_id: str) -> Any:
                if semantic_id in self.instances:
                    return self.instances[semantic_id]
                obj, record_type = find_object_by_euid(session, semantic_id)
                if obj is None or record_type != "instance":
                    raise KeyError(f"unknown TapDB instance: {semantic_id}")
                self.instances[semantic_id] = obj
                return obj

            def get_object(self, semantic_id: str) -> SemanticObject:
                return store._semantic_object_from_instance(self._find(semantic_id))

            def linked_objects(self, semantic_id: str, *, relationship_type: str,
                               incoming: bool = False) -> tuple[SemanticObject, ...]:
                key = (semantic_id, incoming)
                if key not in self.relations:
                    instance = self._find(semantic_id)
                    relation = instance.child_of_lineages if incoming else instance.parent_of_lineages
                    attr = "parent_instance" if incoming else "child_instance"
                    edges = relation.filter_by(is_deleted=False).options(
                        joinedload(getattr(generic_instance_lineage, attr)))
                    grouped: dict[str, list[SemanticObject]] = {}
                    for edge in edges:
                        related = getattr(edge, attr)
                        if related is None or related.is_deleted:
                            continue
                        self.instances[str(related.euid)] = related
                        grouped.setdefault(edge.relationship_type, []).append(
                            store._semantic_object_from_instance(related, lineage=edge))
                    self.relations[key] = {kind: tuple(items) for kind, items in grouped.items()}
                return self.relations[key].get(relationship_type, ())

            def operational_session_status(self, *, session_id: str, agent_id: str, space_id: str) -> str | None:
                from sqlalchemy import text

                from agent_hub.operational_db import operational_session

                with operational_session() as operational:
                    # The Marvain-owned runtime row is authoritative for live session state.
                    return operational.execute(text("""
                        SELECT status FROM sessions
                        WHERE session_id = CAST(:session_id AS uuid)
                          AND agent_id = CAST(:agent_id AS uuid)
                          AND space_id = CAST(:space_id AS uuid)
                    """), {"session_id": session_id, "agent_id": agent_id, "space_id": space_id}).scalar_one_or_none()

        return View()

    def link_objects(
        self,
        *,
        parent_semantic_id: str,
        child_semantic_id: str,
        relationship_type: str,
    ) -> SemanticEdge:
        from daylily_tapdb.services.object_lookup import find_object_by_euid

        with self.connection.session_scope(commit=True) as session:
            parent, parent_type = find_object_by_euid(session, parent_semantic_id)
            child, child_type = find_object_by_euid(session, child_semantic_id)
            if parent is None or parent_type != "instance":
                raise KeyError(f"unknown TapDB parent instance: {parent_semantic_id}")
            if child is None or child_type != "instance":
                raise KeyError(f"unknown TapDB child instance: {child_semantic_id}")
            lineage = self.factory.link_instances(session, parent, child, relationship_type=relationship_type)
        return SemanticEdge(
            edge_id=str(lineage.euid),
            parent_semantic_id=parent_semantic_id,
            child_semantic_id=child_semantic_id,
            relationship_type=relationship_type,
        )

    def get_object(self, semantic_id: str) -> SemanticObject | None:
        """Look up a TapDB instance EUID through TapDB's reusable object lookup service."""

        from daylily_tapdb.services.object_lookup import find_object_by_euid

        with self.connection.session_scope(commit=False) as session:
            obj, record_type = find_object_by_euid(session, semantic_id)
            if obj is None:
                return None
            if record_type != "instance":
                raise TypeError(f"TapDB EUID {semantic_id!r} is a {record_type}, not an instance")
            return self._semantic_object_from_instance(obj)

    def query_objects(
        self,
        *,
        template_code: str | None = None,
        category: str | None = None,
        type_name: str | None = None,
        subtype: str | None = None,
        version: str | None = None,
        name_like: str | None = None,
        euid_like: str | None = None,
        limit: int = 50,
    ) -> list[SemanticObject]:
        """Query TapDB instances using the same SQLAlchemy ORM pattern Bloom uses."""

        from daylily_tapdb.models.instance import generic_instance
        from sqlalchemy import or_, tuple_

        filters: dict[str, str] = {}
        if template_code:
            parts = [part for part in str(template_code).strip("/").split("/") if part]
            if len(parts) != 4:
                raise ValueError("template_code must have category/type/subtype/version")
            filters.update(dict(zip(("category", "type", "subtype", "version"), parts, strict=True)))
        for key, value in (
            ("category", category),
            ("type", type_name),
            ("subtype", subtype),
            ("version", version),
        ):
            if value is not None:
                filters[key] = str(value).strip()

        max_rows = max(1, min(int(limit), 200))
        with self.connection.session_scope(commit=False) as session:
            query = session.query(generic_instance).filter(
                generic_instance.is_deleted.is_(False),
                generic_instance.domain_code == self.domain_code,
            )
            category_filter = filters.pop("category", None)
            if category_filter == "marvain":
                coordinates = tuple_(generic_instance.type, generic_instance.subtype, generic_instance.version)
                historical = [tuple(code.strip("/").split("/")[1:]) for code in _HISTORICAL_MVN]
                query = query.filter(or_(
                    generic_instance.category == category_filter,
                    (generic_instance.category == "MVN") & coordinates.in_(historical),
                ))
            elif category_filter is not None:
                query = query.filter(generic_instance.category == category_filter)
            for field_name, value in filters.items():
                query = query.filter(getattr(generic_instance, field_name) == value)
            if name_like:
                query = query.filter(generic_instance.name.ilike(f"%{name_like}%"))
            if euid_like:
                query = query.filter(generic_instance.euid.ilike(f"%{euid_like}%"))
            # Historical XRF assertions are readable only from their original source edge.
            query = query.filter(generic_instance.category != "XRF")
            rows = query.order_by(generic_instance.created_dt.desc()).limit(max_rows).all()
            return [self._semantic_object_from_instance(row) for row in rows]

    def graph_for(self, semantic_id: str, *, max_depth: int = 3) -> dict[str, Any]:
        from daylily_tapdb.services.graph_payloads import GraphLineageReader, build_graph_v2_payload
        from daylily_tapdb.services.object_lookup import find_object_by_euid

        with self.connection.session_scope(commit=False) as session:
            obj, record_type = find_object_by_euid(session, semantic_id)
            if obj is None:
                raise KeyError(f"unknown TapDB EUID: {semantic_id}")
            return build_graph_v2_payload(
                obj, record_type=str(record_type), service_id="marvain", depth=max_depth, max_nodes=1_000,
                lineage_reader=GraphLineageReader(session), tenant_scope=self.graph_scope,
            )
