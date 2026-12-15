"""Append-only, recipient-authored corrections to cited claims in private briefs."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from agent_hub.semantic_tapdb import EXTERNAL_REFERENCE_TEMPLATE, TEMPLATE_CODES

from .archive import edge, node
from .authority import Conflict, Denied, identity

if TYPE_CHECKING:
    from .service import Research


class Correction(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    operation_id: UUID
    claim_number: int = Field(ge=1, strict=True)
    correction: str = Field(min_length=1)


def _key(brief_id: str, operation_id: str) -> str:
    return f"research/corrections/{brief_id}/{operation_id}.json"


def current_corrections(work: Research, brief_semantic_id: str) -> list[dict]:
    """Read only after Research.open has authorized the original and all considered evidence."""
    entries = []
    with work.store.read_view() as view:
        annotations = view.linked_objects(brief_semantic_id, relationship_type="ANNOTATES", incoming=True)
        if not annotations:
            return []
        brief = view.get_object(brief_semantic_id)
        claims = {item.semantic_id: item for item in view.linked_objects(brief_semantic_id, relationship_type="ASSERTS")}
        for item in annotations:
            owners = view.linked_objects(item.semantic_id, relationship_type="RESEARCH_FOR")
            authors = view.linked_objects(item.semantic_id, relationship_type="AUTHENTICATED_BY")
            targets = view.linked_objects(item.semantic_id, relationship_type="CORRECTS")
            if (
                item.template_code != TEMPLATE_CODES["research_claim"]
                or item.properties.get("attribution") != "recipient_correction"
                or [o.semantic_id for o in owners] != [work.principal]
                or [a.semantic_id for a in authors] != [work.principal]
                or len(targets) != 1 or targets[0].semantic_id not in claims
            ):
                raise Denied()
            archives = [
                ref.properties["external_identifier"]
                for ref in view.linked_objects(item.semantic_id, relationship_type="has_external_reference")
                if ref.template_code == EXTERNAL_REFERENCE_TEMPLATE
                and ref.properties["external_identifier"]["system"] == "aws.s3.version"
            ]
            if len(archives) != 1:
                raise Denied()
            bucket, key, version = json.loads(archives[0]["target_euid"])
            operation = item.properties["operation_id"]
            if bucket != work.bucket or key != _key(brief.properties["brief_id"], operation):
                raise Denied()
            entries.append((key, version, {
                "operation_id": operation,
                "claim_number": targets[0].properties["statement_index"] + 1,
                "recorded_at": item.properties["recorded_at"],
                "attribution": "recipient_correction",
            }))
    results = [{**fields, "correction": work.read(key, version)["correction"]} for key, version, fields in entries]
    return sorted(results, key=lambda entry: (entry["recorded_at"], entry["operation_id"]))


def correct(work: Research, brief_id: str, command: Correction) -> dict:
    """Serialize edits to one private brief. TapDB's inbox owns the durable command receipt."""
    operation = str(command.operation_id)
    tx = work.db.begin()
    try:
        rows = work.db.query(
            """SELECT semantic_id FROM research_results
               WHERE agent_id=CAST(:agent AS uuid) AND principal=:principal
                 AND brief_id=CAST(:brief AS uuid) AND semantic_id IS NOT NULL FOR UPDATE""",
            work._params(brief_id), transaction_id=tx,
        )
        if not rows:
            raise Denied()
        original = work.open(brief_id)
        previous = next((x for x in original["corrections"] if x["operation_id"] == operation), None)
        if previous:
            if previous["claim_number"] != command.claim_number or previous["correction"] != command.correction:
                raise Conflict()
            recorded = previous["recorded_at"]
        else:
            brief = rows[0]["semantic_id"]
            with work.store.read_view() as view:
                matches = [
                    item for item in view.linked_objects(brief, relationship_type="ASSERTS")
                    if item.template_code == TEMPLATE_CODES["research_claim"]
                    and item.properties["statement_index"] == command.claim_number - 1
                ]
                if len(matches) != 1 or not view.linked_objects(matches[0].semantic_id, relationship_type="CITES"):
                    raise Denied()
                target = matches[0].semantic_id
            key = _key(brief_id, operation)
            version = work.write(key, {"correction": command.correction})
            recorded = datetime.now(UTC).isoformat()
            work.commit(
                identity(work.agent_id, "brief_correction", work.principal, brief_id, operation),
                node("correction", "claim", {
                    "kind": "correction", "attribution": "recipient_correction",
                    "operation_id": operation, "recorded_at": recorded,
                }),
                (
                    edge("correction", "ANNOTATES", persisted=brief),
                    edge("correction", "CORRECTS", persisted=target),
                    edge("correction", "AUTHENTICATED_BY", persisted=work.principal),
                    edge("correction", "has_external_reference", key="archive"),
                ),
                (work.version_ref(key, version),),
            )
        work.db.commit(tx)
    except Exception:
        work.db.rollback(tx)
        raise
    return {
        "brief_id": brief_id, "operation_id": operation, "claim_number": command.claim_number,
        "attribution": "recipient_correction", "recorded_at": recorded,
    }
