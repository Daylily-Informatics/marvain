"""One explicitly selected, human-authorized Marvain session as private research evidence."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Callable
from urllib.parse import urlsplit

from agent_hub.integrations.store import get_integration_account
from agent_hub.research_sources import SourceItem
from agent_hub.research_sources.core import encode
from agent_hub.semantic_lifecycle import MarvainSemanticLifecycle, SemanticRecallRecord

from .authority import Denied, Grant, require_collect

if TYPE_CHECKING:
    from .service import Research


def _require_private_scope(work: Research, grant: Grant) -> str:
    if (
        grant.provider != "marvain" or set(grant.scope) != {"session_id"}
        or str(grant.agent_id) != work.agent_id or grant.principal_euid != work.principal
        or grant.export_version is not None or not grant.archive
        or grant.audiences != ["private"] or grant.channels != ["inbox"] or grant.full_channels
    ):
        raise Denied()
    return grant.scope["session_id"]


def authorized_records(
    work: Research, grant: Grant, scene_for_session: Callable[..., tuple[str, str]],
) -> tuple[SemanticRecallRecord, ...]:
    """Only current, exportable records for this principal, never a delegate's or another session's."""
    session_id = _require_private_scope(work, grant)
    scene, session = scene_for_session(session_id=session_id, agent_id=work.agent_id)
    with work.store.read_view() as view:
        owners = view.linked_objects(scene, relationship_type="OWNER_PRINCIPAL")
        if [owner.semantic_id for owner in owners] != [work.principal]:
            raise Denied()
    now = datetime.now(UTC)
    return MarvainSemanticLifecycle(work.store).prepare_scoped_export(
        scene_semantic_id=scene, session_semantic_id=session,
        authenticated_principal_id=work.principal, access_at=now, as_of=now, historical=False,
    ).records


def _item(record: SemanticRecallRecord, uri: str) -> SourceItem:
    # Preserve provenance while keeping raw frame pointers, account metadata
    # and participant identifiers out of search and the synthesis prompt.
    memory = record.memory.properties
    detail = record.episode.properties.get("detail", {})
    types = {event.properties["event_type"] for event in record.evidence}
    content = memory["content"]
    attribution = "Derived memory"
    if types == {"visual.observation"} and detail.get("description") == content:
        attribution = "Analyzed frame"
    elif types == {"transcript_chunk"} and detail.get("text") == content:
        if detail.get("role") == "assistant":
            attribution = "Assistant response"
        elif detail.get("role") == "user":
            attribution = {
                "text": "Typed participant statement", "voice": "Unverified speaker statement",
            }.get(detail.get("input_modality"), "Participant statement")
    statement = {"attribution": attribution, "content": content, "tier": memory["tier"]}
    return SourceItem(
        source_id=record.memory.semantic_id,
        revision=memory["recorded_at"],
        title=f"Marvain session · {attribution}",
        text=content,
        content=encode(statement),
        media_type="application/json",
        uri=uri,
        observed_at=record.episode.properties["occurred_at"],
    )


def import_session(work: Research, source_id: str, *, check_identity: Callable[[str], None]) -> dict:
    """The caller supplies the authenticated admin's existing private export challenge."""
    grant = require_collect(work.db, work.agent_id, work.principal, source_id)
    session_id = _require_private_scope(work, grant)
    account = get_integration_account(work.db, integration_account_id=str(grant.account_id))
    if not account or account.agent_id != work.agent_id or account.status != "active":
        raise Denied()
    base = account.config.get("public_base_url")
    if not isinstance(base, str):
        raise Denied()
    parsed = urlsplit(base)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.query or parsed.fragment:
        raise Denied()
    uri = f"{base.rstrip('/')}/sessions#session={session_id}"
    check_identity(session_id)
    records = authorized_records(work, grant, work.scene_for_session)
    if records:
        if require_collect(work.db, work.agent_id, work.principal, source_id) != grant:
            raise Denied()
        grant_id = work.grant_record(grant)
        for record in records:
            work.save_item(grant, grant_id, _item(record, uri), memory_id=record.memory.semantic_id)
    return {"source_id": source_id, "session_id": session_id, "returned": len(records), "at_end": True}
