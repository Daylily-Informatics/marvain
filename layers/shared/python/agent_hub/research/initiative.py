"""A human can authorize one private follow-up topic. No scheduler or provider send path."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from .archive import edge, json_value, node
from .authority import Conflict, Denied, eligible, identity
from .reasoning import terms
from .service import Question, select_sources


class Instruction(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    operation_id: UUID
    question: str = Field(min_length=1, max_length=2000)
    source_ids: list[UUID] = Field(min_length=2)
    expires_at: AwareDatetime
    mode: Literal["excerpts", "synthesis"]


def current(work, operation=None):
    rows = work.db.query(
        """SELECT semantic_id,operation_id::text AS operation_id,archive_version,request_key::text AS request_key,
                  selected::text AS selected,expires_at::text AS expires_at,stopped_at::text AS stopped_at
           FROM research_topics WHERE agent_id=CAST(:agent AS uuid) AND principal=:principal
             AND ((CAST(:operation AS uuid) IS NULL AND stopped_at IS NULL)
                  OR operation_id=CAST(:operation AS uuid))""",
        {"agent": work.agent_id, "principal": work.principal, "operation": operation})
    return rows[0] if rows else None


def status(work):
    row = current(work)
    if not row or row["stopped_at"]:
        return {"state": "off"}
    state = "active"
    if datetime.fromisoformat(row["expires_at"]) <= datetime.now(UTC):
        state = "expired"
    else:
        available = eligible(work.db, work.agent_id, work.principal, "private")
        if any(k not in available or available[k].status != "active" for k in json_value(row["selected"])):
            state = "unavailable"
    return {"state": state, "operation_id": row["operation_id"], "expires_at": row["expires_at"]}


def _key(work, operation):
    return f"research/topics/{identity(work.agent_id, work.principal, operation)}.json"


def authorize(work, command: Instruction):
    operation = str(command.operation_id)
    data = command.model_dump(mode="json")
    request_key = identity(work.agent_id, "topic", work.principal, data)
    original = current(work)
    previous = current(work, operation)
    if previous:
        if previous["request_key"] != request_key or previous["stopped_at"]:
            raise Conflict()
        return status(work)
    if (command.expires_at <= datetime.now(UTC) or len(set(command.source_ids)) < 2
            or not terms(command.question)):
        raise Conflict()
    query = Question(**command.model_dump(exclude={"expires_at"}), audience="private", save=True)
    selected = select_sources(eligible(work.db, work.agent_id, work.principal, "private"), query)
    if any(g.status != "active" for g in selected.values()):
        raise Denied()
    if original and not original["stopped_at"] and datetime.fromisoformat(original["expires_at"]) > datetime.now(UTC):
        raise Conflict()
    if original:
        stop(work, original["operation_id"])
    key = _key(work, operation)
    version = work.write(key, data)
    grants = [work.grant_record(g) for g in selected.values()]
    auth = work.commit(request_key, node("topic", "grant", {
        "purpose": "private_research_follow_up", "operation_id": operation,
        "expires_at": command.expires_at.isoformat(), "trigger": "changes", "channel": "inbox"}),
        [edge("topic", "has_external_reference", key="archive"),
         *(edge("topic", "REQUIRES", persisted=g) for g in grants)],
        [work.version_ref(key, version)])
    created = work.db.query(
        """INSERT INTO research_topics AS t
           (agent_id,principal,operation_id,request_key,archive_version,selected,semantic_id,expires_at)
           VALUES(CAST(:agent AS uuid),:principal,CAST(:operation AS uuid),CAST(:request AS uuid),
                  :version,CAST(:selected AS jsonb),:semantic,CAST(:expires AS timestamptz))
           ON CONFLICT DO NOTHING
           RETURNING operation_id::text AS operation_id""",
        {"agent": work.agent_id, "principal": work.principal, "operation": operation, "request": request_key,
         "version": version, "selected": sorted(selected), "semantic": auth, "expires": command.expires_at.isoformat()})
    if not created:
        raise Conflict()
    return {"state": "active", "operation_id": operation, "expires_at": command.expires_at.isoformat()}


def stop(work, operation):
    rows = work.db.query(
        """UPDATE research_topics SET stopped_at=coalesce(stopped_at,now())
           WHERE agent_id=CAST(:agent AS uuid) AND principal=:principal AND operation_id=CAST(:operation AS uuid)
           RETURNING stopped_at::text AS stopped_at""",
        {"agent": work.agent_id, "principal": work.principal, "operation": operation})
    if not rows:
        raise Denied()
    return {"state": "off", "stopped_at": rows[0]["stopped_at"]}


def reconsider(work, source_id, page, secret_arn):
    """Only a matching, explicitly authorized changes page may prepare a private connection."""
    if not page.get("changed_revisions"):
        return "unchanged"
    row = current(work)
    if not row or row["stopped_at"] or datetime.fromisoformat(row["expires_at"]) <= datetime.now(UTC):
        return "inactive"
    selected = json_value(row["selected"])
    allowed = eligible(work.db, work.agent_id, work.principal, "private")
    if any(k not in allowed or allowed[k].status != "active" for k in selected):
        return "unavailable"
    if source_id not in {str(allowed[k].source_id) for k in selected}:
        return "unrelated"
    data = work.read(_key(work, row["operation_id"]), row["archive_version"])
    query = Question(operation_id=identity(work.agent_id, "follow_up", row["request_key"],
                                            sorted(page["changed_revisions"])),
                     question=data["question"], source_ids=data["source_ids"],
                     audience="private", mode=data["mode"], save=True)
    result = work.answer(query, secret_arn, instruction=row["operation_id"],
                         changed=set(page["changed_revisions"]))
    return "prepared" if result.get("brief_id") else "no_connection"
