"""Build answers only from allowed source partitions. Preserve the provenance of every saved claim."""
from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from agent_hub.brief_delivery import register_brief
from agent_hub.semantic_tapdb import TEMPLATE_CODES
from agent_hub.v4_runtime import load_bindings

from .archive import Archive, edge, json_value, node
from .authority import Audience, Conflict, Denied, eligible, identity
from .corrections import current_corrections
from .reasoning import analyze, extractive, passage, render, terms


class Question(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    operation_id: UUID
    question: str = Field(min_length=1, max_length=2000)
    audience: Audience
    source_ids: list[UUID] | None = Field(default=None, min_length=1)
    mode: Literal["excerpts", "synthesis"]
    save: bool
    per_source: int = Field(default=3, ge=1, le=10)
    history: bool = True


def select_sources(grants, request):
    chosen = set(map(str, request.source_ids or []))
    selected = {key: g for key, g in grants.items() if not chosen or str(g.source_id) in chosen}
    if chosen and chosen != {str(g.source_id) for g in selected.values()}:
        raise Denied()
    if request.save and request.audience != "private":
        raise Denied()
    if not chosen:
        if request.mode == "synthesis":
            selected = {k: g for k, g in selected.items() if g.processor == "openai"}
        if request.save:
            selected = {k: g for k, g in selected.items() if "inbox" in g.channels}
        selected = {k: g for k, g in selected.items() if g.combine or len(selected) == 1}
    if not selected or any((len(selected) > 1 and not g.combine)
                           or (request.mode == "synthesis" and g.processor != "openai")
                           or (request.save and "inbox" not in g.channels) for g in selected.values()):
        raise Denied()
    return selected


def private_metadata(agent_id, principal, brief_id):
    # Only trusted, operator-bound work events can advance a deadline. Model output has no such authority.
    events = [e for e in load_bindings().get("research_work_events", []) if
              (e["agent_id"], e["principal_euid"], e["brief_id"]) == (agent_id, principal, brief_id)]
    if len(events) > 1:
        raise Denied()
    event = events[0] if events else {}
    return {name: event.get(name) for name in
            ("completed_at", "deadline_at", "previous_deadline_at", "material_change_at")}


class Research(Archive):
    def _origins(self, grant):
        from .session import authorized_records

        if not self.scene_for_session:
            raise Denied()
        return [identity(self.agent_id, grant.source_key, r.memory.semantic_id)
                for r in authorized_records(self, grant, self.scene_for_session)]

    def _evidence(self, source_key, grant, query, words):
        origins = self._origins(grant) if grant.is_session else None
        if origins == []:
            return []
        # A later tombstone closes access even when old versions were requested.
        rows = self.db.query(
            """WITH search AS (
                   SELECT to_tsquery('english',:terms) AS q
               ), ranked AS (
                   SELECT p.revision_key,p.passage_no,ts_rank_cd(p.document,search.q) AS relevance,
                          row_number() OVER (PARTITION BY p.revision_key
                           ORDER BY ts_rank_cd(p.document,search.q) DESC,p.passage_no) AS best
                   FROM research_passages p JOIN research_index member USING (source_key, revision_key)
                   CROSS JOIN search
                   WHERE p.source_key=CAST(:key AS uuid) AND p.document @@ search.q
                     AND (CAST(:origins AS jsonb) IS NULL OR member.origin_key::text IN
                          (SELECT jsonb_array_elements_text(CAST(:origins AS jsonb))))
               )
               SELECT r.revision_key::text AS revision_key,r.semantic_id,left(r.title,1400) AS title,r.uri,p.passage,
                      r.source_revision,r.observed_at::text AS observed_at
               FROM ranked JOIN research_index r USING (revision_key)
               JOIN research_passages p ON p.revision_key=r.revision_key
                    AND p.source_key=r.source_key AND p.passage_no=ranked.passage_no
               WHERE ranked.best=1 AND r.source_key=CAST(:key AS uuid) AND r.semantic_id IS NOT NULL
                 AND NOT r.withdrawn AND NOT EXISTS (
                    SELECT 1 FROM research_index newer WHERE newer.source_key=r.source_key
                      AND newer.origin_key=r.origin_key AND newer.semantic_id IS NOT NULL
                      AND (newer.observed_at,newer.recorded_at)>(r.observed_at,r.recorded_at)
                      AND (newer.withdrawn OR NOT :history))
               ORDER BY ranked.relevance DESC, r.observed_at DESC, r.revision_key LIMIT :size""",
            {"terms": " | ".join(words), "origins": origins, "key": source_key, "size": query.per_source, "history": query.history})
        result = []
        for row in rows:
            result.append({"revision_key": row["revision_key"], "semantic_id": row["semantic_id"],
                           "source_key": source_key, "provider": grant.provider, "status": grant.status,
                           "revision": row["source_revision"], "observed_at": row["observed_at"],
                           "title": row["title"], "uri": row["uri"],
                           "excerpt": passage(row["passage"], words)})
        return result

    def _find(self, brief_id):
        rows = self.db.query(
            """SELECT request_key::text AS request_key, archive_version, semantic_id, partitions::text AS partitions FROM research_results
               WHERE agent_id=CAST(:agent AS uuid) AND principal=:principal AND brief_id=CAST(:brief AS uuid)""",
            self._params(brief_id))
        return rows[0] if rows else None

    def _params(self, brief_id):
        return {"agent": self.agent_id, "principal": self.principal, "brief": brief_id}

    def _validate(self, evidence, audience="private"):
        allowed = eligible(self.db, self.agent_id, self.principal, audience)
        keys = {e["source_key"] for e in evidence}
        if not keys or not keys.issubset(allowed):
            raise Denied()
        used = [allowed[k] for k in keys]
        if len(used) > 1 and not all(g.combine for g in used):
            raise Denied()
        # Check server-owned projection metadata, never interpolate user data into a SQL query.
        versions = [e["semantic_id"] for e in evidence]
        rows = self.db.query(
            """SELECT r.semantic_id,r.source_key::text AS source_key,r.origin_key::text AS origin_key
               FROM research_index r
               WHERE r.semantic_id IN (SELECT jsonb_array_elements_text(CAST(:ids AS jsonb)))
                 AND r.source_key IN (SELECT CAST(jsonb_array_elements_text(CAST(:keys AS jsonb)) AS uuid))
                 AND NOT r.withdrawn AND NOT EXISTS (
                   SELECT 1 FROM research_index t WHERE t.origin_key=r.origin_key AND t.source_key=r.source_key
                     AND t.withdrawn AND (t.observed_at,t.recorded_at)>(r.observed_at,r.recorded_at))""",
            {"ids": versions, "keys": list(keys)})
        if {r["semantic_id"] for r in rows} != set(versions):
            raise Denied()
        for grant in used:
            if grant.is_session:
                relevant = {r["origin_key"] for r in rows if r["source_key"] == grant.source_key}
                if not relevant or not relevant.issubset(self._origins(grant)):
                    raise Denied()
        return used

    def _instruction(self, operation, selected):
        from .initiative import current
        from datetime import UTC, datetime

        topic = current(self)
        if (not topic or topic["operation_id"] != operation or topic["stopped_at"]
                or datetime.fromisoformat(topic["expires_at"]) <= datetime.now(UTC)
                or set(json_value(topic["selected"])) != set(selected)
                or any(g.status != "active" for g in selected.values())):
            raise Denied()
        return topic["semantic_id"]

    def answer(self, query: Question, secret_arn: str | None, *, instruction=None, changed=None):
        brief_id = identity(self.agent_id, "brief", self.principal, str(query.operation_id))
        request_key = identity(self.agent_id, self.principal, query.model_dump(mode="json"))
        prior = self._find(brief_id) if query.save else None
        if prior:
            if prior["request_key"] != request_key:
                raise Conflict()
            if not prior["semantic_id"]:
                self._resume(brief_id, prior)
            return self._replay(brief_id)
        selected = select_sources(eligible(self.db, self.agent_id, self.principal, query.audience), query)
        words = terms(query.question)
        if not words:
            raise ValueError("Question requires search terms")
        evidence, coverage = [], []
        for key, grant in selected.items():
            matches = self._evidence(key, grant, query, words)
            evidence.extend(matches)
            if query.audience == "private":
                coverage.append({**self.coverage(grant), "returned": len(matches)})
        if instruction and (len({e["source_key"] for e in evidence}) < 2 or
                            not any(e["revision_key"] in changed for e in evidence)):
            return {"returned": 0}
        if not evidence:
            return {"returned": 0, "coverage": coverage,
                    "body": "No matching passages in the available evidence. Other history may be incomplete."}

        self._validate(evidence, query.audience)
        if instruction:
            self._instruction(instruction, selected)
        if query.mode == "excerpts":
            claims = extractive(evidence)
        else:
            # Never transmit a private research question to a team or shared processor.
            prompt = query.question if query.audience == "private" else (
                "Compare the supplied evidence and prepare an unsent draft for the specified audience.")
            claims = analyze(question=prompt, evidence=evidence, audience=query.audience,
                             model=load_bindings()["research_model"], secret_arn=secret_arn)
        self._validate(evidence, query.audience)
        if instruction:
            self._instruction(instruction, selected)
        body = render(claims, evidence)
        if query.audience == "private":
            used = [source for source in coverage if source["returned"]]
            if any(s.get("is_session") for s in used):
                body += "\n\nSession evidence covers only the selected, exportable memories."
            if any(not s.get("is_session") and (
                    not s["lanes"].get("history", {}).get("at_end")
                    or any(lane.get("gaps") for lane in s["lanes"].values())) for s in used):
                body += "\n\nCoverage is incomplete. Some history is still outstanding or has reported gaps."
        if not query.save:
            return {"body": body, "returned": len(evidence), "coverage": coverage, "audience": query.audience,
                    "claims": [claim.model_dump() for claim in claims]}
        # Scope answers to all material made available to the reasoner, including uncited passages.
        result = {"instruction": instruction, "title": query.question, "body": body, "evidence": evidence,
                  "claims": [claim.model_dump() for claim in claims], "mode": query.mode}
        version = self.write(f"research/briefs/{brief_id}.json", result)
        row = self.db.query(
            """INSERT INTO research_results AS b(agent_id,principal,brief_id,request_key,archive_version,partitions)
               VALUES(CAST(:agent AS uuid),:principal,CAST(:brief AS uuid),CAST(:request AS uuid),:version,CAST(:partitions AS jsonb))
               ON CONFLICT (agent_id,principal,brief_id) DO UPDATE SET brief_id=b.brief_id
               RETURNING request_key::text AS request_key,archive_version,partitions::text AS partitions""",
            {**self._params(brief_id), "request": request_key, "version": version,
             "partitions": sorted({item["source_key"] for item in evidence})})[0]
        if row["request_key"] != request_key:
            raise Conflict()
        if version != row["archive_version"]:
            self._resume(brief_id, row)
            return self._replay(brief_id)
        self._finish(brief_id, version, result)
        return {"brief_id": brief_id, "body": body, "coverage": coverage, "returned": len(evidence)}

    def _replay(self, brief_id):
        result = self.open(brief_id)
        return {k: result[k] for k in ("brief_id", "body", "returned")}

    def _resume(self, brief_id, row):
        allowed = eligible(self.db, self.agent_id, self.principal, "private")
        if not set(json_value(row["partitions"])).issubset(allowed):
            raise Denied()
        version = row["archive_version"]
        self._finish(brief_id, version, self.read(f"research/briefs/{brief_id}.json", version))

    def _finish(self, brief_id, version, data):
        key = f"research/briefs/{brief_id}.json"
        evidence = data["evidence"]
        allowed = self._validate(evidence)
        if any("inbox" not in g.channels for g in allowed):
            raise Denied()
        related = [self.version_ref(key, version)]
        links = [edge("brief", "has_external_reference", key="archive")]
        if data["instruction"]:
            from .initiative import current

            grant = current(self, data["instruction"])
            fresh = eligible(self.db, self.agent_id, self.principal, "private")
            if not grant or not set(json_value(grant["selected"])).issubset(fresh):
                raise Denied()
            topic = self._instruction(data["instruction"], {k: fresh[k] for k in json_value(grant["selected"])})
            links.append(edge("brief", "AUTHORIZED_BY", persisted=topic))
        for item in evidence:
            links.append(edge("brief", "CONSIDERED", persisted=item["semantic_id"]))
        for i, claim in enumerate(data["claims"]):
            name = f"claim{i}"
            related.append(node(name, "claim", {"kind": claim["kind"], "statement_index": i}))
            links.append(edge("brief", "ASSERTS", key=name))
            for number in dict.fromkeys(claim["citations"]):
                links.append(edge(name, "CITES", persisted=evidence[number - 1]["semantic_id"]))
        semantic_id = self.commit(brief_id, node("brief", "brief", {"brief_id": brief_id,
            "mode": data["mode"], "audience": "private", "evidence_count": len(evidence)}), links, related)
        tx = self.db.begin()
        try:
            self.db.execute(
                """UPDATE research_results SET semantic_id=:semantic WHERE agent_id=CAST(:agent AS uuid)
                   AND principal=:principal AND brief_id=CAST(:brief AS uuid)""",
                {**self._params(brief_id), "semantic": semantic_id}, transaction_id=tx)
            register_brief(self.db, agent_id=self.agent_id, principal=self.principal,
                           brief_id=brief_id, transaction_id=tx)
            self.db.commit(tx)
        except Exception:
            self.db.rollback(tx)
            raise

    def open(self, brief_id):
        row = self._find(brief_id)
        if not row or not row["semantic_id"]:
            raise Denied()
        with self.store.read_view() as view:
            brief = view.get_object(row["semantic_id"])
            owners = view.linked_objects(brief.semantic_id, relationship_type="RESEARCH_FOR")
            if (brief.template_code != TEMPLATE_CODES["research_brief"] or
                    brief.properties["brief_id"] != brief_id or [o.semantic_id for o in owners] != [self.principal]):
                raise Denied()
            revisions = view.linked_objects(brief.semantic_id, relationship_type="CONSIDERED")
            if len(revisions) != brief.properties["evidence_count"]:
                raise Denied()
            evidence = [{"source_key": r.properties["source_key"], "semantic_id": r.semantic_id} for r in revisions
                        if r.template_code == TEMPLATE_CODES["research_revision"]]
            if len(evidence) != len(revisions):
                raise Denied()
        allowed = self._validate(evidence)
        channels = set.intersection(*(set(g.channels) for g in allowed))
        if "inbox" not in channels:
            raise Denied()
        data = self.read(f"research/briefs/{brief_id}.json", row["archive_version"])
        if data["instruction"]:
            channels &= {"inbox"}
        historical = any(g.status == "disconnected" for g in allowed)
        corrected = current_corrections(self, brief.semantic_id)
        body = data["body"]
        if corrected:
            notes = [f"Your correction to claim {c['claim_number']} · {c['recorded_at']}\n{c['correction']}"
                     for c in corrected]
            body = "\n\n".join([*notes, "Original brief", body])
        if historical:
            body = "Historical evidence. A source is now disconnected. Its current state is unknown.\n\n" + body
        return {"brief_id": brief_id, "title": data["title"], "body": body, "returned": len(evidence),
                "corrections": corrected,
                "allowed_full_channels": [] if corrected else sorted(channels.intersection(*(set(g.full_channels) for g in allowed))),
                "allowed_channels": sorted(channels), "sensitive": any(g.sensitive for g in allowed),
                "existence_sensitive": any(g.existence_sensitive for g in allowed),
                "audience": "unknown", **private_metadata(self.agent_id, self.principal, brief_id)}

