"""Research intake. Publish a searchable projection only after TapDB owns the version."""
from __future__ import annotations

import base64
import json
import re
from dataclasses import fields
from itertools import batched
from tempfile import TemporaryFile
from uuid import UUID, uuid4

from agent_hub import research_sources as sources
from agent_hub.semantic_tapdb import (
    EXTERNAL_REFERENCE_TEMPLATE, TEMPLATE_CODES, GraphLinkWrite, GraphObjectRef, GraphObjectWrite,
)

from .authority import Conflict, Denied, Grant, credentials, grants, identity, require_collect


def node(key, kind, properties):
    return GraphObjectWrite(key, TEMPLATE_CODES["research_" + kind], "Research " + kind, properties, "recorded")


def reference(key, system, identifier):
    return GraphObjectWrite(key, EXTERNAL_REFERENCE_TEMPLATE, "Research reference",
                            {"external_identifier": {"system": system, "target_euid": identifier, "href": None}},
                            "recorded")


def edge(parent, relation, *, key=None, persisted=None):
    return GraphLinkWrite(GraphObjectRef(key=parent), GraphObjectRef(key=key, semantic_id=persisted), relation)


def json_value(value):
    return json.loads(value) if isinstance(value, str) else value


# One search hit fits the existing reasoning.passage excerpt and a Data API result row.
# A group of 128 remains within the 4 MiB request envelope even for escaped JSON.
_PASSAGE_CHARS = 1400
_PASSAGE_BATCH = 128
_BOUNDARY = re.compile(r"\s+")


def _passages(title: str, text: str):
    """Partition the complete projection on word boundaries without cutting off the tail."""
    # Keep the opening context with a matching title when ranking one passage per revision.
    body = f"{title}\n{text}" if title and text else title or text
    start = 0
    while start < len(body):
        end = start + _PASSAGE_CHARS
        if end < len(body):
            for match in _BOUNDARY.finditer(body, start, end):
                end = match.end()
        passage = body[start:end].replace("\x00", " ")
        if passage.strip():
            yield passage
        start = end


class Archive:
    def __init__(self, db, store, s3, bucket: str, agent_id: str, principal: str, *, scene_for_session=None):
        self.db, self.store, self.s3, self.bucket = db, store, s3, bucket
        self.scene_for_session = scene_for_session
        self.agent_id, self.principal = agent_id, principal

    def write(self, key, data):
        response = self.s3.put_object(Bucket=self.bucket, Key=key,
                                      Body=json.dumps(data, ensure_ascii=False).encode(),
                                      ContentType="application/json", CacheControl="private, no-store")
        return response["VersionId"]

    def read(self, key, version):
        obj = self.s3.get_object(Bucket=self.bucket, Key=key, VersionId=version)
        return json.loads(obj["Body"].read())

    def commit(self, command, primary, links, related=()):
        def build(view):
            recipient = view.get_object(self.principal)
            if recipient.template_code != TEMPLATE_CODES["principal"] or recipient.lifecycle_state != "active":
                raise Denied()
            return primary, (*links, edge(primary.key, "RESEARCH_FOR", persisted=self.principal))

        return self.store.commit_inbox_graph(
            tenant_id=UUID(self.agent_id), command_id=UUID(command),
            command_fingerprint=identity(self.agent_id, self.principal, primary.template_code, command),
            source_destination="marvain_research", build=build, related_objects=tuple(related),
        ).semantic_id

    def grant_record(self, g: Grant):
        terms = g.model_dump(mode="json", exclude={"credentials_secret_arn", "scope", "external_account_id", "principal_euid"})
        command = identity(self.agent_id, "grant", g.source_key, terms)
        return self.commit(command, node("grant", "grant", {**terms, "source_key": g.source_key}),
                           (edge("grant", "has_external_reference", key="account"),),
                           (reference("account", "marvain.integration_account", str(g.account_id)),))

    def version_ref(self, key, version):
        return reference("archive", "aws.s3.version", json.dumps([self.bucket, key, version]))

    def _write_item(self, key: str, item: sources.SourceItem) -> tuple[str, int]:
        """Keep the JSON archive self-contained without duplicating the entire binary in memory."""
        metadata = {f.name: getattr(item, f.name) for f in fields(item) if f.name != "content"}
        with TemporaryFile(mode="w+b") as stream:
            for part in json.JSONEncoder(ensure_ascii=False).iterencode(metadata):
                stream.write(part.encode())
            # Record the metadata prefix without the closing brace for range reads on retry.
            metadata_bytes = stream.tell() - 1
            stream.seek(metadata_bytes)
            stream.write(b',"content":"')
            raw = memoryview(item.content)
            # A multiple of three avoids embedded base64 padding.
            block = 3 * 64 * 1024
            for offset in range(0, len(raw), block):
                stream.write(base64.b64encode(raw[offset:offset + block]))
            stream.write(b'"}')
            stream.seek(0)
            response = self.s3.put_object(Bucket=self.bucket, Key=key, Body=stream,
                                          ContentType="application/json", CacheControl="private, no-store")
        return response["VersionId"], metadata_bytes

    def _index_passages(self, source_key, revision, title, text, completed):
        """Stage contiguous batches without publishing partial results. Retries resume on the same version."""
        for batch in batched(enumerate(_passages(title, text)), _PASSAGE_BATCH):
            pending = [{"passage_no": index, "passage": passage} for index, passage in batch if index >= completed]
            if pending:
                self.db.execute(
                    """INSERT INTO research_passages(source_key, revision_key, passage_no, passage)
                       SELECT CAST(:source AS uuid), CAST(:revision AS uuid), p.passage_no, p.passage
                       FROM jsonb_to_recordset(CAST(:passages AS jsonb)) AS p(passage_no integer, passage text)
                       ON CONFLICT (source_key, revision_key, passage_no) DO NOTHING""",
                    {"source": source_key, "revision": revision, "passages": pending})

    def save_item(self, g, grant_id, item, *, memory_id=None):
        if g.is_session != (memory_id is not None) or (memory_id and memory_id != item.source_id):
            raise Denied()
        origin = identity(self.agent_id, g.source_key, item.source_id)
        revision = identity(self.agent_id, "version", origin, item.revision, item.deleted)
        params = {"revision": revision, "source": g.source_key}
        rows = self.db.query(
            """SELECT r.semantic_id, r.archive_version, r.metadata_bytes,
                      (SELECT coalesce(max(p.passage_no)+1,0) FROM research_passages p
                       WHERE p.source_key=r.source_key AND p.revision_key=r.revision_key) AS completed
               FROM research_index r
               WHERE r.revision_key=CAST(:revision AS uuid) AND r.source_key=CAST(:source AS uuid)""",
            params)
        key = f"research/versions/{revision}.json"
        uploaded = None
        if not rows:
            uploaded, metadata_bytes = self._write_item(key, item)
            rows = self.db.query(
                """INSERT INTO research_index AS r
                   (source_key, origin_key, revision_key, source_revision, title, uri, observed_at,
                    withdrawn, archive_version, metadata_bytes)
                   VALUES (CAST(:source AS uuid),CAST(:origin AS uuid),CAST(:revision AS uuid),:label,:title,:uri,
                           CAST(:observed AS timestamptz),:deleted,:version,:metadata_bytes)
                   ON CONFLICT (revision_key) DO UPDATE SET revision_key=r.revision_key
                   RETURNING semantic_id,archive_version,metadata_bytes,0 AS completed""",
                {**params, "origin": origin, "label": item.revision, "title": item.title.replace("\x00", " "),
                 "uri": item.uri, "observed": item.observed_at, "deleted": item.deleted,
                 "version": uploaded, "metadata_bytes": metadata_bytes})
        if rows[0]["semantic_id"]:
            return
        version = rows[0]["archive_version"]
        if version == uploaded:
            title, text, observed = item.title, item.text, item.observed_at
        else:
            # A retry or concurrent intake must use the exact winning archive representation.
            # Request just the metadata prefix. Binary attachments are never required for indexing.
            obj = self.s3.get_object(Bucket=self.bucket, Key=key, VersionId=version,
                                     Range=f"bytes=0-{rows[0]['metadata_bytes'] - 1}")
            staged = json.loads(obj["Body"].read() + b"}")
            title, text, observed = staged["title"], staged["text"], staged["observed_at"]
        if not item.deleted:
            self._index_passages(g.source_key, revision, title, text, rows[0]["completed"])
        # History can arrive after changes. Link an older import to the already recorded successor.
        neighbors = self.db.query(
            """WITH versions AS (
                   SELECT semantic_id, observed_at, recorded_at FROM research_index
                   WHERE source_key=CAST(:source AS uuid) AND origin_key=CAST(:origin AS uuid)
                     AND semantic_id IS NOT NULL
               )
               (SELECT semantic_id, true AS earlier FROM versions
                WHERE observed_at < CAST(:observed AS timestamptz)
                ORDER BY observed_at DESC, recorded_at DESC LIMIT 1)
               UNION ALL
               (SELECT semantic_id, false AS earlier FROM versions
                WHERE observed_at > CAST(:observed AS timestamptz)
                ORDER BY observed_at, recorded_at LIMIT 1)""",
            {"source": g.source_key, "origin": origin, "observed": observed})
        links = [edge("revision", "AUTHORIZED_BY", persisted=grant_id),
                 edge("revision", "has_external_reference", key="archive")]
        related = [self.version_ref(key, version)]
        if g.is_session:
            links.append(edge("revision", "DERIVED_FROM", persisted=memory_id))
        else:
            links.append(edge("revision", "has_external_reference", key="origin"))
            related.append(reference("origin", f"research.{g.provider}.{g.account_id}", item.source_id))
        for neighbor in neighbors:
            if neighbor["earlier"]:
                links.append(edge("revision", "REVISES", persisted=neighbor["semantic_id"]))
            else:
                links.append(GraphLinkWrite(GraphObjectRef(semantic_id=neighbor["semantic_id"]),
                                            GraphObjectRef(key="revision"), "REVISES"))
        # A shared opaque source reference preserves provider identity across revisions without copying its body.
        semantic_id = self.commit(
            revision, node("revision", "revision", {"source_key": g.source_key, "revision_key": revision,
                "observed_at": observed, "withdrawn": item.deleted}), links, related)
        self.db.execute(
            """UPDATE research_index SET semantic_id=:semantic
               WHERE source_key=CAST(:source AS uuid) AND revision_key=CAST(:revision AS uuid)
                 AND semantic_id IS NULL""",
            {**params, "semantic": semantic_id})

        return revision

    def positions(self, g):
        return {r["lane"]: r for r in self.db.query(
            """SELECT lane,position::text AS position,cursor_value,pages,finished,gaps::text AS gaps,
               updated_at::text AS updated_at FROM research_positions WHERE source_key=CAST(:source AS uuid)""",
            {"source": g.source_key})}

    def coverage(self, g):
        lanes = {}
        for lane, row in self.positions(g).items():
            lanes[lane] = {"position": row["position"], "pages": row["pages"], "at_end": row["finished"],
                           "gaps": json_value(row["gaps"]), "updated_at": row["updated_at"]}
        return {"source_id": str(g.source_id), "provider": g.provider, "status": g.status,
                "account_id": str(g.account_id), "archive": g.archive, "is_session": g.is_session,
                "collect": g.available(collect=True), "search": g.available(collect=False), "lanes": lanes}

    def inventory(self):
        return [self.coverage(g) for g in grants(self.db, self.agent_id, self.principal).values()
                if g.status != "revoked"]

    def fetch(self, g, cursor):
        return sources.fetch_page(provider=g.provider, scope=g.scope,
                                  credentials=credentials(g, self.s3, self.bucket), cursor=cursor)

    def transient(self, source_id, question):
        """One explicit, private, in-memory only read. Never passes data to the model or inbox."""
        g = require_collect(self.db, self.agent_id, self.principal, source_id)
        if "private" not in g.audiences or g.archive or g.is_session:
            raise Denied()
        page = self.fetch(g, None)
        if require_collect(self.db, self.agent_id, self.principal, source_id) != g:
            raise Denied()
        terms = question.casefold().split()
        hits = []
        for item in page.items:
            content = (item.title + " " + item.text)
            offsets = [pos for term in terms if (pos := content.casefold().find(term)) >= 0]
            if offsets and not item.deleted:
                hits.append({"excerpt": content[max(0, min(offsets)-100):min(offsets)+400],
                             "uri": item.uri, "revision": item.revision})
        return {"matches": hits, "returned": len(hits), "more": page.next_cursor is not None,
                "gaps": page.gaps, "retained": False}

    def sync(self, source_id, lane, position):
        g = require_collect(self.db, self.agent_id, self.principal, source_id)
        if not g.archive or g.is_session:
            raise Denied()
        lanes = self.positions(g)
        current = lanes.get(lane)
        if (current and current["position"] != position) or (not current and position is not None):
            raise Conflict()
        if lane == "history" and current and current["finished"]:
            return self.coverage(g)
        if lane == "changes" and not current:
            raise Conflict()
        page = self.fetch(g, current["cursor_value"] if current else None)
        if require_collect(self.db, self.agent_id, self.principal, source_id) != g:
            raise Denied()
        changed = []
        if page.items:
            grant_id = self.grant_record(g)
            for item in page.items:
                saved = self.save_item(g, grant_id, item)
                if saved and not item.deleted:
                    changed.append(saved)

        # Move the cursor only after every version has an authoritative receipt. A stale caller cannot rewind it.
        done = page.next_cursor is None
        cursor = page.next_cursor
        if done and lane == "changes":
            cursor = page.change_cursor
        # Coverage accumulates reason codes, never unbounded lists of file IDs. Return
        # per-resource detail only to the authorized caller consuming the current page.
        prior_gaps = json_value(current["gaps"]) if current else []
        gaps = list(dict.fromkeys([*prior_gaps, *(gap.partition("/")[0] for gap in page.gaps)]))
        tx = self.db.begin()
        try:
            moved = self.db.query(
                """INSERT INTO research_positions AS p(source_key,lane,position,cursor_value,pages,finished,gaps)
                   VALUES (CAST(:source AS uuid),:lane,CAST(:next AS uuid),:cursor,1,:done,CAST(:gaps AS jsonb))
                   ON CONFLICT (source_key,lane) DO UPDATE SET position=excluded.position,
                       cursor_value=excluded.cursor_value,pages=p.pages+1,finished=excluded.finished,
                       gaps=excluded.gaps,updated_at=now()
                   WHERE p.position=CAST(:position AS uuid) RETURNING pages""",
                {"source": g.source_key, "lane": lane, "next": str(uuid4()), "cursor": cursor, "done": done,
                 "position": position, "gaps": gaps}, transaction_id=tx)
            if not moved:
                raise Conflict()
            if lane == "history" and (done or page.change_cursor is not None):
                self.db.execute(
                    """INSERT INTO research_positions(source_key,lane,position,cursor_value)
                       VALUES(CAST(:source AS uuid),'changes',CAST(:next AS uuid),:cursor)
                       ON CONFLICT (source_key,lane) DO NOTHING""",
                    {"source": g.source_key, "next": str(uuid4()), "cursor": page.change_cursor}, transaction_id=tx)
            self.db.commit(tx)
        except Exception:
            self.db.rollback(tx)
            raise
        return {"source_id": source_id, "lane": lane, "changed_revisions": changed, "returned": len(page.items), "at_end": done,
                "gaps": list(dict.fromkeys([*gaps, *page.gaps])), "pages": moved[0]["pages"]}
