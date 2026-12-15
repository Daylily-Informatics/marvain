"""Recipient-specific operational projections. Never copy a title, source or brief body here."""

from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Iterator
from uuid import UUID

from agent_hub.rds_data import RdsData

from .policy import Action, Dispatch, Preferences, instant


class Conflict(RuntimeError):
    """Concurrent modification or an invalid lifecycle transition."""


class Missing(LookupError):
    """No entry in this recipient's inbox."""


def register_brief(
    db: RdsData,
    *,
    agent_id: str,
    principal: str,
    brief_id: str,
    transaction_id: str | None = None,
) -> None:
    db.execute(
        """
        INSERT INTO public.brief_inbox (agent_id, principal, brief_id)
        VALUES (CAST(:agent AS uuid), :principal, CAST(:brief AS uuid))
        ON CONFLICT (agent_id, principal, brief_id) DO NOTHING
        """,
        {"agent": agent_id, "principal": principal, "brief": brief_id},
        transaction_id=transaction_id,
    )


@contextmanager
def transaction(db: RdsData) -> Iterator[str]:
    tx = db.begin()
    try:
        yield tx
    except Exception:
        db.rollback(tx)
        raise
    db.commit(tx)


_SCOPE = "agent_id = CAST(:agent AS uuid) AND principal = :principal"
_ITEM = _SCOPE + " AND brief_id = CAST(:brief AS uuid)"
_INBOX = """
    SELECT brief_id::text, created_at::text, revision, read_at::text, deferred_at::text,
           deferred_until::text, closed_at::text, disposition, last_offered_at::text
    FROM public.brief_inbox
"""
_RECEIPTS = """
    SELECT operation_id::text, operation, recorded_at::text, channel, outcome, reason, provider_receipt,
           revision, preference_revision, requested_until::text
    FROM public.brief_receipts
"""


@dataclass(frozen=True)
class Inbox:
    db: RdsData
    agent_id: str
    principal: str

    def params(self, **kwargs: Any) -> dict[str, Any]:
        return {"agent": self.agent_id, "principal": self.principal, **kwargs}

    def preferences(self, tx: str | None = None) -> tuple[int, Preferences | None]:
        rows = self.db.query(
            f"SELECT revision, settings::text FROM public.brief_preferences WHERE {_SCOPE}"
            + (" FOR UPDATE" if tx else ""),
            self.params(),
            transaction_id=tx,
        )
        if not rows:
            return 0, None
        return rows[0]["revision"], Preferences.model_validate(json.loads(rows[0]["settings"]))

    def replace(self, revision: int, settings: Preferences) -> int:
        with transaction(self.db) as tx:
            current, prior = self.preferences(tx)
            if settings == prior and revision in {current, current - 1}:
                return current
            if current != revision:
                raise Conflict("preferences_changed")
            if not current:
                sql = """
                    INSERT INTO public.brief_preferences (agent_id, principal, revision, settings)
                    VALUES (CAST(:agent AS uuid), :principal, 1, CAST(:settings AS jsonb))
                    ON CONFLICT DO NOTHING RETURNING revision
                """
            else:
                sql = f"""
                    UPDATE public.brief_preferences
                    SET revision = revision + 1, settings = CAST(:settings AS jsonb), changed_at = now()
                    WHERE {_SCOPE} RETURNING revision
                """
            rows = self.db.query(sql, self.params(settings=settings.model_dump(mode="json")), transaction_id=tx)
            if not rows:
                raise Conflict("preferences_changed")
            return rows[0]["revision"]

    def page(self, *, before: UUID | None, size: int) -> list[dict[str, Any]]:
        params = self.params(size=size)
        clause = ""
        if before is not None:
            params["brief"] = str(before)
            clause = f"""AND (created_at, brief_id) < (
                SELECT created_at, brief_id FROM public.brief_inbox WHERE {_ITEM}
            )"""
        return self.db.query(
            f"{_INBOX} WHERE {_SCOPE} {clause} ORDER BY created_at DESC, brief_id DESC LIMIT :size",
            params,
        )

    def entry(self, brief_id: str, tx: str | None = None) -> dict[str, Any]:
        rows = self.db.query(
            f"{_INBOX} WHERE {_ITEM}" + (" FOR UPDATE" if tx else ""),
            self.params(brief=brief_id),
            transaction_id=tx,
        )
        if not rows:
            raise Missing()
        return rows[0]

    def receipts(self, brief_id: str) -> list[dict[str, Any]]:
        return self.db.query(
            f"{_RECEIPTS} WHERE {_ITEM} ORDER BY recorded_at DESC",
            self.params(brief=brief_id),
        )

    def previous(self, tx: str, brief_id: str, request: Action | Dispatch) -> dict[str, Any] | None:
        rows = self.db.query(
            f"{_RECEIPTS} WHERE {_ITEM} AND operation_id = CAST(:key AS uuid)",
            self.params(brief=brief_id, key=str(request.operation_id)),
            transaction_id=tx,
        )
        if not rows:
            return None
        row = rows[0]
        if isinstance(request, Dispatch):
            if (
                row["operation"] != "dispatch"
                or row["channel"] != request.channel
                or row["preference_revision"] != request.preference_revision
            ):
                raise Conflict("operation_id_reused")
        elif row["operation"] != request.action or instant(row["requested_until"]) != request.until:
            raise Conflict("operation_id_reused")
        return row

    def record(
        self, tx: str, brief_id: str, request: Action | Dispatch, revision: int, outcome: str, reason: str,
    ) -> dict[str, Any]:
        dispatch = isinstance(request, Dispatch)
        return self.db.query(
            """
            INSERT INTO public.brief_receipts
                (agent_id, principal, brief_id, operation_id, operation, channel, outcome, reason, revision,
                 preference_revision, requested_until)
            VALUES (CAST(:agent AS uuid), :principal, CAST(:brief AS uuid), CAST(:key AS uuid), :operation,
                    :channel, :outcome, :reason, :revision, :prefs, CAST(:until AS timestamptz))
            RETURNING operation_id::text, operation, recorded_at::text, channel, outcome, reason, provider_receipt,
                      revision, preference_revision, requested_until::text
            """,
            self.params(
                brief=brief_id,
                key=str(request.operation_id),
                operation="dispatch" if dispatch else request.action,
                channel=request.channel if dispatch else None,
                outcome=outcome,
                reason=reason,
                revision=revision,
                prefs=request.preference_revision if dispatch else None,
                until=request.until.isoformat() if not dispatch and request.until else None,
            ),
            transaction_id=tx,
        )[0]

    def act(self, brief_id: str, action: Action) -> dict[str, Any]:
        with transaction(self.db) as tx:
            entry = self.entry(brief_id, tx)
            prior = self.previous(tx, brief_id, action)
            if prior:
                return prior
            if action.revision != entry["revision"]:
                raise Conflict("inbox_changed")
            if entry["closed_at"] and action.action in {"read", "defer", "resume", "dismiss", "complete"}:
                raise Conflict("retired")
            if action.until and action.until <= datetime.now(UTC):
                raise Conflict("future_deferral_required")
            if action.action == "resume" and entry["deferred_until"] is None:
                raise Conflict("no_deferral")
            params = self.params(brief=brief_id)
            if action.action == "defer":
                params["until"] = action.until.isoformat()
                update = "deferred_at=now(), deferred_until=CAST(:until AS timestamptz), last_offered_at=NULL, read_at=NULL"
            elif action.action == "resume":
                update = "deferred_at=NULL, deferred_until=NULL"
            elif action.action == "read":
                update = "read_at=now(), deferred_at=NULL, deferred_until=NULL"
            elif action.action in {"dismiss", "complete"}:
                params["disposition"] = "dismissed" if action.action == "dismiss" else "completed"
                update = "closed_at=now(), disposition=:disposition, deferred_at=NULL, deferred_until=NULL"
            else:
                # Feedback is a receipt. It neither acknowledges the item nor changes delegation.
                return self.record(tx, brief_id, action, action.revision, "recorded", "timing_feedback")
            self.db.execute(
                f"UPDATE public.brief_inbox SET {update}, revision=revision+1 WHERE {_ITEM}",
                params,
                transaction_id=tx,
            )
            return self.record(tx, brief_id, action, action.revision + 1, "recorded", "recipient_action")

    def reserve(self, tx: str, brief_id: str) -> None:
        # An unanswered offer is shared by every channel. An uncertain provider outcome stays reserved.
        self.db.execute(
            f"UPDATE public.brief_inbox SET last_offered_at=clock_timestamp(), revision=revision+1 WHERE {_ITEM}",
            self.params(brief=brief_id),
            transaction_id=tx,
        )

    def finish(
        self, brief_id: str, command: Dispatch, *, outcome: str, provider_id: str | None,
    ) -> dict[str, Any]:
        with transaction(self.db) as tx:
            if outcome == "declined":
                # Only an explicit rejection authorizes a fresh attempt on a later command.
                self.db.execute(
                    f"""UPDATE public.brief_inbox SET last_offered_at=NULL, revision=revision+1
                        WHERE {_ITEM} AND revision=:reserved""",
                    self.params(brief=brief_id, reserved=command.revision + 1),
                    transaction_id=tx,
                )
            return self.db.query(
                f"""
                UPDATE public.brief_receipts SET outcome=:outcome, provider_receipt=:provider
                WHERE {_ITEM} AND operation_id=CAST(:key AS uuid) AND outcome='reserved'
                RETURNING operation_id::text, operation, recorded_at::text, channel, outcome, reason,
                          provider_receipt, revision, preference_revision, requested_until::text
                """,
                self.params(brief=brief_id, key=str(command.operation_id), provider=provider_id, outcome=outcome),
                transaction_id=tx,
            )[0]
