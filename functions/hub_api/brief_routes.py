"""Private brief API. Human credentials authorize every operation, including channel delivery."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import Field

from agent_hub.brief_delivery.policy import Action, Contract, Dispatch, Preferences, TimingChoice, decide, recommend
from agent_hub.brief_delivery.service import dispatch
from agent_hub.brief_delivery.store import Conflict, Inbox, Missing
from agent_hub.rds_data import RdsData


class SettingsUpdate(Contract):
    revision: int = Field(ge=0)
    settings: Preferences


@contextmanager
def _translate_errors() -> Iterator[None]:
    try:
        yield
    except Missing:
        raise HTTPException(404, "Brief unavailable") from None
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from None


def build_brief_router(
    *,
    get_db: Callable[[], RdsData],
    authorize: Callable[[Request, str], str],
    open_brief: Callable[[RdsData, str, str, str], dict[str, Any]],
) -> APIRouter:
    router = APIRouter(prefix="/v1/briefs/{agent_id}", tags=["Private briefs"])

    def recipient(request: Request, response: Response, agent_id: UUID) -> Inbox:
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        principal = authorize(request, str(agent_id))
        if not principal:
            raise HTTPException(403, "Human recipient required")
        return Inbox(get_db(), str(agent_id), principal)

    def current(inbox: Inbox, brief_id: str) -> dict[str, Any]:
        brief = open_brief(inbox.db, inbox.agent_id, inbox.principal, brief_id)
        if str(brief["brief_id"]) != brief_id or "inbox" not in brief["allowed_channels"]:
            raise HTTPException(404, "Brief unavailable")
        return brief

    @router.get("")
    def list_private_briefs(
        before: UUID | None = None,
        size: int = Query(10, ge=1, le=50),
        inbox: Inbox = Depends(recipient),
    ) -> dict[str, Any]:
        """List recipient-only pointers. Filter revoked grants before even disclosing existence."""
        items = []
        while True:
            rows = inbox.page(before=before, size=size + 1)
            for row in rows:
                try:
                    brief = current(inbox, row["brief_id"])
                except HTTPException as exc:
                    if exc.status_code != 404:
                        raise
                    continue
                if len(items) == size:
                    return {"items": items, "next_before": items[-1]["brief_id"]}
                items.append({**row, "completed": bool(brief.get("completed_at")) or row["disposition"] == "completed"})
            if len(rows) <= size:
                return {"items": items, "next_before": None}
            before = UUID(rows[-1]["brief_id"])

    @router.get("/preferences")
    def get_brief_preferences(inbox: Inbox = Depends(recipient)) -> dict[str, Any]:
        revision, settings = inbox.preferences()
        return {"revision": revision, "settings": settings}

    @router.put("/preferences")
    def set_brief_preferences(body: SettingsUpdate, inbox: Inbox = Depends(recipient)) -> dict[str, Any]:
        """Replace the entire explicit delivery grant. Removing a destination withdraws it."""
        with _translate_errors():
            revision = inbox.replace(body.revision, body.settings)
        return {"revision": revision, "settings": body.settings}

    @router.get("/{brief_id}")
    def get_private_brief(brief_id: UUID, inbox: Inbox = Depends(recipient)) -> dict[str, Any]:
        """An explicit private open. Rendering is separate from a read receipt."""
        with _translate_errors():
            state = inbox.entry(str(brief_id))
            brief = current(inbox, str(brief_id))
        revision, settings = inbox.preferences()
        now = datetime.now(UTC)
        decisions = {}
        if settings:
            for destination in settings.destinations:
                decision = decide(brief=brief, state=state, settings=settings, channel=destination.channel, now=now)
                decisions[destination.channel] = {
                    "outcome": decision.outcome,
                    "reason": decision.reason,
                    "full_copy": destination.receive_full_copy,
                }
        return {
            "state": state,
            "brief": {
                "title": brief["title"],
                "body": brief["body"],
                "completed": bool(brief.get("completed_at")) or state["disposition"] == "completed",
            },
            "preference_revision": revision,
            "decisions": decisions,
            "recommendation": recommend(brief, decisions, now),
            "receipts": inbox.receipts(str(brief_id)),
        }

    @router.post("/{brief_id}/actions")
    def brief_action(brief_id: UUID, body: Action, inbox: Inbox = Depends(recipient)) -> dict[str, Any]:
        with _translate_errors():
            brief = current(inbox, str(brief_id))
            if brief.get("completed_at") and body.action in {"resume", "defer"}:
                raise Conflict("retired")
            return {"receipt": inbox.act(str(brief_id), body)}

    @router.put("/{brief_id}/timing")
    def apply_timing_feedback(brief_id: UUID, body: TimingChoice, inbox: Inbox = Depends(recipient)) -> dict[str, Any]:
        """Opt in to a precise daily quiet interval after a separate timing receipt."""
        with _translate_errors():
            current(inbox, str(brief_id))
            feedback = next(
                (
                    row["operation"]
                    for row in inbox.receipts(str(brief_id))
                    if row["operation_id"] == str(body.feedback_id) and row["reason"] == "timing_feedback"
                ),
                None,
            )
            if feedback not in {"too_early", "too_late"}:
                raise HTTPException(404, "Early or late feedback unavailable")
            _, settings = inbox.preferences()
            if settings is None:
                raise Conflict("preferences_missing")
            try:
                updated = body.apply(settings, feedback)
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from None
            revision = inbox.replace(body.preference_revision, updated)
        return {"revision": revision, "settings": updated}

    @router.post("/{brief_id}/dispatch")
    def dispatch_private_brief(brief_id: UUID, body: Dispatch, inbox: Inbox = Depends(recipient)) -> dict[str, Any]:
        """Request exactly one channel. Dot and satellite receive a private, authenticated pull response."""
        with _translate_errors():
            return dispatch(
                inbox,
                brief_id=str(brief_id),
                command=body,
                open_current=lambda: current(inbox, str(brief_id)),
            )

    return router
