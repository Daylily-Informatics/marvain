"""One recipient, one delivery decision and a single durable reservation across channels."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from . import transports
from .policy import EXTERNAL, Dispatch, decide, preview
from .store import Conflict, Inbox, transaction


def dispatch(
    inbox: Inbox,
    *,
    brief_id: str,
    command: Dispatch,
    open_current: Callable[[], dict[str, Any]],
) -> dict[str, Any]:
    """Resolve fresh grants inside the decision, then commit a reservation before contacting the provider."""
    db = inbox.db
    with transaction(db) as tx:
        revision, settings = inbox.preferences(tx)
        state = inbox.entry(brief_id, tx)
        brief = open_current()
        prior = inbox.previous(tx, brief_id, command)
        if prior:
            # No replay of previews, links, or side effects.
            return {"receipt": prior}
        if command.revision != state["revision"] or command.preference_revision != revision:
            raise Conflict("recipient_state_changed")
        decision = decide(brief=brief, state=state, settings=settings, channel=command.channel, now=datetime.now(UTC))
        if decision.outcome != "eligible":
            receipt = inbox.record(tx, brief_id, command, state["revision"], decision.outcome, decision.reason)
            return {"receipt": receipt}

        target = settings.destination(command.channel)
        message = preview(brief, target, decision.reason)
        external = command.channel in EXTERNAL
        if external:
            try:
                transport = transports.prepare(
                    db,
                    agent_id=inbox.agent_id,
                    principal=inbox.principal,
                    target=target,
                    operation_id=command.operation_id,
                )
            except transports.Unavailable as exc:
                receipt = inbox.record(tx, brief_id, command, state["revision"], "outstanding", str(exc))
                return {"receipt": receipt}

        inbox.reserve(tx, brief_id)
        receipt = inbox.record(
            tx, brief_id, command, state["revision"] + 1, "reserved" if external else "offered", decision.reason
        )
    if not external:
        offer = {"message": message, "brief_id": brief_id, "agent_id": inbox.agent_id}
        if command.channel == "dot":
            # The configured Hub base owns the origin and stage. This fragment has no bearer authority.
            offer["open_fragment"] = f"#agent={inbox.agent_id}&brief={brief_id}"
        return {"receipt": receipt, "offer": offer}
    try:
        provider_id = transports.send(
            transport,
            message=message,
            agent_id=inbox.agent_id,
            brief_id=brief_id,
            full_copy=brief["body"] if target.receive_full_copy else None,
        )
    except transports.Declined:
        receipt = inbox.finish(brief_id, command, outcome="declined", provider_id=None)
    except Exception:
        # The service may have accepted the submission. Do not retry or copy a raw exception into the receipt.
        receipt = inbox.finish(brief_id, command, outcome="unknown", provider_id=None)
    else:
        receipt = inbox.finish(brief_id, command, outcome="accepted", provider_id=provider_id)
    return {"receipt": receipt}
