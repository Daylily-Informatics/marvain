"""Private human research operations. Only the Hub owns grants, cursors and archived content."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from cli_core_yo.registry import CommandRegistry, Plan
from click import ClickException, prompt
from typer import Option

from marvain_cli._registry import CommandPlan, apply_plan, register_group_commands, required_policy
from marvain_cli.commands import _json, _load
from marvain_cli.config import ConfigError
from marvain_cli.ops import Ctx, _env_resources_from_config, resolve_access_token


class Lane(str, Enum):
    history = "history"
    changes = "changes"


class Mode(str, Enum):
    excerpts = "excerpts"
    synthesis = "synthesis"


class Audience(str, Enum):
    private = "private"
    team = "team"
    shared = "shared"


@dataclass(frozen=True)
class ResearchHub:
    base: str
    token: str = field(repr=False)

    @classmethod
    def selected(cls, ctx: Ctx | None = None) -> ResearchHub:
        # Do not discover a deployment or send a human token to an inferred host.
        base = _env_resources_from_config(ctx if ctx is not None else _load()).get("HubRestApiBase")
        if not isinstance(base, str) or not base.strip():
            raise ClickException("Set HubRestApiBase in the selected environment's resources.")
        try:
            url = urlsplit(base)
            if url.scheme != "https" or not url.hostname or url.username is not None or url.query or url.fragment:
                raise ValueError
        except ValueError:
            raise ClickException("HubRestApiBase must be an HTTPS endpoint without credentials or query.") from None
        try:
            return cls(base.rstrip("/"), resolve_access_token(None))
        except ConfigError:
            raise ClickException("Set MARVAIN_ACCESS_TOKEN to a human Cognito access token.") from None

    def request(self, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        # The general-purpose Hub helper logs bodies and token fragments. Private
        # operations must also avoid echoing FastAPI's validation input on error.
        try:
            response = httpx.request(
                "GET" if body is None else "POST",
                self.base + path,
                headers={"Authorization": f"Bearer {self.token}"},
                json=body,
                follow_redirects=False,
                timeout=30,
            )
            if response.status_code == 409:
                raise ClickException("Hub conflict. Review the lane position or saved operation ID before retrying.")
            if not response.is_success:
                raise ClickException(f"Hub research request failed (HTTP {response.status_code}).")
            return response.json()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError):
            raise ClickException("Hub research request failed. No receipt was received.") from None


def _question() -> str:
    text = prompt("Research question", hide_input=True) if sys.stdin.isatty() else sys.stdin.read()
    text = text.strip()
    if not text:
        raise ClickException("Supply a research question on standard input.")
    return text


def sources(agent_id: UUID = Option(..., "--agent-id")) -> None:
    """List granted sources, collection and search rights, page positions and outstanding gaps."""
    _json(ResearchHub.selected().request(f"/v1/research/{agent_id}/sources"))


def sync(
    agent_id: UUID = Option(..., "--agent-id"),
    source_id: UUID = Option(..., "--source-id"),
    lane: Lane = Option(..., "--lane", help="Select history or changes. Each invocation imports one page."),
) -> CommandPlan:
    """Resume one selected archive lane from the Hub's current position."""
    def execute() -> None:
        hub = ResearchHub.selected()
        path = f"/v1/research/{agent_id}/sources"
        inventory = hub.request(path)
        source = next((s for s in inventory["sources"] if s["source_id"] == str(source_id)), None)
        if source is None or not source["collect"] or not source["archive"]:
            raise ClickException("This source is unavailable for archival collection.")
        checkpoint = source["lanes"].get(lane.value)
        if lane is Lane.changes and checkpoint is None:
            raise ClickException("Resume history until the Hub provides a changes position.")
        payload = {"lane": lane.value, "position": checkpoint["position"] if checkpoint else None}
        _json(hub.request(f"{path}/{source_id}/sync", payload))

    return Plan(execute, {"agent_id": str(agent_id), "source_id": str(source_id), "lane": lane.value, "pages": 1})


def read(agent_id: UUID = Option(..., "--agent-id"), source_id: UUID = Option(..., "--source-id")) -> None:
    """Read one non-archivable source page privately. Supply the question on stdin."""
    hub = ResearchHub.selected()
    _json(hub.request(f"/v1/research/{agent_id}/sources/{source_id}/read", {"question": _question()}))


def ask(
    agent_id: UUID = Option(..., "--agent-id"),
    source_id: list[UUID] = Option([], "--source-id", help="Repeat to restrict the Hub's eligible sources."),
    audience: Audience = Option(Audience.private, "--audience"),
    mode: Mode = Option(Mode.excerpts, "--mode", help="Synthesis uses the granted model processor."),
    history: bool = Option(True, "--history/--current", help="Include eligible historical revisions."),
    per_source: int = Option(3, "--per-source", min=1, max=10),
    save: bool = Option(False, "--save", help="Save a private brief. Requires --operation-id."),
    operation_id: UUID | None = Option(None, "--operation-id", help="Reuse for the identical saved request only."),
) -> CommandPlan:
    """Ask from authorized archives using a hidden prompt or stdin. Never sends a message."""
    if save and (audience is not Audience.private or operation_id is None):
        raise ClickException("--save requires --audience private and an explicit --operation-id.")
    options = {
        "audience": audience.value,
        "mode": mode.value,
        "source_ids": [str(s) for s in source_id] or None,
        "history": history,
        "per_source": per_source,
        "save": save,
    }

    def execute() -> None:
        hub = ResearchHub.selected()
        body = {**options, "operation_id": str(operation_id or uuid4()), "question": _question()}
        result = hub.request(f"/v1/research/{agent_id}/answers", body)
        result.pop("title", None)  # Saved titles contain the original question.
        _json(result)

    return Plan(execute, {"agent_id": str(agent_id), **options})


def briefs(
    agent_id: UUID = Option(..., "--agent-id"),
    before: UUID | None = Option(None, "--before", help="The previous page's next_before value."),
    size: int = Option(10, "--size", min=1, max=50),
) -> None:
    """List one page of the signed-in recipient's private brief pointers."""
    path = f"/v1/briefs/{agent_id}?size={size}"
    _json(ResearchHub.selected().request(f"{path}&before={before}" if before else path))


def open_brief(agent_id: UUID = Option(..., "--agent-id"), brief_id: UUID = Option(..., "--brief-id")) -> None:
    """Open one private brief without marking it read or dispatching it."""
    result = ResearchHub.selected().request(f"/v1/briefs/{agent_id}/{brief_id}")
    result["brief"].pop("title", None)
    _json(result)


def register_research(registry: CommandRegistry) -> None:
    from marvain_cli.research_bindings import research_bindings

    view = required_policy(supports_json=True)
    change = required_policy(supports_json=True, mutates_state=True)
    register_group_commands(
        registry,
        "research",
        "Inspect granted coverage, resume an import, ask a question or open a private brief.",
        [
            ("sources", sources, view),
            ("sync", sync, change, apply_plan),
            ("read", read, view),
            ("ask", ask, change, apply_plan),
            ("briefs", briefs, view),
            ("open", open_brief, view),
            ("bindings", research_bindings, change, apply_plan),
        ],
    )
