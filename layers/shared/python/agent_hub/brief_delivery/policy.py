"""Private delivery decisions. Only the owning archive supplies audience and urgency evidence."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from typing import Any, Literal
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool, model_validator

Channel = Literal["inbox", "dot", "email", "slack", "satellite", "sms", "push"]
EXTERNAL = frozenset({"email", "slack", "sms", "push"})


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Destination(Contract):
    channel: Channel
    enrollment_id: UUID | None = None
    integration_account_id: UUID | None = None
    allow_title: StrictBool = False
    receive_full_copy: StrictBool = False

    @model_validator(mode="after")
    def require_binding(self) -> Destination:
        if (self.channel in EXTERNAL) != (self.enrollment_id is not None):
            raise ValueError("Only external channels require an enrolled recipient")
        if (self.channel in {"email", "slack", "sms"}) != (self.integration_account_id is not None):
            raise ValueError("Only email, Slack and SMS require an integration account")
        if self.allow_title and self.channel not in {"email", "dot"}:
            raise ValueError("Titles are limited to private email and Dot previews")
        if self.receive_full_copy and self.channel not in {"email", "slack"}:
            raise ValueError("Full copies require a private mailbox or direct message")
        if self.allow_title and self.receive_full_copy:
            raise ValueError("Full copies require a discreet notification")
        return self


class Preferences(Contract):
    timezone: str
    quiet_start: str | None = Field(pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    quiet_end: str | None = Field(pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    silence: StrictBool
    allow_material_changes: StrictBool
    destinations: list[Destination]

    @model_validator(mode="after")
    def validate_settings(self) -> Preferences:
        try:
            ZoneInfo(self.timezone)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError("Provide an IANA time zone") from exc
        if (self.quiet_start is None) != (self.quiet_end is None) or (
            self.quiet_start is not None and self.quiet_start == self.quiet_end
        ):
            raise ValueError("Provide two distinct quiet hours or clear both")
        channels = {item.channel for item in self.destinations}
        if len(channels) != len(self.destinations):
            raise ValueError("Each channel requires one explicit destination")
        return self

    def destination(self, channel: Channel) -> Destination | None:
        return next((item for item in self.destinations if item.channel == channel), None)


class Action(Contract):
    operation_id: UUID
    revision: int = Field(ge=0)
    action: Literal["read", "dismiss", "defer", "resume", "complete", "too_early", "too_late", "well_timed"]
    until: AwareDatetime | None = None

    @model_validator(mode="after")
    def check_defer(self) -> Action:
        if (self.action == "defer") != (self.until is not None):
            raise ValueError("Only defer requires a timestamp with offset")
        return self


class TimingChoice(Contract):
    """Explicit opt-in for the recipient to extend quiet hours after giving feedback."""

    feedback_id: UUID
    preference_revision: int = Field(ge=1)
    quiet_start: str = Field(pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    quiet_end: str = Field(pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")

    def apply(self, settings: Preferences, feedback: str) -> Preferences:
        if feedback not in {"too_early", "too_late"} or self.quiet_start == self.quiet_end:
            raise ValueError("Choose distinct quiet hours after early or late feedback.")
        if settings.quiet_start is not None:
            # Anchor one endpoint and compare durations on the local 24-hour clock, including overnight spans.
            if feedback == "too_early" and settings.quiet_start != self.quiet_start:
                raise ValueError("Keep the current start and choose a later end.")
            if feedback == "too_late" and settings.quiet_end != self.quiet_end:
                raise ValueError("Keep the current end and choose an earlier start.")

            def duration(start: str, end: str) -> int:
                a, b = time.fromisoformat(start), time.fromisoformat(end)
                return ((b.hour - a.hour) * 60 + b.minute - a.minute) % (24 * 60)

            if duration(self.quiet_start, self.quiet_end) < duration(settings.quiet_start, settings.quiet_end):
                raise ValueError("This would shorten quiet hours. Use delivery preferences to change them.")
        return settings.model_copy(update={"quiet_start": self.quiet_start, "quiet_end": self.quiet_end})


class Dispatch(Contract):
    operation_id: UUID
    revision: int = Field(ge=0)
    preference_revision: int = Field(ge=0)
    channel: Channel


@dataclass(frozen=True)
class Decision:
    outcome: Literal["suppressed", "outstanding", "eligible"]
    reason: str


def instant(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None
    result = value if isinstance(value, datetime) else datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError("Delivery evidence requires an explicit time zone")
    return result.astimezone(UTC)


def quiet_window(settings: Preferences, now: datetime) -> tuple[datetime, datetime] | None:
    if settings.quiet_start is None:
        return None
    zone = ZoneInfo(settings.timezone)
    local = now.astimezone(zone)
    start = datetime.combine(local.date(), time.fromisoformat(settings.quiet_start), tzinfo=zone)
    end = datetime.combine(local.date(), time.fromisoformat(settings.quiet_end), tzinfo=zone)
    if end < start:
        if local < end:
            start -= timedelta(days=1)
        else:
            end += timedelta(days=1)
    # Keep both occurrences of the end hour quiet on a daylight-saving rollback.
    start = start.astimezone(UTC)
    end = end.replace(fold=1).astimezone(UTC)
    return (start, end) if start <= now < end else None


def decide(
    *,
    brief: dict[str, Any],
    state: dict[str, Any],
    settings: Preferences | None,
    channel: Channel,
    now: datetime,
) -> Decision:
    """Make one decision for the requested channel. Never reroute after a denial."""
    if brief.get("completed_at") or state["closed_at"]:
        return Decision("suppressed", "retired")
    if state["read_at"]:
        return Decision("suppressed", "already_read")
    if settings is None:
        return Decision("outstanding", "preferences_missing")
    if settings.silence:
        return Decision("suppressed", "silent")
    if channel not in brief["allowed_channels"]:
        return Decision("suppressed", "channel_forbidden")
    target = settings.destination(channel)
    if target is None:
        return Decision("outstanding", "destination_not_enrolled")
    if channel != "inbox" and brief["existence_sensitive"]:
        return Decision("suppressed", "existence_private")
    if target.receive_full_copy:
        if channel not in brief["allowed_full_channels"]:
            return Decision("suppressed", "full_copy_forbidden")
        if brief.get("audience") in {"shared", "team"}:
            return Decision("suppressed", "audience_not_private")
        if channel == "slack" and len(brief["body"]) > 3000:
            return Decision("outstanding", "slack_section_too_long")
    if channel == "satellite" and brief.get("audience") != "private":
        return Decision("suppressed", "audience_not_private")

    quiet = quiet_window(settings, now)
    until = instant(state["deferred_until"])
    held = until is not None and now < until
    last = instant(state["last_offered_at"])
    if not quiet and not held and not last:
        return Decision("eligible", "available")
    reason = "deferred" if held else "quiet_hours" if quiet else "no_response"
    changed = instant(brief.get("material_change_at"))
    old = instant(brief.get("previous_deadline_at"))
    deadline = instant(brief.get("deadline_at"))
    if not (settings.allow_material_changes and changed and old and deadline):
        return Decision("suppressed", reason)
    if not (changed <= now < deadline < old):
        return Decision("suppressed", reason)
    if last and changed <= last:
        return Decision("suppressed", reason)
    if held and (changed <= instant(state["deferred_at"]) or deadline > until):
        return Decision("suppressed", reason)
    if quiet and (changed < quiet[0] or deadline > quiet[1]):
        return Decision("suppressed", reason)
    return Decision("eligible", "earlier_deadline")


def recommend(brief: dict[str, Any], decisions: dict[str, dict[str, Any]], now: datetime) -> dict[str, str]:
    """Surface one suggestion without reserving, sending or authorizing a destination."""
    eligible = {channel for channel, item in decisions.items() if item["outcome"] == "eligible"}
    if not eligible or brief["existence_sensitive"]:
        return {"channel": "inbox", "reason": "keep_private"}
    deadline = instant(brief.get("deadline_at"))
    advanced = any(decisions[c]["reason"] == "earlier_deadline" for c in eligible)
    if not deadline or deadline <= now:
        return {"channel": "inbox", "reason": "no_pending_deadline"}
    # A time-sensitive notice should reveal as little as possible. Never suggest copying a full brief.
    for channel in ("push", "sms", "dot", "slack", "email"):
        if channel in eligible and not decisions[channel]["full_copy"]:
            return {"channel": channel, "reason": "earlier_deadline" if advanced else "pending_deadline"}
    return {"channel": "inbox", "reason": "no_discreet_notice"}


def preview(brief: dict[str, Any], destination: Destination, reason: str) -> str:
    """Lock screens, unknown audiences and sensitive subjects never get free-form text."""
    if destination.allow_title and not brief["sensitive"] and brief.get("audience") == "private":
        return "Marvain — " + " ".join(brief["title"].split())
    if reason == "earlier_deadline" and not brief["sensitive"]:
        return "Please check Marvain before the new deadline."
    return "Please check your private Marvain inbox."
