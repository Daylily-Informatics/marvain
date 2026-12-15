"""Offline examples of the recipient delivery contract. No real credentials or network calls."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser
from uuid import uuid4

import pytest
from pydantic import ValidationError

from agent_hub.brief_delivery import transports
from agent_hub.brief_delivery.policy import Action, Destination, Dispatch, Preferences, TimingChoice, decide, preview, recommend
from agent_hub.brief_delivery.service import dispatch
from agent_hub.brief_delivery.store import Inbox, register_brief

NOW = datetime(2026, 11, 2, 7, 30, tzinfo=UTC)
CHANNELS = ("inbox", "dot", "satellite", "sms", "slack", "email", "push")


def target(channel, **options):
    if channel in {"slack", "email", "sms", "push"}:
        options["enrollment_id"] = uuid4()
    if channel in {"slack", "email", "sms"}:
        options["integration_account_id"] = uuid4()
    return Destination(channel=channel, **options)


def fixture(channel, **options):
    settings = Preferences(
        timezone="America/Los_Angeles",
        quiet_start=None,
        quiet_end=None,
        silence=False,
        allow_material_changes=True,
        destinations=[target(channel, **options)],
    )
    return {
        "brief": {
            "brief_id": str(uuid4()),
            "allowed_channels": CHANNELS,
            "allowed_full_channels": ["email", "slack"],
            "sensitive": True,
            "existence_sensitive": False,
            "title": "Confidential title",
            "body": "Confidential passage",
            "audience": "private",
        },
        "state": {
            "revision": 1,
            "read_at": None,
            "deferred_at": None,
            "deferred_until": None,
            "closed_at": None,
            "last_offered_at": None,
        },
        "settings": settings,
        "channel": channel,
        "now": NOW,
    }


@pytest.mark.parametrize("channel", CHANNELS)
def test_every_channel_respects_current_grants_and_silence(channel):
    ctx = fixture(channel)
    assert decide(**ctx).outcome == "eligible"
    text = preview(ctx["brief"], ctx["settings"].destinations[0], "available")
    assert "Confidential" not in text
    ctx["settings"].silence = True
    assert decide(**ctx).reason == "silent"
    ctx["settings"].silence = False
    ctx["brief"]["allowed_channels"] = []
    assert decide(**ctx).reason == "channel_forbidden"
    ctx["brief"]["allowed_channels"] = CHANNELS
    ctx["settings"].destinations.clear()
    assert decide(**ctx).outcome == "outstanding"


@pytest.mark.parametrize("channel", CHANNELS)
def test_shared_deferral_and_retirement(channel):
    ctx = fixture(channel)
    ctx["state"].update(deferred_at=NOW - timedelta(hours=1), deferred_until=NOW + timedelta(hours=1))
    assert decide(**ctx).reason == "deferred"
    ctx["brief"].update(
        previous_deadline_at=NOW + timedelta(hours=5),
        deadline_at=NOW + timedelta(minutes=30),
        material_change_at=NOW - timedelta(minutes=5),
    )
    assert decide(**ctx).reason == "earlier_deadline"
    ctx["state"]["last_offered_at"] = NOW
    assert decide(**ctx).outcome == "suppressed"
    ctx["brief"]["completed_at"] = NOW
    assert decide(**ctx).reason == "retired"


def test_routine_brief_stays_private_and_deadline_suggestion_cannot_expand_access():
    brief = fixture("sms")["brief"]
    choices = {
        "push": {"outcome": "suppressed", "reason": "silent", "full_copy": False},
        "email": {"outcome": "eligible", "reason": "available", "full_copy": True},
        "sms": {"outcome": "eligible", "reason": "available", "full_copy": False},
    }
    assert recommend(brief, choices, NOW)["channel"] == "inbox"
    brief["deadline_at"] = NOW + timedelta(hours=1)
    assert recommend(brief, choices, NOW)["channel"] == "sms"
    brief["existence_sensitive"] = True
    assert recommend(brief, choices, NOW)["channel"] == "inbox"


def test_quiet_hours_span_midnight_and_require_a_real_change():
    ctx = fixture("sms")
    ctx["settings"].quiet_start = "22:00"
    ctx["settings"].quiet_end = "07:00"
    assert decide(**ctx).reason == "quiet_hours"
    ctx["brief"].update(
        deadline_at=NOW + timedelta(minutes=5),
        previous_deadline_at=NOW + timedelta(minutes=5),
        material_change_at=NOW - timedelta(minutes=5),
    )
    assert decide(**ctx).outcome == "suppressed"
    ctx["brief"]["previous_deadline_at"] = NOW + timedelta(days=1)
    assert decide(**ctx).reason == "earlier_deadline"
    ctx["settings"].silence = True
    assert decide(**ctx).reason == "silent"


@pytest.mark.parametrize(
    ("feedback", "start", "end", "hour"),
    [("too_early", "22:00", "08:00", 15), ("too_late", "21:00", "07:00", 5)],
)
def test_explicit_feedback_changes_future_offers_across_channels(feedback, start, end, hour):
    ctx = fixture("inbox")
    ctx["now"] = NOW.replace(hour=hour)
    settings = ctx["settings"]
    settings.quiet_start = "22:00"
    settings.quiet_end = "07:00"
    settings.destinations.append(target("push"))
    choice = TimingChoice(feedback_id=uuid4(), preference_revision=2, quiet_start=start, quiet_end=end)
    assert decide(**ctx).outcome == "eligible"
    updated = choice.apply(settings, feedback)
    assert (settings.quiet_start, settings.quiet_end) == ("22:00", "07:00")
    assert updated.destinations == settings.destinations
    assert updated.allow_material_changes == settings.allow_material_changes
    ctx["settings"] = updated
    for channel in ("inbox", "push"):
        ctx["channel"] = channel
        assert decide(**ctx).reason == "quiet_hours"


def test_feedback_cannot_shorten_hours_infer_a_time_or_clear_silence():
    settings = fixture("inbox")["settings"]
    settings.silence = True
    with pytest.raises(ValidationError):
        TimingChoice(feedback_id=uuid4(), preference_revision=1, quiet_end="06:00")
    choice = TimingChoice(feedback_id=uuid4(), preference_revision=1, quiet_start="23:00", quiet_end="06:00")
    assert choice.apply(settings, "too_late").silence
    settings.quiet_start, settings.quiet_end = "22:00", "06:00"
    with pytest.raises(ValueError, match="shorten"):
        choice.apply(settings, "too_late")
    with pytest.raises(ValueError, match="current start"):
        choice.apply(settings, "too_early")
    with pytest.raises(ValueError, match="early or late"):
        choice.apply(settings, "well_timed")


def test_listener_changes_audience_before_offer():
    ctx = fixture("satellite")
    assert decide(**ctx).outcome == "eligible"
    ctx["brief"]["audience"] = "shared"
    assert decide(**ctx).reason == "audience_not_private"
    ctx = fixture("dot", allow_title=True)
    ctx["brief"]["sensitive"] = False
    assert "Confidential title" in preview(ctx["brief"], ctx["settings"].destinations[0], "available")
    ctx["brief"]["audience"] = "shared"
    assert "Confidential title" not in preview(ctx["brief"], ctx["settings"].destinations[0], "available")
    ctx["brief"]["existence_sensitive"] = True
    assert decide(**ctx).reason == "existence_private"


def test_retired_phone_is_not_replaced_implicitly(monkeypatch):
    mobile = target("push")
    monkeypatch.setenv("MARVAIN_BRIEF_PUSH_ENDPOINT_ARN", "retired")
    monkeypatch.setenv("MARVAIN_BRIEF_PUSH_SECRET_ARN", "fixture")
    agent = str(uuid4())
    binding = {
        "channel": "push",
        "principal": "owner",
        "agent_id": agent,
        "enrollment_id": str(mobile.enrollment_id),
        "state": "retired",
        "destination": "retired",
    }
    monkeypatch.setattr(transports, "_secret", lambda arn: {"brief_recipient": binding})
    with pytest.raises(transports.Unavailable, match="retired"):
        transports.prepare(None, agent_id=agent, principal="owner", target=mobile, operation_id=uuid4())


@pytest.mark.parametrize("channel", CHANNELS)
def test_full_copy_requires_authority(channel):
    if channel not in {"email", "slack"}:
        with pytest.raises(ValidationError):
            target(channel, receive_full_copy=True)
        return
    ctx = fixture(channel, receive_full_copy=True)
    assert decide(**ctx).outcome == "eligible"
    ctx["brief"]["allowed_full_channels"] = []
    assert decide(**ctx).reason == "full_copy_forbidden"


@pytest.mark.parametrize("channel", ["email", "slack"])
def test_no_full_copy_in_notification_text(monkeypatch, channel):
    import base64

    captured = {}

    def post(url, **kwargs):
        captured.update(kwargs["json"])
        return {"ok": True, "ts": "timestamp", "id": "receipt"}

    monkeypatch.setattr(transports, "_post", post)
    monkeypatch.setattr(transports, "refresh_gmail_access_token", lambda gmail: "test")
    keys = dict.fromkeys(("bot_token", "refresh_token", "client_id", "client_secret"), "test")
    keys["user_email"] = "sender@example.invalid"
    destination = "recipient@example.invalid" if channel == "email" else "DTEST"
    transport = transports.Transport(channel, destination, "https://hub.invalid", keys)
    transports.send(transport, message="Open Marvain", agent_id=str(uuid4()), brief_id=str(uuid4()), full_copy="private")
    if channel == "email":
        email = BytesParser(policy=policy.default).parsebytes(base64.urlsafe_b64decode(captured["raw"]))
        assert "private" not in email["Subject"] and "private" not in email.get_body().get_content()
        assert next(email.iter_attachments()).get_content().strip() == "private"
    else:
        assert "private" not in captured["text"]
        assert captured["blocks"][1]["text"]["text"] == "private"


def test_dispatch_replay_never_resends_and_feedback_is_not_read(monkeypatch):
    from unittest.mock import Mock

    ctx = fixture("sms")
    db = Mock()
    inbox = Inbox(db, str(uuid4()), "owner")
    brief_id = ctx["brief"]["brief_id"]
    command = Dispatch(operation_id=uuid4(), revision=1, preference_revision=2, channel="sms")
    db.query.side_effect = [
        [{"revision": 2, "settings": ctx["settings"].model_dump_json()}],
        [ctx["state"]],
        [],
        [{"outcome": "reserved"}],
        [{"outcome": "accepted"}],
        [{"revision": 2, "settings": ctx["settings"].model_dump_json()}],
        [{**ctx["state"], "revision": 2}],
        [{"operation": "dispatch", "channel": "sms", "preference_revision": 2, "outcome": "accepted"}],
        [{**ctx["state"], "revision": 2}],
        [],
        [{"reason": "timing_feedback"}],
    ]
    sender = Mock(return_value="receipt")
    monkeypatch.setattr(transports, "prepare", Mock())
    monkeypatch.setattr(transports, "send", sender)
    for _ in range(2):
        response = dispatch(inbox, brief_id=brief_id, command=command, open_current=lambda: ctx["brief"])
        assert response["receipt"]["outcome"] == "accepted"
    sender.assert_called_once()
    db.execute.reset_mock()
    feedback = Action(operation_id=uuid4(), revision=2, action="too_late")
    assert inbox.act(brief_id, feedback)["reason"] == "timing_feedback"
    db.execute.assert_not_called()


def test_dot_offer_contains_only_a_pointer_to_the_signed_in_recipient_view():
    from unittest.mock import Mock

    ctx = fixture("dot")
    db = Mock()
    inbox = Inbox(db, str(uuid4()), "owner")
    brief_id = ctx["brief"]["brief_id"]
    command = Dispatch(operation_id=uuid4(), revision=1, preference_revision=2, channel="dot")
    db.query.side_effect = [
        [{"revision": 2, "settings": ctx["settings"].model_dump_json()}],
        [ctx["state"]],
        [],
        [{"outcome": "offered"}],
    ]
    result = dispatch(inbox, brief_id=brief_id, command=command, open_current=lambda: ctx["brief"])
    assert result["offer"]["open_fragment"] == f"#agent={inbox.agent_id}&brief={brief_id}"
    assert "Confidential" not in str(result["offer"])
    assert "body" not in result["offer"]


def test_registration_is_scoped_and_stays_in_owner_transaction():
    from unittest.mock import Mock

    db = Mock()
    agent, brief = str(uuid4()), str(uuid4())
    register_brief(db, agent_id=agent, principal="recipient", brief_id=brief, transaction_id="write")
    call = db.execute.call_args
    assert call.args[1] == {"agent": agent, "principal": "recipient", "brief": brief}
    assert call.kwargs["transaction_id"] == "write"
