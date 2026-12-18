"""Guest invitation boundaries. No AWS, camera, microphone or inference calls."""
from __future__ import annotations

import importlib
import json
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch
from uuid import uuid4

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from fakes.hub_auth import HUB_AUTH_ENV
from livekit import api
from pydantic import ValidationError


@pytest.fixture
def guests(monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.syspath_prepend(str(root / "functions" / "hub_api"))
    monkeypatch.syspath_prepend(str(root / "layers" / "shared" / "python"))
    with patch.dict(os.environ, HUB_AUTH_ENV, STAGE="test", DB_RESOURCE_ARN="test-resource",
                    DB_SECRET_ARN="test-secret", DB_NAME="test"), patch("boto3.client"):
        with patch.dict(sys.modules):
            module = importlib.import_module("guest_routes")
            db = Mock()
            monkeypatch.setattr(module, "_get_db", lambda: db)
            yield module


@pytest.mark.parametrize("hear,see,sources", [
    (False, False, None), (True, False, ["microphone"]), (False, True, ["camera"]),
    (True, True, ["microphone", "camera"]),
])
def test_separate_media_grants(guests, monkeypatch, hear, see, sources):
    secret = secrets.token_hex(32)
    monkeypatch.setattr(guests, "_require_livekit_config", lambda: ("wss://example.test", "unit", secret))
    invitation = {"invitation_id": str(uuid4()), "hear": hear, "see": see,
                  "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()}
    verifier = api.TokenVerifier("unit", secret)
    host = verifier.verify(guests._media(invitation, host=True)["token"]).video
    guest = verifier.verify(guests._media(invitation, host=False)["token"]).video
    assert host.room == guest.room == "marvain-guest-" + invitation["invitation_id"]
    assert host.can_publish_sources == sources
    assert host.can_publish is bool(sources)
    assert guest.can_subscribe is bool(sources)
    assert not (host.can_subscribe or host.can_publish_data or guest.can_publish or guest.can_publish_data)
    assert not guest.room_admin and not guest.can_update_own_metadata


def test_deny_unspecified_or_excess_permissions(guests):
    base = {"request_id": uuid4(), "token_id": uuid4(), "speak": False, "hear": False, "see": False}
    for change in ({}, {"speak": True}, {"hear": True, "voice": "apollo"}, {"see": "true"},
                   {"see": True, "read_memory": True}, {"speak": True, "voice": "unlisted"}):
        with pytest.raises(ValidationError):
            guests.Invitation(**{**base, **change})
    with pytest.raises(HTTPException):
        guests._require_speaker({"status": "joined", "speak": False})
    with pytest.raises(HTTPException):
        guests._require_speaker({"status": "invited", "speak": True})


def test_no_guest_connection_without_live_grants(guests):
    capture = Mock(side_effect=HTTPException(403))
    row = {"user_id": str(uuid4()), "cognito_sub": "unit", "invitation": json.dumps({
        "speak": True, "hear": True, "see": False,
    })}
    assert guests._permitted([row], capture) == []
    assert capture.call_args.kwargs["visual"] is True
    with pytest.raises(HTTPException):
        guests._authorized(row, capture)


def test_revoked_guest_cannot_request_speech(guests, monkeypatch):
    app = FastAPI()
    app.include_router(guests.build_guest_router(session_for_user=Mock(), authorize_capture=Mock()))
    identity = Mock(token_id=str(uuid4()))
    app.dependency_overrides[guests._identity] = lambda: identity
    db = guests._get_db()
    db.query.return_value = []
    signal = AsyncMock()
    monkeypatch.setattr(guests, "_signal", signal)
    response = TestClient(app).post(f"/v1/guest/{uuid4()}/invitations/{uuid4()}/speech",
                                    json={"text": "Hello", "request_id": str(uuid4())})
    assert response.status_code == 403
    assert db.query.call_args.args[1]["token"] == identity.token_id
    signal.assert_not_called()


def test_replay_returns_original_event_without_new_playback(guests, monkeypatch):
    app = FastAPI()
    app.include_router(guests.build_guest_router(session_for_user=Mock(), authorize_capture=Mock()))
    app.dependency_overrides[guests._identity] = lambda: Mock(token_id=str(uuid4()))
    signal = AsyncMock()
    monkeypatch.setattr(guests, "_signal", signal)
    eid, rid = str(uuid4()), str(uuid4())
    row = {"session_id": str(uuid4()), "user_id": str(uuid4()), "cognito_sub": "unit",
           "invitation": json.dumps({"status": "joined", "speak": True, "hear": False, "see": False})}
    prior = {"event_id": eid, "delivery": "played", "text": "Hello"}
    guests._get_db().query.side_effect = [[row], [prior], [row], [prior]]
    path = f"/v1/guest/{uuid4()}/invitations/{uuid4()}/speech"
    client = TestClient(app)
    assert client.post(path, json={"request_id": rid, "text": "Hello"}).json() == {
        "request_id": rid, "event_id": eid, "delivery": "played",
    }
    assert client.post(path, json={"request_id": rid, "text": "Changed"}).status_code == 409
    signal.assert_not_called()
