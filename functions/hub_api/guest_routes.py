"""Session-scoped, named AI guests. A guest never joins the host's LiveKit room."""
from __future__ import annotations

import asyncio
import json
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal, get_args
from uuid import UUID, uuid4

from agent_hub.auth import AuthenticatedAgent, AuthenticatedUser, authenticate_agent_token, require_scope
from agent_hub.semantic_outbox import enqueue_semantic_graph
from agent_hub.semantic_tapdb import (
    EXTERNAL_REFERENCE_TEMPLATE, TEMPLATE_CODES, GraphLinkWrite, GraphObjectRef, GraphObjectWrite,
)
from api_app import _get_db, _require_agent_role, _require_livekit_config, _scene_for_session, get_device, get_user
from browser_activation import browser_route
from fastapi import APIRouter, Depends, HTTPException, Response, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from livekit import api
from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

Voice = Literal["apollo", "athena", "odysseus", "theia"]
VOICES = get_args(Voice)
_guest_bearer = HTTPBearer(scheme_name="GuestAgent")


class Invitation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: UUID
    token_id: UUID
    speak: StrictBool
    hear: StrictBool
    see: StrictBool
    voice: Voice | None = None

    @model_validator(mode="after")
    def valid_grants(self):
        if not (self.speak or self.hear or self.see):
            raise ValueError("Choose a permission for this guest")
        if self.speak != (self.voice is not None):
            raise ValueError("Select a voice only for a speaking guest")
        return self


class Speech(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    request_id: UUID
    text: str = Field(min_length=1, max_length=500)


class Playback(BaseModel):
    model_config = ConfigDict(extra="forbid")
    delivery: Literal["played", "interrupted", "failed"]


@contextmanager
def _transaction(db):
    tx = db.begin()
    try:
        yield tx
    except Exception:
        db.rollback(tx)
        raise
    else:
        db.commit(tx)


def _identity(target_agent_id: UUID, credential: HTTPAuthorizationCredentials = Security(_guest_bearer)):
    identity = authenticate_agent_token(_get_db(), credential.credentials, target_agent_id=str(target_agent_id))
    if identity is None:
        raise HTTPException(401, "Invalid or expired guest login")
    if identity.scopes != ["live_guest"] or len(identity.allowed_spaces) != 1:
        raise HTTPException(403, "A dedicated, single-space guest login is required")
    return identity


def _room_id(invitation_id: str) -> str:
    return f"marvain-guest-{invitation_id}"


def _media(invite: dict, *, host: bool) -> dict:
    url, key, secret = _require_livekit_config()
    iid = invite["invitation_id"]
    sources = [src for flag, src in (("hear", "microphone"), ("see", "camera")) if invite[flag]]
    identity = ("host:" if host else "guest:") + iid
    grants = api.VideoGrants(
        room=_room_id(iid), room_join=True, room_create=False, room_admin=False,
        can_publish=host and bool(sources), can_publish_sources=sources if host and sources else None,
        can_publish_data=False, can_subscribe=not host and bool(sources), can_update_own_metadata=False,
    )
    ttl = min(timedelta(minutes=5), datetime.fromisoformat(invite["expires_at"]) - datetime.now(timezone.utc))
    if ttl.total_seconds() <= 0:
        raise HTTPException(403, "Guest login expired")
    jwt = api.AccessToken(key, secret).with_identity(identity).with_grants(grants).with_ttl(ttl).to_jwt()
    return {"url": url, "token": jwt, "host_identity": "host:" + iid, "guest_identity": "guest:" + iid}


async def _signal(room: str, payload: dict) -> None:
    url, key, secret = _require_livekit_config()
    async with api.LiveKitAPI(url, key, secret) as lk:
        await lk.room.send_data(api.SendDataRequest(
            room=room, data=json.dumps(payload).encode(), topic="marvain.guest", kind=api.DataPacket.RELIABLE,
        ))


async def _close_room(iid: str) -> None:
    url, key, secret = _require_livekit_config()
    async with api.LiveKitAPI(url, key, secret) as lk:
        try:
            await lk.room.delete_room(api.DeleteRoomRequest(room=_room_id(iid)))
        except api.TwirpError as exc:
            if exc.code != api.TwirpErrorCode.NOT_FOUND:
                raise


# The invitation is transport state, scoped to the actual session owner and
# exact credential. Never return the credential, user or primary room to guests.
_CREDENTIAL = """
    JOIN agents a ON a.agent_id=s.agent_id AND NOT a.disabled AND a.lifecycle_state='active'
    JOIN spaces sp ON sp.agent_id=a.agent_id AND sp.space_id=s.space_id AND NOT sp.privacy_mode
        AND sp.lifecycle_state='active' AND sp.disabled_at IS NULL
    JOIN users u ON u.user_id::text=s.metadata->>'actor_id' AND s.metadata->>'actor_type'='user'
    JOIN agent_memberships m ON m.agent_id=a.agent_id AND m.user_id=u.user_id
        AND m.revoked_at IS NULL AND m.role IN ('owner','admin')
    JOIN agent_tokens t ON t.issuer_agent_id=a.agent_id AND t.created_by_user_id=u.user_id
        AND t.scopes='["live_guest"]'::jsonb AND t.allowed_spaces=jsonb_build_array(s.space_id::text)
        AND t.revoked_at IS NULL AND t.expires_at>now()
    JOIN agents g ON g.agent_id=t.target_agent_id AND g.agent_id<>a.agent_id
        AND NOT g.disabled AND g.lifecycle_state='active'
    JOIN agent_memberships gm ON gm.agent_id=g.agent_id AND gm.user_id=u.user_id
        AND gm.revoked_at IS NULL AND gm.role IN ('owner','admin')
"""
_ACTIVE = """
    SELECT s.session_id::text AS session_id, s.space_id::text AS space_id, s.agent_id::text AS agent_id,
           s.status, s.livekit_room, u.user_id::text AS user_id, u.cognito_sub,
           i.event_id::text AS invitation_id, i.payload::text AS invitation
    FROM sessions s
""" + _CREDENTIAL + """
    JOIN events i ON i.session_id=s.session_id AND i.agent_id=s.agent_id AND i.space_id=s.space_id
        AND i.type='guest.invitation' AND i.lifecycle_state='active' AND i.payload->>'token_id'=t.token_id::text
        AND i.payload->>'target_agent_id'=g.agent_id::text AND i.payload->>'status' IN ('invited','joined')
    WHERE s.status='active'
"""


def _registrations(db, sid: str, tx=None):
    rows = db.query("""
        SELECT t.token_id::text AS token_id, g.agent_id::text AS target_agent_id, g.name,
               t.name AS login, t.expires_at::text AS expires_at
        FROM sessions s
    """ + _CREDENTIAL + " WHERE s.session_id=:sid::uuid AND s.status='active' ORDER BY g.name,t.created_at",
        {"sid": sid}, transaction_id=tx)
    for row in rows:
        row["expires_at"] = datetime.fromisoformat(row["expires_at"]).isoformat()
    return rows


def _public(invite):
    return {k: invite[k] for k in (
        "invitation_id", "name", "voice", "speak", "hear", "see", "expires_at", "status",
    )}


def _authorized(row, authorize_capture):
    owner = AuthenticatedUser(user_id=row["user_id"], cognito_sub=row["cognito_sub"], email=None)
    invite = json.loads(row["invitation"])
    _authorize_grants(_get_db(), owner, row, invite, authorize_capture)
    return invite, owner


def _authorize_grants(db, owner, session, invite, authorize_capture):
    # Live audio and video both expose raw media. Submitted utterances are
    # attributed text and must independently satisfy that retention policy.
    if invite["hear"] or invite["see"]:
        authorize_capture(db, user=owner, session=session, visual=True)
    if invite["speak"]:
        authorize_capture(db, user=owner, session=session, visual=False)


def _active(db, iid, authorize_capture, *, guest: AuthenticatedAgent | None = None,
            worker_scope: tuple[str, str] | None = None, tx=None):
    params = {"iid": str(iid)}
    predicate = " AND i.event_id=:iid::uuid"
    if guest is not None:
        params["token"] = guest.token_id
        predicate += " AND t.token_id=:token::uuid"
    elif worker_scope is not None:
        params["sid"], params["aid"] = worker_scope
        predicate += " AND s.session_id=:sid::uuid AND s.agent_id=:aid::uuid"
    else:
        raise ValueError("Missing guest or worker authority")
    rows = db.query(_ACTIVE + predicate + (" FOR UPDATE OF i" if tx else ""), params, transaction_id=tx)
    if not rows:
        raise HTTPException(403, "Invitation is unavailable")
    invite, owner = _authorized(rows[0], authorize_capture)
    return rows[0], invite, owner


def _audit_event(db, tx, session, event_id, kind, payload):
    return db.query("""
        INSERT INTO events(event_id, agent_id, space_id, session_id, type, payload)
        VALUES (:id::uuid,:aid::uuid,:space::uuid,:sid::uuid,:kind,:payload::jsonb)
        RETURNING created_at::text AS received_at
    """, {"id": event_id, "aid": session["agent_id"], "space": session["space_id"], "sid": session["session_id"],
          "kind": kind, "payload": json.dumps(payload)}, transaction_id=tx)[0]["received_at"]


def _speech_evidence(db, tx, row, invite, owner, eid, payload, received_at):
    """Keep the guest's statement attributed to its registered nonhuman identity."""
    scene, session = _scene_for_session(session_id=row["session_id"], agent_id=row["agent_id"])
    route, _ = browser_route(user=owner, agent_id=row["agent_id"], space_id=row["space_id"])
    policy = route.policy
    evidence = GraphObjectRef(key="evidence")
    target = invite["target_agent_id"]
    objects = (
        GraphObjectWrite("evidence", TEMPLATE_CODES["event_transcript"], f"guest-speech:{eid}", {
            "event_id": eid, "event_type": "guest.speech", "observed_at": payload["occurred_at"],
            "received_at": received_at, "detail": {k: v for k, v in payload.items() if k != "delivery"},
            "access_policy": policy.as_properties(),
        }, "recorded"),
        GraphObjectWrite("guest", EXTERNAL_REFERENCE_TEMPLATE, f"guest:{target}", {
            "root_euid": target, "external_identifier": {
                "system": "marvain-guest-agent", "target_euid": target, "href": None, "base_url": None,
                "graph_data_path": None, "object_detail_path_template": None, "auth_mode": "none",
            },
        }, "active"),
    )
    links = (
        GraphLinkWrite(evidence, GraphObjectRef(key="guest"), "has_external_reference"),
        GraphLinkWrite(evidence, GraphObjectRef(semantic_id=scene), "IN_SCENE"),
        GraphLinkWrite(evidence, GraphObjectRef(semantic_id=session), "IN_SESSION"),
        GraphLinkWrite(evidence, GraphObjectRef(semantic_id=policy.owner_principal_id), "OWNER_PRINCIPAL"),
        *(GraphLinkWrite(evidence, GraphObjectRef(semantic_id=reader), "READER_PRINCIPAL")
          for reader in policy.reader_principal_ids),
    )
    enqueue_semantic_graph(db, transaction_id=tx, agent_id=row["agent_id"], source_table="events",
                           source_id=eid, objects=objects, links=links, primary_key="evidence")


def _no_cache(response: Response):
    response.headers["Cache-Control"] = "no-store"


def build_guest_router(*, session_for_user, authorize_capture):
    router = APIRouter(tags=["Guest AIs"], dependencies=[Depends(_no_cache)])
    host_path = "/v1/sessions/{session_id}/guests"
    guest_path = "/v1/guest/{target_agent_id}/invitations"
    playback = "/v1/sessions/{session_id}/guests/{invitation_id}/speech/{event_id}"

    def host(session_id: UUID, user=Depends(get_user)):
        session = session_for_user(_get_db(), user=user, session_id=str(session_id))
        _require_agent_role(user=user, agent_id=session["agent_id"], required_role="admin")
        return session, user

    @router.get(host_path)
    def roster(auth=Depends(host)):
        session, _ = auth
        db = _get_db()
        sid = session["session_id"]
        return {"registrations": _registrations(db, sid), "voices": VOICES,
                "invitations": host_invitations(db, session, authorize_capture)}

    @router.post(host_path)
    def invite(body: Invitation, auth=Depends(host)):
        session, user = auth
        db = _get_db()
        sid = session["session_id"]
        fields = body.model_dump(mode="json")
        _authorize_grants(db, user, session, fields, authorize_capture)
        with _transaction(db) as tx:
            if not db.query("SELECT 1 FROM sessions WHERE session_id=:sid::uuid AND status='active' FOR UPDATE",
                            {"sid": sid}, transaction_id=tx):
                raise HTTPException(409, "Wait for the responder to be ready")
            registered = next((r for r in _registrations(db, sid, tx) if r["token_id"] == fields["token_id"]), None)
            if not registered:
                raise HTTPException(403, "No eligible guest login in this space")
            existing = db.query("""
                SELECT payload::text AS invitation FROM events
                WHERE session_id=:sid::uuid AND type='guest.invitation'
                  AND payload->>'request_id'=:rid
            """, {"sid": sid, "rid": fields["request_id"]}, transaction_id=tx)
            if existing:
                info = json.loads(existing[0]["invitation"])
                if info["status"] == "removed" or any(info[k] != v for k, v in fields.items()):
                    raise HTTPException(409, "This request has already been used")
            else:
                for row in db.query(_ACTIVE + " AND s.session_id=:sid::uuid", {"sid": sid}, transaction_id=tx):
                    other = json.loads(row["invitation"])
                    if other["target_agent_id"] == registered["target_agent_id"] or (
                        body.speak and other["voice"] == body.voice
                    ):
                        raise HTTPException(409, "That guest or voice is already in use")
                info = {**fields, **registered, "invitation_id": str(uuid4()), "status": "invited",
                        "invited_by": user.user_id}
                _audit_event(db, tx, session, info["invitation_id"], "guest.invitation", info)
            media = _media(info, host=True)
        return {"invitation": _public(info), "media": media}

    @router.post(host_path + "/{invitation_id}/remove")
    def remove(session_id: UUID, invitation_id: UUID, user=Depends(get_user)):
        # Withdrawal must still work when a grant is expired or privacy mode is on.
        return _withdraw(session_id=str(session_id), iid=str(invitation_id), uid=user.user_id)

    @router.get(guest_path)
    def invitations(guest=Depends(_identity)):
        rows = _get_db().query(_ACTIVE + " AND t.token_id=:tid::uuid", {"tid": guest.token_id})
        return {"invitations": _permitted(rows, authorize_capture)}

    @router.post(guest_path + "/{invitation_id}/join")
    def join(invitation_id: UUID, guest=Depends(_identity)):
        db = _get_db()
        iid = str(invitation_id)
        with _transaction(db) as tx:
            row, info, _ = _active(db, iid, authorize_capture, guest=guest, tx=tx)
            if info["status"] == "invited":
                db.execute("""UPDATE events SET payload=payload || '{"status":"joined"}'::jsonb
                              WHERE event_id=:id::uuid""", {"id": iid}, transaction_id=tx)
                _audit_event(db, tx, row, str(uuid4()), "guest.joined", {"invitation_id": iid, "name": info["name"]})
                info["status"] = "joined"
            media = _media(info, host=False)
        return {"invitation": _public(info), "media": media}

    @router.post(guest_path + "/{invitation_id}/leave")
    def leave(invitation_id: UUID, guest=Depends(_identity)):
        return _withdraw(iid=str(invitation_id), token_id=guest.token_id)

    @router.post(guest_path + "/{invitation_id}/speech")
    def speak(invitation_id: UUID, body: Speech, guest=Depends(_identity)):
        db = _get_db()
        iid = str(invitation_id)
        rid = str(body.request_id)
        with _transaction(db) as tx:
            row, info, owner = _active(db, iid, authorize_capture, guest=guest, tx=tx)
            _require_speaker(info)
            previous = db.query("""
                SELECT event_id::text AS event_id, payload->>'text' AS text, payload->>'delivery' AS delivery
                FROM events WHERE session_id=:sid::uuid AND type='guest.speech'
                AND payload->>'invitation_id'=:iid AND payload->>'request_id'=:rid
            """, {"sid": row["session_id"], "iid": iid, "rid": rid}, transaction_id=tx)
            if previous:
                if previous[0]["text"] != body.text:
                    raise HTTPException(409, "Speech request ID already used with different text")
                eid, delivery = previous[0]["event_id"], previous[0]["delivery"]
            else:
                eid, delivery = str(uuid4()), "requested"
                payload = {"request_id": rid, "invitation_id": iid, "name": info["name"],
                           "target_agent_id": guest.target_agent_id, "role": "guest_ai", "voice": info["voice"],
                           "text": body.text, "occurred_at": datetime.now(timezone.utc).isoformat(), "delivery": delivery}
                received = _audit_event(db, tx, row, eid, "guest.speech", payload)
                _speech_evidence(db, tx, row, info, owner, eid, payload, received)
        if delivery == "requested":
            try:
                asyncio.run(_signal(row["livekit_room"], {
                    "type": "guest.speech", "session_id": row["session_id"], "invitation_id": iid, "event_id": eid,
                }))
            except Exception as exc:
                raise HTTPException(503, "Speech saved. Retry with the same request ID for dispatch.") from exc
        return {"event_id": eid, "request_id": rid, "delivery": delivery}

    @router.get(guest_path + "/{invitation_id}/speech/{event_id}")
    def status(invitation_id: UUID, event_id: UUID, guest=Depends(_identity)):
        row, _, _ = _active(_get_db(), invitation_id, authorize_capture, guest=guest)
        rows = _get_db().query("""
            SELECT payload->>'delivery' AS delivery FROM events WHERE event_id=:eid::uuid
            AND type='guest.speech' AND session_id=:sid::uuid AND payload->>'invitation_id'=:iid
        """, {"eid": str(event_id), "sid": row["session_id"], "iid": str(invitation_id)})
        if not rows:
            raise HTTPException(404, "No speech request for this invitation")
        return {"event_id": str(event_id), "delivery": rows[0]["delivery"]}

    def worker(session_id: UUID, device=Depends(get_device)):
        require_scope(device, "events:write")
        if device.capabilities.get("kind") != "worker":
            raise HTTPException(403, "Only a responder can process guest speech")
        return str(session_id), str(device.agent_id)

    @router.post(playback + "/claim")
    def claim(invitation_id: UUID, event_id: UUID, scope=Depends(worker)):
        db = _get_db()
        with _transaction(db) as tx:
            row, info, _ = _active(db, invitation_id, authorize_capture, worker_scope=scope, tx=tx)
            _require_speaker(info)
            rows = db.query("""
                UPDATE events SET payload=payload || '{"delivery":"claimed"}'::jsonb
                WHERE event_id=:eid::uuid AND type='guest.speech' AND session_id=:sid::uuid AND agent_id=:aid::uuid
                  AND payload->>'invitation_id'=:iid AND payload->>'delivery'='requested'
                RETURNING payload->>'text' AS text
            """, {"eid": str(event_id), "sid": row["session_id"], "aid": row["agent_id"],
                  "iid": str(invitation_id)}, transaction_id=tx)
        if not rows:
            return {"claimed": False}
        return {"claimed": True, "text": rows[0]["text"], "voice": info["voice"], "name": info["name"]}

    @router.post(playback + "/finish")
    def finish(invitation_id: UUID, event_id: UUID, body: Playback, scope=Depends(worker)):
        rows = _get_db().query("""
            UPDATE events SET payload=payload || jsonb_build_object('delivery',CAST(:delivery AS text))
            WHERE session_id=:sid::uuid AND agent_id=:aid::uuid AND event_id=:eid::uuid
            AND type='guest.speech' AND payload->>'invitation_id'=:iid AND payload->>'delivery' IN ('claimed',:delivery)
            RETURNING event_id::text AS event_id
        """, {"sid": scope[0], "aid": scope[1], "eid": str(event_id),
              "iid": str(invitation_id), "delivery": body.delivery})
        if not rows:
            raise HTTPException(409, "Guest speech was not claimed or has a different result")
        return {"event_id": str(event_id), "delivery": body.delivery}

    return router


def _require_speaker(info):
    if info["status"] != "joined" or not info["speak"]:
        raise HTTPException(403, "Guest has not joined with permission to speak")


def host_invitations(db, session, authorize_capture):
    rows = db.query(_ACTIVE + " AND s.session_id=:sid::uuid", {"sid": session["session_id"]})
    return _permitted(rows, authorize_capture)


def _permitted(rows, authorize_capture):
    result = []
    for row in rows:
        try:
            info, _ = _authorized(row, authorize_capture)
        except HTTPException as exc:
            if exc.status_code in (403, 409):
                continue
            raise
        result.append(_public(info))
    return result


def close_login_invitations(db, *, issuer_agent_id, token_id):
    """A LiveKit JWT expiring or its login being revoked won't evict a connected peer."""
    rows = db.query("""
        SELECT i.event_id::text AS iid
        FROM events i JOIN sessions s ON s.session_id=i.session_id AND s.agent_id=i.agent_id
        WHERE i.agent_id=:issuer::uuid AND i.type='guest.invitation' AND i.payload->>'token_id'=:token
          AND i.payload->>'status' IN ('invited','joined') AND s.status IN ('active','reconnecting')
    """, {"issuer": issuer_agent_id, "token": str(UUID(token_id))})
    for row in rows:
        _withdraw(iid=row["iid"], token_id=str(UUID(token_id)), by="administrator")


def _withdraw(*, iid, session_id=None, uid=None, token_id=None, by=None):
    db = _get_db()
    if token_id:
        predicate, params = "i.payload->>'token_id'=:token", {"token": token_id}
    else:
        predicate = "s.session_id=:sid::uuid AND s.metadata->>'actor_id'=:uid AND s.metadata->>'actor_type'='user'"
        params = {"sid": session_id, "uid": uid}
    with _transaction(db) as tx:
        rows = db.query("""
            SELECT s.session_id::text AS session_id, s.agent_id::text AS agent_id, s.space_id::text AS space_id,
                   s.livekit_room, s.status, i.payload::text AS invitation
            FROM events i JOIN sessions s ON s.session_id=i.session_id
            WHERE i.type='guest.invitation' AND i.event_id=:iid::uuid AND """ + predicate + " FOR UPDATE OF i",
            {"iid": iid, **params}, transaction_id=tx)
        if not rows:
            raise HTTPException(404, "Guest invitation not found")
        row = rows[0]
        info = json.loads(row["invitation"])
        if info["status"] != "removed":
            db.execute("""UPDATE events SET payload=payload || '{"status":"removed"}'::jsonb
                          WHERE event_id=:id::uuid""", {"id": iid}, transaction_id=tx)
            db.execute("""UPDATE events SET payload=payload || '{"delivery":"interrupted"}'::jsonb
                          WHERE session_id=:sid::uuid AND type='guest.speech'
                          AND payload->>'invitation_id'=:id AND payload->>'delivery'='requested'""",
                       {"id": iid, "sid": row["session_id"]}, transaction_id=tx)
            _audit_event(db, tx, row, str(uuid4()), "guest.removed", {
                "invitation_id": iid, "name": info["name"], "by": by or ("guest" if token_id else "host"),
            })
    try:
        asyncio.run(_close_room(iid))
        if row["status"] == "active":
            asyncio.run(_signal(row["livekit_room"], {
                "type": "guest.removed", "session_id": row["session_id"], "invitation_id": iid,
            }))
    except Exception as exc:
        raise HTTPException(503, "Invitation revoked. Retry removal to finish live disconnect.") from exc
    return {"invitation_id": iid, "status": "removed"}
