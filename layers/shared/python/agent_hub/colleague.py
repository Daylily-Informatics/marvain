"""Presentation and selection of *already authorized* canonical conversation records."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any, Iterable

from agent_hub.semantic_lifecycle import SemanticRecallRecord


def session_capture_permitted(db: Any, *, agent_id: str, space_id: str, session_id: str) -> bool:
    """Resolve browser recording permission against the session owner, never a speaker label.

    Device sessions have separate device/scene authorization and no signed-in browser owner.
    """
    rows = db.query(
        """SELECT 1 FROM sessions s
           WHERE s.session_id = :session_id::uuid AND s.agent_id = :agent_id::uuid
             AND s.space_id = :space_id::uuid
             AND (s.metadata->>'actor_type' = 'device' OR (
                 s.metadata->>'actor_type' = 'user' AND EXISTS (
                     SELECT 1 FROM consent_grants cg
                     JOIN person_accounts pa ON pa.agent_id = cg.agent_id AND pa.person_id = cg.person_id
                     WHERE cg.agent_id = s.agent_id AND pa.user_id::text = s.metadata->>'actor_id'
                       AND cg.consent_type IN ('recording', 'global')
                       AND cg.revoked_at IS NULL AND (cg.expires_at IS NULL OR cg.expires_at > now())
                       AND (cg.scope->>'space_id' IS NULL OR cg.scope->>'space_id' = s.space_id::text)
                       AND cg.scope->>'raw_capture_allowed' IS DISTINCT FROM 'false'
                 )
             ))""",
        {"agent_id": agent_id, "space_id": space_id, "session_id": session_id},
    )
    return bool(rows)


def _terms(value: str) -> set[str]:
    return set(re.findall(r"\w+", value.casefold()))


_WORD = {"word", "words", "codeword", "passphrase", "marker"}
_FINGERS = {"finger", "fingers", "finger-count"}
_QUESTION = re.compile(r"^(?:what|which|where|when|who|why|how|did|do|can|could|would|was|is)\b", re.I)
_COUNT = re.compile(
    r"\b(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|\d+)"
    r"(?:\s+(?:raised|extended|visible|outstretched))*\s+fingers?\b",
    re.I,
)


def _participant_label(detail: dict[str, Any]) -> str | None:
    """Preserve distinct session-local tracks without exposing account IDs to the model."""
    session, participant = detail.get("session_id"), detail.get("participant_identity")
    if not session or not participant:
        return None
    return hashlib.sha256(f"{session}\0{participant}".encode()).hexdigest()[:12]


def _present(item: SemanticRecallRecord) -> dict[str, Any]:
    props = item.memory.properties
    detail = item.episode.properties.get("detail") or {}
    content = str(props.get("content") or "")
    event_types = {ev.properties.get("event_type") for ev in item.evidence}
    # A recording request, quoted transcript or an assistant's prior answer cannot
    # turn into visual evidence by mentioning a camera or a number.
    if event_types == {"visual.observation"} and detail.get("description") == content:
        role = "observation"
        attribution = "analyzed_frame"
    elif event_types == {"transcript_chunk"} and detail.get("text") == content:
        role = detail.get("role", "unknown")
        attribution = {
            ("user", "voice"): "unverified_speaker",
            ("user", "text"): "participant_account",
            ("assistant", "voice"): "assistant_output",
            ("assistant", "text"): "assistant_output",
        }.get((role, detail.get("input_modality")), "unknown")
    else:
        role, attribution = "unknown", "derived"
    return {
        "semantic_id": item.memory.semantic_id,
        "content": content,
        "tier": props.get("tier"),
        "role": role,
        "attribution": attribution,
        "session_track": _participant_label(detail) if role == "user" else None,
        "input_modality": detail.get("input_modality"),
        "observed_at": item.episode.properties.get("occurred_at"),
        "provenance_class": props.get("provenance_class"),
        "episode_euid": item.episode.semantic_id,
        "evidence_euids": [ev.semantic_id for ev in item.evidence],
        "effective_at": props.get("effective_at"),
        "superseded_by": list(item.superseded_by),
        "is_superseded": item.is_superseded,
    }


def rank_scene_records(
    records: Iterable[SemanticRecallRecord], *, query: str, top_k: int
) -> list[dict[str, Any]]:
    """Give each requested modality a place before filling the remaining lexical results.

    Only rank retrieved text. Never calculate a remembered value from a question,
    a model's proposed answer, the capture reason, or the position of another record.
    """
    terms = _terms(query)
    word, fingers = bool(terms & _WORD), bool(terms & _FINGERS)
    ranked = []
    for item in records:
        row = _present(item)
        content = row["content"]
        tokens = _terms(content)
        matches = len(terms & tokens)
        word_match = word and bool(tokens & _WORD)
        finger_match = fingers and bool(tokens & (_FINGERS | {"hand", "hands"}))
        if terms and not (matches or word_match or finger_match):
            continue
        timestamp = datetime.fromisoformat(str(row["effective_at"]).replace("Z", "+00:00"))
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("Canonical memory effective time lacks timezone")
        questioned = content.rstrip().endswith("?") or _QUESTION.match(content.lstrip()) is not None
        statement = row["role"] == "user" and not questioned
        observation = row["role"] == "observation"
        key = (
            row["is_superseded"],
            -int(bool(terms) and (statement or observation)),
            -matches,
            -timestamp.timestamp(),
            row["semantic_id"],
        )
        ranked.append((key, row, word_match and statement, finger_match and observation))
    ranked.sort(key=lambda entry: entry[0])
    results: list[dict[str, Any]] = []
    seen = set()

    def add(row: dict[str, Any]) -> None:
        # A single utterance can have several classifier tiers. Avoid crowding out
        # independent evidence, preserving separate utterances and corrections.
        key = (tuple(sorted(row["evidence_euids"])), row["content"], row["is_superseded"])
        if key not in seen and len(results) < top_k:
            seen.add(key)
            results.append(row)

    if word:
        for _, row, is_word, _ in ranked:
            if is_word and not row["is_superseded"]:
                add(row)
                break
    if fingers:
        frames = [row for _, row, _, is_frame in ranked if is_frame and not row["is_superseded"]]
        if frames:
            # Keep the original description, including any uncertainty. A
            # description of a hand alone provides no numerical answer.
            add(next((frame for frame in frames if _COUNT.search(frame["content"])), frames[0]))
    for _, row, _, _ in ranked:
        add(row)
        if len(results) == top_k:
            break
    return results
