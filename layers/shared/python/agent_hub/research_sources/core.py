"""A single authorized page. Cursors belong to the archive service, never to chat."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

import httpx


class SourceError(ValueError):
    """Report a stable error code without exposing credentials, request URLs or provider payloads."""


@dataclass(frozen=True)
class SourceItem:
    source_id: str
    revision: str
    title: str
    text: str
    content: bytes
    media_type: str
    uri: str
    observed_at: str
    deleted: bool = False

    def __post_init__(self) -> None:
        for key in ("source_id", "revision", "media_type", "uri", "observed_at"):
            required(getattr(self, key), key)
        if not isinstance(self.title, str) or not isinstance(self.text, str) or not isinstance(self.content, bytes):
            raise SourceError("invalid_source_content")
        if not isinstance(self.deleted, bool) or datetime.fromisoformat(self.observed_at).tzinfo is None:
            raise SourceError("invalid_source_metadata")
        uri = urlsplit(self.uri)
        if uri.scheme != "https" or not uri.hostname or uri.username is not None or any(c.isspace() for c in self.uri):
            raise SourceError("invalid_source_uri")


@dataclass(frozen=True)
class Page:
    items: list[SourceItem]
    next_cursor: str | None
    gaps: list[str]
    change_cursor: str | None = None


def required(value: Any, key: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip() or value == "REPLACE_ME":
        raise SourceError(f"invalid_{key}")
    return value


def identifier(value: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]*", required(value, "identifier")):
        raise SourceError("invalid_identifier")
    return value


def encode(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def snapshot(data: bytes) -> str:
    """Content identity for representations without a native revision, never a TapDB identity."""
    return hashlib.sha256(data).hexdigest()


def now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class Intake:
    provider: str
    scope: dict
    credentials: dict = field(repr=False)
    client: httpx.Client = field(repr=False)
    items: list[SourceItem] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)

    def cursor(self, state: dict) -> str:
        # Persist the selector identity, never an entire URL inventory in a Data API result row.
        return encode({"provider": self.provider, "scope": snapshot(encode(self.scope)), "state": state}).decode()

    def resume(self, cursor: str | None) -> dict:
        if cursor is None:
            return {}
        obj = json.loads(required(cursor, "cursor"))
        if (not isinstance(obj, dict) or obj.get("provider") != self.provider
                or obj.get("scope") != snapshot(encode(self.scope))):
            raise SourceError("cursor_scope_mismatch")
        if not isinstance(obj.get("state"), dict):
            raise SourceError("invalid_cursor")
        return obj["state"]

    def page(self, *, more: dict | None = None, changes: dict | None = None) -> Page:
        return Page(
            items=self.items,
            next_cursor=None if more is None else self.cursor(more),
            gaps=list(dict.fromkeys(self.gaps)),
            change_cursor=None if changes is None else self.cursor(changes),
        )

    def record(
        self, source_id: str, revision: str, title: str, text: str, data: dict, uri: str,
        *, observed_at: str, deleted: bool = False
    ) -> None:
        self.items.append(
            SourceItem(source_id, revision, title, text, encode(data), "application/json", uri, observed_at, deleted)
        )

    def secret(self, name: str) -> str:
        return required(self.credentials.get(name), name)

    def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        resp = self.client.request(method, url, **kwargs)
        if resp.status_code in (401, 403):
            raise SourceError("source_access_denied")
        if not resp.is_success:
            raise SourceError(f"source_http_{resp.status_code}")
        return resp

    def get(self, url: str, params: dict | None = None) -> dict:
        return self.request("GET", url, params=params).json()


class _HTMLText(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hidden = 0
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style", "template"):
            self.hidden += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "template") and self.hidden:
            self.hidden -= 1

    def handle_data(self, data: str) -> None:
        if not self.hidden and data.strip():
            self.parts.append(data.strip())


def extract(data: bytes, media: str) -> str:
    kind = media.split(";")[0].lower()
    if kind.startswith("text/") or kind in ("application/json", "application/xml", "application/xhtml+xml"):
        text = data.decode("utf-8", errors="replace").replace("\0", "")
        if kind in ("text/html", "application/xhtml+xml"):
            parser = _HTMLText()
            parser.feed(text)
            return "\n".join(parser.parts)
        return text
    return ""
