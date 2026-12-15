"""Read a single page within an existing, account-bound archive grant."""

from __future__ import annotations

import re
from uuid import UUID

import httpx

from .core import Intake, Page, SourceError, SourceItem, identifier, required
from .github import github
from .google import calendar, drive, gmail, google_token
from .messages import linear, slack
from .snapshots import exports, public_url, web

_HANDLERS = {
    "gmail": gmail,
    "calendar": calendar,
    "drive": drive,
    "docs": drive,
    "slack": slack,
    "linear": linear,
    "github": github,
    "web": web,
    "dot": exports,
    "marvain": exports,
}
PROVIDERS = frozenset(_HANDLERS)
__all__ = ["PROVIDERS", "Page", "SourceError", "SourceItem", "fetch_page", "validate_scope"]


def validate_scope(provider: str, scope: dict) -> None:
    """Reject unrecognized selectors rather than widen them to an account-wide read."""
    if not isinstance(provider, str) or provider not in PROVIDERS:
        raise SourceError("unsupported_provider")
    if not isinstance(scope, dict) or len(scope) != 1:
        raise SourceError("invalid_scope")
    key, value = next(iter(scope.items()))
    if provider == "gmail":
        if key == "mailbox" and value == "all":
            return
        if key == "label_id":
            identifier(value)
            return
    elif provider == "calendar" and key == "calendar_id":
        if re.fullmatch(r"[A-Za-z0-9_+-][A-Za-z0-9_.@+#-]*", required(value, "calendar_id")):
            return
    elif provider == "web" and key == "urls" and isinstance(value, list) and value:
        for url in value:
            public_url(url)
        return
    elif provider == "github" and key == "repository":
        parts = required(value, "repository").split("/")
        if len(parts) == 2:
            for part in parts:
                identifier(part)
            return
    elif provider == "marvain" and key == "session_id":
        try:
            if str(UUID(required(value, "session_id"))) == value:
                return
        except ValueError:
            raise SourceError("invalid_session_id") from None
    elif key == {
        "drive": "folder_id",
        "docs": "document_id",
        "slack": "channel_id",
        "linear": "team_id",
        "dot": "collection_id",
        "marvain": "collection_id",
    }.get(provider) and key is not None:
        identifier(value)
        return
    raise SourceError("invalid_scope")


def fetch_page(*, provider: str, scope: dict, credentials: dict, cursor: str | None) -> Page:
    """Only the archive service supplies credentials and its own grant's persisted checkpoint."""
    validate_scope(provider, scope)
    if provider == "marvain" and "session_id" in scope:
        raise SourceError("session_requires_private_export")
    if not isinstance(credentials, dict):
        raise SourceError("invalid_credentials")
    try:
        with httpx.Client(follow_redirects=False, trust_env=False) as client:
            reader = Intake(provider, scope, credentials, client)
            state = reader.resume(cursor)
            if provider in ("gmail", "calendar", "drive", "docs"):
                google_token(reader)
            return _HANDLERS[provider](reader, state)
    except SourceError:
        raise
    except httpx.HTTPError:
        raise SourceError("source_transport_error") from None
    except (ValueError, TypeError, AttributeError, LookupError, OverflowError):
        raise SourceError("invalid_source_data") from None
