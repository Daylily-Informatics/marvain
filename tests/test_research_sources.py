"""Offline connector contracts. Provider credentials, URLs and payloads are synthetic."""

from __future__ import annotations

import base64
import json
import socket
from datetime import datetime

import httpx
import pytest

from agent_hub import research_sources as sources

_GOOGLE = {
    "client_id": "test-app",
    "client_secret": "fixture",
    "refresh_token": "fixture",
    "user_email": "reader@example.invalid",
}
_TOKEN = {"access_token": "synthetic"}
_TIME = "2026-05-01T00:00:00+00:00"


@pytest.fixture
def script(monkeypatch):
    client = httpx.Client
    requests = []
    replies = []

    def handle(request):
        requests.append(request)
        answer = replies.pop(0)
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)

    monkeypatch.setattr(httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(handle), **kw))
    return requests, replies


def fetch(provider, scope, credentials, cursor=None):
    return sources.fetch_page(provider=provider, scope=scope, credentials=credentials, cursor=cursor)


@pytest.mark.parametrize(
    ("provider", "scope"),
    [
        ("gmail", {}),
        ("gmail", {"mailbox": "all", "label_id": "one"}),
        ("drive", {"folder_id": "a' or trashed = false"}),
        ("calendar", {"calendar_id": "../other"}),
        ("slack", {"channel_id": "*"}),
        ("linear", {"team_id": " "}),
        ("github", {"repository": "org/../other"}),
        ("web", {"urls": ["https://127.0.0.1/"]}),
        ("web", {"urls": ["https://other@allowed.org/"]}),
        ("unknown", {"collection_id": "one"}),
    ],
)
def test_bad_selector_never_reads(script, provider, scope):
    with pytest.raises(sources.SourceError):
        fetch(provider, scope, {})
    assert not script[0]


def test_gmail_history_after_listing_and_tombstone(script):
    requests, replies = script
    raw = b"From: Example Sender <test@example.invalid>\r\nSubject: Example\r\nContent-Type: text/plain\r\n\r\nmeeting notes"
    replies.extend([
        _TOKEN,
        {"emailAddress": _GOOGLE["user_email"], "historyId": "7"},
        {"messages": [{"id": "aa"}], "nextPageToken": "more"},
        {"raw": base64.urlsafe_b64encode(raw).decode(), "historyId": "6", "internalDate": "1609459200000"},
        _TOKEN,
        {"history": [{"id": "8", "messagesDeleted": [{"message": {"id": "aa"}}]}], "historyId": "9"},
        _TOKEN,
        {"historyId": "10"},
        _TOKEN,
        {},
    ])
    scope = {"mailbox": "all"}
    first = fetch("gmail", scope, _GOOGLE)
    assert first.items[0].content == raw
    assert first.items[0].title == "From Example Sender — Example"
    assert first.items[0].observed_at == "2021-01-01T00:00:00+00:00"
    assert "meeting notes" in first.items[0].text
    assert first.next_cursor and first.change_cursor
    second = fetch("gmail", scope, _GOOGLE, first.change_cursor)
    assert requests[-1].url.params["startHistoryId"] == "7"
    assert second.items[0].source_id == "aa" and second.items[0].deleted
    assert second.next_cursor is None and second.change_cursor
    third = fetch("gmail", scope, _GOOGLE, second.change_cursor)
    assert requests[-1].url.params["startHistoryId"] == "9"
    assert not third.items and third.change_cursor
    end = fetch("gmail", scope, _GOOGLE, first.next_cursor)
    assert not end.next_cursor and requests[-1].url.params["pageToken"] == "more"


def test_gmail_account_mismatch(script):
    requests, replies = script
    replies.extend([_TOKEN, {"emailAddress": "other@example.invalid", "historyId": "1"}])
    with pytest.raises(sources.SourceError, match="account_mismatch"):
        fetch("gmail", {"label_id": "INBOX"}, _GOOGLE)
    assert requests[-1].url.path.endswith("/profile")


def test_calendar_sync_token_is_distinct_from_page_token(script):
    requests, replies = script
    replies.extend([
        _TOKEN,
        {"nextPageToken": "more"},
        _TOKEN,
        {"items": [{"id": "event", "status": "cancelled", "etag": "rev"}], "nextSyncToken": "sync"},
        _TOKEN,
        httpx.Response(410, json={"reason": "private"}),
    ])
    scope = {"calendar_id": "primary"}
    first = fetch("calendar", scope, _GOOGLE)
    assert first.next_cursor and not first.items
    with pytest.raises(sources.SourceError, match="cursor_scope_mismatch"):
        fetch("calendar", {"calendar_id": "secondary"}, _GOOGLE, first.next_cursor)
    second = fetch("calendar", scope, _GOOGLE, first.next_cursor)
    assert requests[-1].url.params["pageToken"] == "more"
    assert second.items[0].deleted and second.change_cursor
    with pytest.raises(sources.SourceError, match="calendar_sync_expired"):
        fetch("calendar", scope, _GOOGLE, second.change_cursor)
    assert requests[-1].url.params["syncToken"] == "sync"


def test_document_body_history_and_comments(script):
    requests, replies = script
    meta = {
        "id": "doc", "mimeType": "application/vnd.google-apps.document", "version": "12",
        "name": "Planning", "capabilities": {"canDownload": True}, "trashed": False, "modifiedTime": _TIME,
    }
    comment = {"id": "note", "content": "Note", "deleted": False,
               "modifiedTime": _TIME, "replies": [{"content": "Reply"}]}
    rev = {"id": "old", "mimeType": meta["mimeType"], "modifiedTime": "2026-04-25T13:00:00Z",
           "exportLinks": {"text/plain": "https://docs.google.com/export"}}
    replies.extend([
        _TOKEN, meta, {"tabs": [{"textRun": {"content": "One"}}, {"textRun": {"content": "Two"}}]},
        _TOKEN, meta, {"revisions": [rev]}, httpx.Response(200, content=b"Earlier"),
        _TOKEN, meta, {"comments": [comment]},
    ])
    scope = {"document_id": "doc"}
    first = fetch("docs", scope, _GOOGLE)
    assert first.items[1].text == "OneTwo"
    second = fetch("docs", scope, _GOOGLE, first.next_cursor)
    assert second.items[0].revision == "old" and second.items[0].content == b"Earlier"
    assert first.items[1].source_id == second.items[0].source_id == "doc"
    assert first.items[1].observed_at == _TIME
    assert second.items[0].observed_at == rev["modifiedTime"]
    third = fetch("docs", scope, _GOOGLE, second.next_cursor)
    assert not third.next_cursor and "Reply" in third.items[0].text
    assert requests[-1].url.path.endswith("/comments")


def test_drive_traversal_stops_when_parent_grant_lost(script):
    requests, replies = script
    replies.extend([
        _TOKEN,
        {"files": [{"id": "child"}]},
        {"id": "child", "parents": ["outside"], "trashed": False},
    ])
    with pytest.raises(sources.SourceError, match="file_left_grant"):
        fetch("drive", {"folder_id": "root"}, _GOOGLE)
    assert "'root' in parents" in requests[1].url.params["q"]
    assert "alt" not in requests[-1].url.params


def test_slack_resume_thread_and_channel(script):
    requests, replies = script
    parent = {"ts": "10.01", "text": "Question", "reply_count": 1, "user": "U123",
              "edited": {"ts": "11.000001", "user": "editor"}}
    replies.extend([
        {"ok": True, "messages": [parent], "response_metadata": {"next_cursor": "more"}},
        {"ok": True, "messages": [parent, {"ts": "10.02", "text": "Answer", "bot_id": "B123"}]},
        {"ok": True, "messages": []},
    ])
    scope, credentials = {"channel_id": "C123"}, {"bot_token": "fixture"}
    start = fetch("slack", scope, credentials)
    assert start.items[0].title == "Slack C123 — author U123"
    assert start.items[0].observed_at == "1970-01-01T00:00:11.000001+00:00"
    thread = fetch("slack", scope, credentials, start.next_cursor)
    assert requests[-1].url.path.endswith("/conversations.replies")
    assert requests[-1].url.params["ts"] == "10.01"
    assert [i.text for i in thread.items] == ["Answer"]
    assert thread.items[0].title == "Slack C123 — bot B123"
    end = fetch("slack", scope, credentials, thread.next_cursor)
    assert requests[-1].url.params["cursor"] == "more"
    assert not end.next_cursor


def test_linear_child_cursor_scoped_to_team(script):
    requests, replies = script
    issue = {
        "id": "issue", "identifier": "example", "title": "Plan", "updatedAt": _TIME,
        "url": "https://linear.app/example", "description": "An issue",
    }

    def result(node):
        connection = {"nodes": [node], "pageInfo": {"hasNextPage": False}}
        return {"data": {"team": {"issues": connection}}}

    replies.extend([
        result(issue),
        result({**issue, "comments": {"nodes": [{"id": "a", "body": "Note", "updatedAt": _TIME}],
                                      "pageInfo": {"hasNextPage": True, "endCursor": "next"}}}),
        result({**issue, "comments": {"nodes": [], "pageInfo": {"hasNextPage": False}}}),
        result({**issue, "history": {"nodes": [{"id": "h", "toTitle": "Plan", "updatedAt": _TIME}],
                                     "pageInfo": {"hasNextPage": False}}}),
    ])
    scope, credentials = {"team_id": "example"}, {"api_key": "fixture"}
    first = fetch("linear", scope, credentials)
    second = fetch("linear", scope, credentials, first.next_cursor)
    assert second.items[0].text == "Note"
    third = fetch("linear", scope, credentials, second.next_cursor)
    assert json.loads(requests[-1].content)["variables"] == {"page": "next", "team": "example", "issue": "issue"}
    last = fetch("linear", scope, credentials, third.next_cursor)
    assert last.items[0].source_id == "issue/history/h" and not last.next_cursor


def test_github_uses_pinned_commit_and_ignores_external_links(script):
    requests, replies = script
    commit = {"sha": "aa", "html_url": "https://github.com/example/repo/commit/aa",
              "commit": {"message": "Add docs", "committer": {"date": _TIME}}}
    change = {"status": "added", "filename": "Guide.md", "sha": "bb", "raw_url": "https://example.invalid/"}
    replies.extend([
        httpx.Response(200, json=[commit], headers={"Link": '<https://example.invalid/>; rel="next"'}),
        {**commit, "files": [change]},
        {"encoding": "base64", "content": base64.b64encode(b"Notes").decode()},
        [],
    ])
    scope, credentials = {"repository": "example/repo"}, {"token": "fixture"}
    first = fetch("github", scope, credentials)
    second = fetch("github", scope, credentials, first.next_cursor)
    assert second.items[0].content == b"Notes" and second.items[0].revision == "aa"
    fetch("github", scope, credentials, second.next_cursor)
    assert requests[-1].url.params["sha"] == "aa"
    assert all(req.url.host == "api.github.com" for req in requests)


def test_web_allowlist_dns_pinning_and_no_redirects(script, monkeypatch):
    requests, replies = script
    url = "https://example.org/document"
    scope = {"urls": [url]}
    with pytest.raises(sources.SourceError, match="url_not_authorized"):
        fetch("web", scope, {"allowed_urls": []})
    credentials = {"allowed_urls": [url]}
    address = "127.0.0.1"
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(None, None, None, None, (address, 443))])
    with pytest.raises(sources.SourceError, match="non_public_destination"):
        fetch("web", scope, credentials)
    address = "93.184.216.34"
    replies.extend([
        httpx.Response(302, headers={"Location": "https://elsewhere.invalid/"}),
        httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<script>ignore</script><p>Text</p>"),
    ])
    with pytest.raises(sources.SourceError, match="source_http_302"):
        fetch("web", scope, credentials)
    item = fetch("web", scope, credentials).items[0]
    assert requests[-1].url.host == address
    assert requests[-1].headers["host"] == "example.org" and "Authorization" not in requests[-1].headers
    assert requests[-1].extensions["sni_hostname"] == "example.org"
    assert item.text == "Text" and item.uri == url


@pytest.mark.parametrize("provider", ["dot", "marvain"])
def test_export_identity_timestamps_and_tombstones(script, provider):
    item = {
        "source_id": "observation", "revision": "one", "title": "Test", "text": "Example",
        "uri": "https://example.invalid/one", "observed_at": _TIME, "deleted": True,
    }
    scope = {"collection_id": "export"}
    export = {**scope, "export_version": "original", "items": [item, {**item, "source_id": "other"}]}
    page = fetch(provider, scope, export)
    assert page.items[0].deleted and datetime.fromisoformat(page.items[0].observed_at).tzinfo
    assert page.next_cursor and fetch(provider, scope, export, page.next_cursor).items[0].source_id == "other"
    with pytest.raises(sources.SourceError, match="export_version_changed"):
        fetch(provider, scope, {**export, "export_version": "replaced"}, page.next_cursor)
    with pytest.raises(sources.SourceError, match="collection_not_authorized"):
        fetch(provider, scope, {"collection_id": "other", "items": [item]})
    with pytest.raises(sources.SourceError):
        fetch(provider, scope, {**export, "items": [{**item, "observed_at": "2026-01-01"}]})
    assert not script[0]
