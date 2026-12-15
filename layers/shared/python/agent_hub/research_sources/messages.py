"""Channel-bound Slack history and team-bound Linear issues."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from .core import Intake, Page, SourceError, SourceItem, encode, extract, identifier, required, snapshot


def _slack_time(ts: str) -> str:
    seconds, _, micros = ts.partition(".")
    return (datetime.fromtimestamp(int(seconds), UTC) + timedelta(microseconds=int(micros.ljust(6, "0")))).isoformat()


def _slack_author(message: dict) -> str:
    # Use only identity fields already disclosed in the granted conversation.
    # Keep a bot distinct from a human and never treat the editor as the sender.
    if message.get("bot_id"):
        return f"bot {identifier(message['bot_id'])}"
    if message.get("user"):
        return f"author {identifier(message['user'])}"
    return ""


def _slack_message(reader: Intake, message: dict, channel: str) -> None:
    removed = message.get("subtype") == "message_deleted"
    ts = identifier(message["deleted_ts"] if removed else message["ts"])
    uri = f"https://slack.com/archives/{channel}/p{ts.replace('.', '')}"
    source = f"{channel}/{ts}"
    if removed:
        reader.record(source, message["ts"], "", "", {"deleted_ts": ts}, uri,
                      observed_at=_slack_time(message["ts"]), deleted=True)
        return
    author = _slack_author(message)
    title = f"Slack {channel} — {author}" if author else f"Slack {channel}"
    observed = _slack_time(message["edited"]["ts"] if "edited" in message else ts)
    reader.record(
        source, snapshot(encode(message)), title, message.get("text", ""), message, uri, observed_at=observed
    )
    for attachment in message.get("files", []):
        if "url_private" not in attachment:
            reader.gaps.append("slack_file_content_unavailable")
            continue
        url = attachment["url_private"]
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.netloc != "files.slack.com":
            reader.gaps.append("slack_external_file_excluded")
            continue
        response = reader.request("GET", url)
        media = required(response.headers.get("content-type"), "media_type")
        blob = response.content
        reader.items.append(
            SourceItem(
                f"{source}/file/{identifier(attachment['id'])}", snapshot(blob), attachment["name"],
                extract(blob, media), blob, media, uri, observed,
            )
        )


def slack(reader: Intake, state: dict) -> Page:
    reader.client.headers["Authorization"] = f"Bearer {reader.secret('bot_token')}"
    channel = reader.scope["channel_id"]
    reader.gaps.append("slack_visible_history_only_no_complete_edit_or_delete_log")
    pending = list(state.get("threads", []))
    method = "conversations.replies" if pending else "conversations.history"
    params = {"channel": channel, "limit": 1}
    if pending:
        params["ts"] = pending[0]
        if "reply_page" in state:
            params["cursor"] = state["reply_page"]
    elif "page" in state:
        params["cursor"] = state["page"]
    data = reader.get(f"https://slack.com/api/{method}", params)
    if not data["ok"]:
        if pending and data.get("error") in {"thread_not_found", "missing_scope", "not_allowed_token_type"}:
            reader.gaps.append(f"slack_thread_inaccessible/{pending[0]}")
            pending.pop(0)
            state.pop("reply_page", None)
            if pending or "page" in state:
                return reader.page(more={**state, "threads": pending})
            return reader.page()
        raise SourceError("slack_read_denied")
    for message in data["messages"]:
        if method == "conversations.replies":
            if message["ts"] == pending[0]:
                continue  # Parent was archived on its channel page.
        elif message.get("reply_count", 0):
            pending.append(identifier(message["ts"]))
        _slack_message(reader, message, channel)
    page = data.get("response_metadata", {}).get("next_cursor")
    if not page and data.get("has_more"):
        raise SourceError("slack_pagination_incomplete")
    if method == "conversations.replies":
        if page:
            return reader.page(more={**state, "reply_page": page})
        pending.pop(0)
        state.pop("reply_page", None)
    else:
        state = {"page": page} if page else {}
    if pending or "page" in state:
        return reader.page(more={**state, "threads": pending})
    return reader.page()


_ISSUES = """
query ArchiveIssues($team: String!, $page: String) {
  team(id: $team) {
    issues(first: 1, after: $page, includeArchived: true) {
      nodes {
        id identifier title description url createdAt updatedAt archivedAt
        state { id name } assignee { id name } creator { id name }
      }
      pageInfo { hasNextPage endCursor }
    }
  }
}"""
_CHILDREN = """
query ArchiveIssueRecords($team: String!, $issue: ID!, $page: String) {
  team(id: $team) {
    issues(filter: {id: {eq: $issue}}, first: 1, includeArchived: true) {
      nodes {
        id url identifier
        RECORDS(first: 1, after: $page, includeArchived: true) {
          nodes { FIELDS }
          pageInfo { hasNextPage endCursor }
        }
      }
    }
  }
}"""
_FIELDS = {
    "comments": "id body createdAt updatedAt archivedAt user { id name } parent { id }",
    "history": (
        "id createdAt updatedAt fromStateId toStateId fromTitle toTitle fromPriority toPriority "
        "fromAssigneeId toAssigneeId updatedDescription actor { id name }"
    ),
}


def _linear_get(reader: Intake, query: str, variables: dict) -> dict:
    result = reader.request(
        "POST",
        "https://api.linear.app/graphql",
        json={"query": query, "variables": variables},
        headers={"Authorization": reader.secret("api_key")},
    ).json()
    if result.get("errors") or not result["data"]["team"]:
        raise SourceError("linear_query_failed")
    return result["data"]["team"]["issues"]


def _next_page(connection: dict) -> str | None:
    info = connection["pageInfo"]
    return required(info["endCursor"], "page") if info["hasNextPage"] else None


def linear(reader: Intake, state: dict) -> Page:
    reader.gaps.append("linear_team_issues_only_no_deleted_resources")
    variables = {"team": reader.scope["team_id"], "page": state.get("page")}
    if "issue" not in state:
        result = _linear_get(reader, _ISSUES, variables)
        next_issue = _next_page(result)
        if not result["nodes"]:
            return reader.page(more={"page": next_issue} if next_issue else None)
        issue = result["nodes"][0]
        reader.record(
            issue["id"], issue["updatedAt"], f"{issue['identifier']} {issue['title']}",
            issue["description"] or "", issue, issue["url"], observed_at=issue["updatedAt"],
        )
        return reader.page(more={"issue": issue["id"], "next_issue": next_issue, "field": "comments"})
    field = state["field"]
    query = _CHILDREN.replace("RECORDS", field).replace("FIELDS", _FIELDS[field])
    result = _linear_get(reader, query, {**variables, "issue": state["issue"]})
    if not result["nodes"]:
        raise SourceError("linear_issue_left_grant")
    issue = result["nodes"][0]
    connection = issue[field]
    for record in connection["nodes"]:
        body = record["body"] if field == "comments" else encode(record).decode()
        reader.record(
            f"{issue['id']}/{field}/{record['id']}", snapshot(encode(record)), f"{issue['identifier']} {field}",
            body, record, issue["url"], observed_at=record["updatedAt"],
        )
    page = _next_page(connection)
    if page:
        return reader.page(more={**state, "page": page})
    if field == "comments":
        return reader.page(more={**state, "page": None, "field": "history"})
    return reader.page(more={"page": state["next_issue"]} if state["next_issue"] else None)
