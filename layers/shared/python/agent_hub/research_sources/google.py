"""Google read-only sources. Pagination tokens and change tokens have different lifetimes."""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from email import policy
from email.parser import BytesParser
from urllib.parse import quote, urlsplit

from .core import Intake, Page, SourceError, SourceItem, encode, extract, identifier, now, required, snapshot

_MAIL = "https://gmail.googleapis.com/gmail/v1/users/me"
_FILES = "https://www.googleapis.com/drive/v3/files"
_DOC = "application/vnd.google-apps.document"
_FOLDER = "application/vnd.google-apps.folder"
_SHORTCUT = "application/vnd.google-apps.shortcut"


def google_token(reader: Intake) -> None:
    reader.secret("user_email")
    response = reader.request(
        "POST",
        "https://oauth2.googleapis.com/token",
        data={
            "client_id": reader.secret("client_id"),
            "client_secret": reader.secret("client_secret"),
            "refresh_token": reader.secret("refresh_token"),
            "grant_type": "refresh_token",
        },
    )
    token = required(response.json()["access_token"], "access_token")
    reader.client.headers["Authorization"] = f"Bearer {token}"


def _mail_item(reader: Intake, mid: str, history: str, removed: bool, *, label_event: bool = False) -> None:
    uri = f"https://mail.google.com/mail/u/{quote(reader.secret('user_email'), safe='')}/#all/{mid}"
    label = reader.scope.get("label_id")
    if removed:
        reader.record(mid, history, "", "", {"id": mid, "removed": True}, uri, observed_at=now(), deleted=True)
        return
    try:
        msg = reader.get(f"{_MAIL}/messages/{mid}", {"format": "raw"})
    except SourceError as exc:
        if str(exc) == "source_http_404":
            # A later deletion can overtake an earlier history event. Only a
            # deletion event itself can authorize a tombstone.
            reader.gaps.append("gmail_message_no_longer_accessible")
            return
        raise
    if label and label not in msg.get("labelIds", []):
        reader.gaps.append("gmail_label_membership_changed")
        return
    raw = base64.urlsafe_b64decode(msg["raw"] + "===")
    message = BytesParser(policy=policy.default).parsebytes(raw)
    title = str(message.get("Subject", ""))
    sender = message.get("From")
    if sender is not None:
        names = [" ".join(a.display_name.split()) for a in sender.addresses if a.display_name.strip()]
        if names:
            title = f"From {', '.join(names)} — {title}"
    text = [f"{name}: {message[name]}" for name in ("From", "To", "Cc", "Date") if name in message]
    for part in message.walk():
        if part.get_content_maintype() == "text":
            rendered = part.get_content()
            text.append(extract(rendered.encode(), part.get_content_type()))
    # internalDate is the mailbox receipt time. Gmail does not timestamp subsequent
    # label changes, so observe those when read to order removals and re-additions.
    received = datetime.fromtimestamp(int(msg["internalDate"]) / 1000, UTC).isoformat()
    observed = now() if label_event else received
    reader.items.append(SourceItem(mid, msg["historyId"], title, "\n".join(text), raw, "message/rfc822", uri, observed))


def gmail(reader: Intake, state: dict) -> Page:
    label = reader.scope.get("label_id")
    if not state:
        profile = reader.get(f"{_MAIL}/profile")
        if profile["emailAddress"].casefold() != reader.secret("user_email").casefold():
            raise SourceError("source_account_mismatch")
        state = {"baseline": profile["historyId"]}
    params = {"pageToken": state["page"]} if "page" in state else {}
    if "baseline" in state:
        if label:
            params["labelIds"] = label
        params["includeSpamTrash"] = "true"
        params["maxResults"] = 1
        data = reader.get(f"{_MAIL}/messages", params)
        for item in data.get("messages", []):
            _mail_item(reader, identifier(item["id"]), state["baseline"], False)
        # Hand the original checkpoint to the independent changes lane immediately.
        # Only that lane advances historyId. A long mailbox crawl cannot rewind it.
        more = {**state, "page": data["nextPageToken"]} if "nextPageToken" in data else None
        return reader.page(more=more, changes={"history": state["baseline"]})

    params["startHistoryId"] = state["history"]
    if label:
        params["labelId"] = label
        reader.gaps.append("gmail_label_removal_coverage_partial")
    params["maxResults"] = 1
    try:
        data = reader.get(f"{_MAIL}/history", params)
    except SourceError as exc:
        if str(exc) == "source_http_404":
            raise SourceError("gmail_history_expired") from None
        raise
    changes: dict[str, tuple[str, bool, bool]] = {}
    for event in data.get("history", []):
        for kind in ("messagesAdded", "labelsAdded", "labelsRemoved", "messagesDeleted"):
            for update in event.get(kind, []):
                msg = update["message"]
                if label and label not in update.get("labelIds", []) and label not in msg.get("labelIds", []):
                    reader.gaps.append("gmail_unconfirmed_label_change")
                    continue
                removed = kind == "messagesDeleted" or (kind == "labelsRemoved" and label in update["labelIds"])
                changes[identifier(msg["id"])] = (event["id"], removed, kind in ("labelsAdded", "labelsRemoved"))
    for mid, (history, removed, label_event) in changes.items():
        _mail_item(reader, mid, history, removed, label_event=label_event)
    if "nextPageToken" in data:
        return reader.page(more={**state, "page": data["nextPageToken"]})
    return reader.page(changes={"history": data["historyId"]})


def calendar(reader: Intake, state: dict) -> Page:
    calendar_id = quote(reader.scope["calendar_id"], safe="")
    params = {"showDeleted": "true", "maxResults": 1, **state}
    try:
        data = reader.get(f"https://www.googleapis.com/calendar/v3/calendars/{calendar_id}/events", params)
    except SourceError as exc:
        if str(exc) == "source_http_410":
            raise SourceError("calendar_sync_expired") from None
        raise
    for item in data.get("items", []):
        eid = identifier(item["id"])
        cancelled = item["status"] == "cancelled"
        uri = f"https://calendar.google.com/calendar/u/0/r?cid={calendar_id}#event-{eid}"
        if "htmlLink" in item:
            uri = item["htmlLink"]
        text = "\n".join(str(item[k]) for k in ("description", "location", "start", "end") if k in item)
        revision = item["etag"] if "etag" in item else snapshot(encode(item))
        observed = now() if cancelled and "updated" not in item else item["updated"]
        reader.record(eid, revision, item.get("summary", ""), text, item, uri, observed_at=observed, deleted=cancelled)
    if "nextPageToken" in data:
        return reader.page(more={**state, "pageToken": data["nextPageToken"]})
    return reader.page(changes={"syncToken": data["nextSyncToken"]})


def _text_runs(node: object):
    if isinstance(node, dict):
        if "textRun" in node:
            yield node["textRun"]["content"]
        else:
            for child in node.values():
                yield from _text_runs(child)
    elif isinstance(node, list):
        for child in node:
            yield from _text_runs(child)


def _current_file(reader: Intake, meta: dict, uri: str) -> None:
    fid = identifier(meta["id"])
    media = meta["mimeType"]
    name = meta["name"]
    # Drive version numbers and revision IDs are separate namespaces, sometimes
    # both numeric. All file bodies share an origin, including past revisions.
    revision = f"version/{meta['version']}"
    changed = meta["modifiedTime"]
    reader.record(f"{fid}/metadata", meta["version"], name, name, meta, uri, observed_at=changed)
    if media in (_FOLDER, _SHORTCUT):
        if media == _SHORTCUT:
            reader.gaps.append("drive_shortcut_target_excluded")
        return
    if not meta["capabilities"]["canDownload"]:
        reader.gaps.append(f"drive_download_disallowed/{fid}")
        return
    if media == _DOC:
        doc = reader.get(f"https://docs.googleapis.com/v1/documents/{fid}", {"includeTabsContent": "true"})
        reader.record(fid, revision, name, "".join(_text_runs(doc["tabs"])), doc, uri, observed_at=changed)
        return
    if media.startswith("application/vnd.google-apps."):
        if media not in ("application/vnd.google-apps.spreadsheet", "application/vnd.google-apps.presentation"):
            reader.gaps.append(f"drive_unsupported_workspace_type/{fid}")
            return
        media = "application/pdf"
        data = reader.request("GET", f"{_FILES}/{fid}/export", params={"mimeType": media}).content
        reader.gaps.append(f"drive_pdf_representation/{fid}")
    else:
        data = reader.request("GET", f"{_FILES}/{fid}", params={"alt": "media", "supportsAllDrives": "true"}).content
    reader.items.append(SourceItem(fid, revision, name, extract(data, media), data, media, uri, changed))


def _revisions(reader: Intake, meta: dict, uri: str, params: dict) -> dict:
    fid = identifier(meta["id"])
    fields = "nextPageToken,revisions(id,modifiedTime,keepForever,mimeType,exportLinks)"
    data = reader.get(f"{_FILES}/{fid}/revisions", {**params, "fields": fields, "pageSize": 1})
    reader.gaps.append("drive_revision_history_provider_limited")
    for rev in data.get("revisions", []):
        rid = identifier(rev["id"])
        media = rev["mimeType"]
        if media.startswith("application/vnd.google-apps."):
            media = "text/plain" if media == _DOC else "application/pdf"
            link = rev.get("exportLinks", {}).get(media)
            if not link:
                reader.gaps.append(f"drive_revision_export_unavailable/{fid}/{rid}")
                continue
            parts = urlsplit(link)
            if parts.scheme != "https" or parts.netloc not in {"docs.google.com", "www.googleapis.com"}:
                raise SourceError("unexpected_revision_export_host")
            content = reader.request("GET", link).content
        elif rev.get("keepForever"):
            content = reader.request("GET", f"{_FILES}/{fid}/revisions/{rid}", params={"alt": "media"}).content
        else:
            reader.gaps.append(f"drive_revision_content_unavailable/{fid}/{rid}")
            continue
        reader.items.append(
            SourceItem(fid, rid, meta["name"], extract(content, media), content, media, uri, rev["modifiedTime"])
        )
    return data


def _comments(reader: Intake, fid: str, uri: str, params: dict) -> dict:
    fields = "nextPageToken,comments(id,createdTime,modifiedTime,author,content,resolved,deleted,replies)"
    data = reader.get(f"{_FILES}/{fid}/comments", {**params, "fields": fields, "includeDeleted": "true", "pageSize": 1})
    for comment in data.get("comments", []):
        cid = identifier(comment["id"])
        body = [comment.get("content", ""), *(r.get("content", "") for r in comment.get("replies", []))]
        reader.record(
            f"{fid}/comment/{cid}", snapshot(encode(comment)), "Drive comment", "\n".join(body),
            comment, f"{uri}#comment-{cid}", observed_at=comment["modifiedTime"], deleted=comment["deleted"],
        )
    return data


def _parent_scope(fid: str, parent: str, reader: Intake) -> bool:
    meta = reader.get(f"{_FILES}/{fid}", {"supportsAllDrives": "true", "fields": "parents,trashed"})
    return not meta["trashed"] and parent in meta.get("parents", [])


def drive(reader: Intake, state: dict) -> Page:
    """Traverse a single explicit folder, or one Doc. Never follow shortcuts or account-wide changes."""
    reader.gaps.append("drive_scoped_rescan_no_removed_file_feed")
    if reader.provider == "docs":
        if not state:
            state = {"file": reader.scope["document_id"], "stage": "current"}
    else:
        if not state:
            state = {"folders": [{"id": reader.scope["folder_id"]}]}
        stack = state["folders"]
        for parent, child in zip(stack, stack[1:]):
            if not _parent_scope(identifier(child["id"]), parent["id"], reader):
                raise SourceError("drive_folder_left_grant")
        if "file" not in state:
            folder = stack[-1]
            query = f"'{identifier(folder['id'])}' in parents and trashed = false"
            params = {
                "q": query,
                "fields": "nextPageToken,incompleteSearch,files(id)",
                "pageSize": 1,
                "supportsAllDrives": "true",
                "includeItemsFromAllDrives": "true",
            }
            if "page" in folder:
                params["pageToken"] = folder["page"]
            data = reader.get(_FILES, params)
            if data.get("incompleteSearch"):
                reader.gaps.append("drive_incomplete_search")
            folder["page"] = data.get("nextPageToken")
            if data.get("files"):
                state.update(file=identifier(data["files"][0]["id"]), stage="current")
    if "file" in state:
        fid = identifier(state["file"])
        meta = reader.get(
            f"{_FILES}/{fid}",
            {
                "fields": "id,name,mimeType,version,parents,trashed,trashedTime,modifiedTime,capabilities(canDownload)",
                "supportsAllDrives": "true",
            },
        )
        if reader.provider == "drive" and state["folders"][-1]["id"] not in meta.get("parents", []):
            raise SourceError("drive_file_left_grant")
        if reader.provider == "docs" and (fid != reader.scope["document_id"] or meta["mimeType"] != _DOC):
            raise SourceError("invalid_document")
        uri = f"https://drive.google.com/open?id={fid}"
        params = {"pageToken": state["page"]} if "page" in state else {}
        if meta["trashed"]:
            removed = meta["trashedTime"] if "trashedTime" in meta else now()
            reader.record(fid, f"version/{meta['version']}", "", "", {"trashed": True}, uri,
                          observed_at=removed, deleted=True)
        elif state["stage"] == "current":
            _current_file(reader, meta, uri)
            if meta["mimeType"] == _FOLDER:
                state["folders"].append({"id": fid})
            elif meta["mimeType"] != _SHORTCUT and meta["capabilities"]["canDownload"]:
                return reader.page(more={**state, "stage": "revisions"})
        elif not meta["capabilities"]["canDownload"]:
            raise SourceError("drive_download_permission_changed")
        elif state["stage"] == "revisions":
            data = _revisions(reader, meta, uri, params)
            if "nextPageToken" in data:
                return reader.page(more={**state, "page": data["nextPageToken"]})
            state.pop("page", None)
            return reader.page(more={**state, "stage": "comments"})
        elif state["stage"] == "comments":
            data = _comments(reader, fid, uri, params)
            if "nextPageToken" in data:
                return reader.page(more={**state, "page": data["nextPageToken"]})
        else:
            raise SourceError("invalid_drive_stage")
    if reader.provider == "docs":
        return reader.page()
    while stack and "page" in stack[-1] and stack[-1]["page"] is None:
        stack.pop()
    return reader.page(more={"folders": stack} if stack else None)
