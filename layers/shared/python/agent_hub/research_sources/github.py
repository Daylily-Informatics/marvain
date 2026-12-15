"""Read a repository's default-branch history and its discussions on issues and pull requests."""

from __future__ import annotations

import base64
import mimetypes
from urllib.parse import quote

from .core import Intake, Page, SourceError, SourceItem, encode, extract, identifier, snapshot

_COLLECTIONS = ("issues", "issues/comments", "pulls/comments", "releases")


def _blob(reader: Intake, base: str, commit: dict, change: dict) -> None:
    repo = reader.scope["repository"]
    sha = identifier(commit["sha"])
    path = change["filename"]
    uri = f"https://github.com/{repo}/commit/{sha}"
    observed = commit["commit"]["committer"]["date"]
    if change["status"] in ("removed", "renamed"):
        previous = change["previous_filename"] if change["status"] == "renamed" else path
        reader.items.append(
            SourceItem(f"file/{previous}", sha, previous, "", encode(change), "application/json", uri, observed, True)
        )
    if change["status"] == "removed":
        return
    file_sha = identifier(change["sha"])
    doc = reader.get(f"{base}/git/blobs/{file_sha}")
    if doc["encoding"] != "base64":
        raise SourceError("unsupported_github_encoding")
    data = base64.b64decode(doc["content"])
    media = mimetypes.guess_type(path)[0]
    if media is None:
        media = "application/octet-stream" if b"\0" in data else "text/plain"
    text = extract(data, media)
    link = f"https://github.com/{repo}/blob/{sha}/{quote(path, safe='/')}"
    reader.items.append(SourceItem(f"file/{path}", sha, path, text, data, media, link, observed))


def _commit_files(reader: Intake, base: str, state: dict) -> Page:
    sha = identifier(state["commit"])
    response = reader.request("GET", f"{base}/commits/{sha}", params={"page": state["file_page"], "per_page": 1})
    commit = response.json()
    for change in commit["files"]:
        _blob(reader, base, commit, change)
    if "next" in response.links:
        return reader.page(more={**state, "file_page": state["file_page"] + 1})
    if state["more_commits"]:
        return reader.page(more={"head": state["head"], "page": state["page"] + 1})
    return reader.page(more={"collection": _COLLECTIONS[0], "page": 1})


def _collection(reader: Intake, base: str, state: dict) -> Page:
    collection = state["collection"]
    index = _COLLECTIONS.index(collection)
    params = {"page": state["page"], "per_page": 1}
    if collection == "issues":
        params["state"] = "all"
    response = reader.request("GET", f"{base}/{collection}", params=params)
    for item in response.json():
        if collection == "issues":
            title = item["title"]
        elif collection == "releases":
            title = item["tag_name"]
        else:
            title = collection
        reader.record(
            f"{collection}/{item['id']}", snapshot(encode(item)), title, item["body"] or "", item, item["html_url"],
            observed_at=item["created_at"] if collection == "releases" else item["updated_at"],
        )
    if "next" in response.links:
        return reader.page(more={**state, "page": state["page"] + 1})
    if index + 1 < len(_COLLECTIONS):
        return reader.page(more={"collection": _COLLECTIONS[index + 1], "page": 1})
    return reader.page()


def github(reader: Intake, state: dict) -> Page:
    base = f"https://api.github.com/repos/{reader.scope['repository']}"
    reader.client.headers.update(
        {"Authorization": f"Bearer {reader.secret('token')}", "Accept": "application/vnd.github+json"}
    )
    reader.gaps.extend([
        "github_default_branch_commit_diffs_only_provider_file_limits_apply",
        "github_no_lfs_contents_submodules_or_release_binaries",
        "github_visible_issues_pr_comments_releases_no_complete_edit_or_delete_log",
    ])
    if "collection" in state:
        return _collection(reader, base, state)
    if "commit" in state:
        return _commit_files(reader, base, state)
    params = {"page": state.get("page", 1), "per_page": 1}
    if "head" in state:
        params["sha"] = identifier(state["head"])
    response = reader.request("GET", f"{base}/commits", params=params)
    commits = response.json()
    if not commits:
        return reader.page(more={"collection": _COLLECTIONS[0], "page": 1})
    commit = commits[0]
    sha = identifier(commit["sha"])
    reader.record(f"commit/{sha}", sha, sha, commit["commit"]["message"], commit, commit["html_url"],
                  observed_at=commit["commit"]["committer"]["date"])
    # Page numbers only. Never request arbitrary URLs returned in Link or file metadata.
    return reader.page(more={
        "head": state.get("head", sha),
        "page": params["page"],
        "commit": sha,
        "file_page": 1,
        "more_commits": "next" in response.links,
    })
