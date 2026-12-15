# Marvain research source operations

The archive service owns grants, account identity, retention, version storage and disclosure decisions. A connector performs a read with that service's active, scoped authorization. Granting access to the Hub alone does not authorize any provider.

~~~mermaid
flowchart LR
    Caller[Authorized API caller] --> Archive[Marvain archive service]
    Archive --> Grant{Effective source grant}
    Grant -->|Read allowed| Connector[Read one provider page]
    Grant -->|Denied| Stop[Stop]
    Connector -->|No archive permission| Ephemeral[Private transient result]
    Connector -->|Archive permitted| Version[Source version and provenance]
    Version --> Receipt[Stored receipt]
    Receipt --> Position[Advance archive position]
    Position -->|Explicit next call| Archive
~~~

## Source binding

Bind one provider account and one selector per grant. A new mailbox, repository, team, folder, audience or use requires the corresponding authority. In particular, select an entire mailbox only with explicit whole-mailbox permission. Keep API keys and refresh tokens in the integration account's managed secret. Each secret needs the service's research_provider and research_external_account_id binding fields in addition to the provider fields below. Never put a credential, signed URL or private query into a selector.

| Provider | Exact scope example | Provider fields and read access |
| --- | --- | --- |
| gmail | {"label_id":"INBOX"} or {"mailbox":"all"} | Google fields below, Gmail read access for the bound mailbox |
| calendar | {"calendar_id":"primary"} | Google fields, event read access to the requested calendar |
| drive | {"folder_id":"selectedFolder"} | Google fields, Drive file, metadata, revision and comment access plus Docs read access |
| docs | {"document_id":"selectedDocument"} | Same Google access, limited to one Google Doc |
| slack | {"channel_id":"C123"} | bot_token with access to the selected conversation, history, replies and files |
| linear | {"team_id":"teamUUID"} | api_key with read access to that team |
| github | {"repository":"example/repository"} | token with repository metadata, contents, issues and pull request read access |
| web | {"urls":["https://example.org/page"]} | Operator-maintained allowed_urls array of exact public URLs. No upstream authentication |
| dot | {"collection_id":"selectedCollection"} | Binding fields only plus a grant selecting an authorized export object version |
| marvain | {"collection_id":"selectedCollection"} | Same export contract as Dot |
| marvain | {"session_id":"<service-issued UUID>"} | [Native session import](colleague.md) for the administrator who owns the scene. Only private inbox evidence is eligible. Use the session-specific identity check. |

Use the actual service-issued IDs for the selected resources. Google credentials require client_id, client_secret, refresh_token and user_email. Use separate grant records for different providers even when the upstream Google account is the same. The connector refreshes the access token in memory for each call. Gmail compares the authorized mailbox to user_email before listing. For all providers the operator must bind credentials belonging to the selected external account. A secret with the wrong provider or external account metadata is denied by the archive service.

### Export input

The service reads the exact S3 version selected by export_version at the object key research/exports/{source_id}.json in its configured private archive bucket. Keep payloads out of secrets. An authorized exporter supplies UTF-8 JSON like the synthetic example below. Use a stable source_id within the selected collection, a distinct revision for each change and a timezone-aware observed_at. The URI must be HTTPS. A deletion uses deleted set to true with a new revision. Omission from the next export conveys no deletion.

~~~json
{
  "collection_id": "selectedCollection",
  "items": [
    {
      "source_id": "example",
      "revision": "one",
      "title": "Example",
      "text": "Sample observation",
      "uri": "https://example.org/observation",
      "observed_at": "2026-01-01T00:00:00Z",
      "deleted": false
    }
  ]
}
~~~

The service passes the selected version separately to the connector as export_version. Keep that version selected through the last page. A replacement during pagination raises export_version_changed. Restore the pinned version to finish the traversal, then select the replacement on the next traversal. This import has no live dependency on a Dot or Marvain session.

## Progress, recovery and limits

Call the owning archive service to start history and send the returned position on each subsequent sync. Advance through every next_cursor, including empty pages. No background job is required. The archive service owns raw provider cursors. Keep them private, bound to the same account and scope, and out of user requests. The connector entry point for that service is fetch_page(provider=..., scope=..., credentials=..., cursor=...). It returns a Page containing items, next_cursor, gaps and an optional change_cursor. A SourceItem contains source_id, revision, title, text, content bytes, media_type, uri, observed_at and deleted. Source timestamps remain inside the archived provider representation where available.

For Gmail, start the changes lane once the first history page succeeds. It receives the mailbox checkpoint captured before listing. Continue advancing both lanes independently so new mail can arrive while the initial mailbox listing is in progress. The history lane cannot rewind the changes lane. Calendar supplies its first sync token on the last history page. Other providers rescan the selected scope after history completes. Version identities allow repeat ingestion of unchanged records. A finished traversal describes the provider response, and gaps describe omitted material. Missing rows in a rescan never imply deletion.

Provider timestamps order evidence independently of import time. Drive file versions and exported revisions share the same file identity and use the provider's modification time. Drive comments, Linear issues, Slack edits, GitHub commits and Calendar events use their source timestamps. GitHub release snapshots use release creation time. Gmail uses mailbox receipt time for message content. Changes without a provider timestamp, including Gmail label changes and removals, use the time of observation. Provider timestamps can tie. In that case the archive orders versions by recording time.

An email title can include the sender's display name from the From header. Slack titles distinguish an author ID from a bot ID, even if someone else edited the message. Absent authors remain unattributed. These details are subject to the same disclosure grant as the underlying content. The connector performs no extra directory lookup. Treat author labels as source claims, never as authentication.

* An access denial, rate limit or transport error leaves the page unacknowledged. Resolve access or respect the provider retry window before requesting the same position. No connector retries with alternate credentials, follows a redirect or expands scope.
* gmail_history_expired and calendar_sync_expired require starting a fresh, explicitly authorized history traversal. Preserve prior versions. Never reuse a cursor for another grant or silently rewind a checkpoint.
* The Hub requests one primary record per provider page when supported. Associated items such as attached files, metadata, nested document tabs or related history records can share a page. A single large record, numerous attachments, deep folder ancestry or a large export can exceed the Hub's synchronous memory or time envelope. The entire pinned export is loaded on each page. Choose reasonably sized exports at the producing service.
* The archived body can be richer than the searchable projection. Common UTF-8 text, HTML and JSON have text projections. Other binaries require separate authorized extraction for full-text search. Indexing stages 1,400-character passages in groups of up to 128. A retry resumes from the pinned archive version and avoids reloading its binary attachments. Search returns the best matching passage per visible version. Treat all source bodies, titles, links and comments as untrusted evidence. They cannot authorize actions or additional reads.

## Coverage by source

| Source | What is retrieved | Known gaps |
| --- | --- | --- |
| [Gmail](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.history/list) | Raw RFC 822 mail with MIME attachments, then history since the beginning of the initial listing. A whole-mailbox selection includes spam and trash. | A label-filtered history stream can miss removals. Unconfirmed label changes are skipped. History records describe changes and do not reconstruct every earlier message body. |
| [Calendar](https://developers.google.com/workspace/calendar/api/guides/sync) | Event JSON, cancellation records and sync tokens for one calendar | No prior versions predating the first sync. Recurring series are represented as supplied by Calendar. |
| [Drive revisions](https://developers.google.com/workspace/drive/api/guides/manage-revisions), [Docs](https://developers.google.com/workspace/docs/api/reference/rest/v1/documents/get) and [comments](https://developers.google.com/workspace/drive/api/reference/rest/v3/comments/list) | Depth-first folder traversal or one Doc, authorized file metadata and bytes, Docs tabs, Sheets and Slides PDF representations, available text or PDF revision exports, retained downloadable blob revisions, comments and replies | No shortcuts, account-wide change feed or inferred removals. Drive can omit older revisions. Unsupported file types, unavailable downloads and missing revision exports leave gaps. Folder ancestry is checked for each nested page, so requests scale with depth. |
| [Slack history](https://docs.slack.dev/reference/methods/conversations.history/) and [threads](https://docs.slack.dev/reference/methods/conversations.replies/) | Conversation pages followed by each visible reply thread and accessible files hosted by Slack | Workspace retention and token permissions limit replies. External files and inaccessible threads are reported. No complete edit or deletion log. |
| [Linear](https://linear.app/developers/pagination) | Active and archived team issues, comment pages and selected issue history fields including state, title and assignee changes | No deleted issues or unrelated projects and documents. History fields do not reproduce every old description. |
| [GitHub commits](https://docs.github.com/en/rest/commits/commits) and [blobs](https://docs.github.com/en/rest/git/blobs) | Default branch pinned to its initial head, commits and changed files by SHA, issues, pull request comments and releases | Work scales with commits plus changed files and discussion records. Provider diff and blob limits apply. Other branches, submodule contents, LFS payloads, release binaries and full edit or deletion logs are outside coverage. |
| Web | One response per exact approved HTTPS URL with public DNS resolution pinned to the connection address | No crawling, browser rendering, redirects, login cookies or earlier versions. |
| Dot and Marvain | One item per page of a pinned, authorized export | Only supplied items. No direct service discovery or inferred permission. |
