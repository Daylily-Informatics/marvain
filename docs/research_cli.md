# Research from the Marvain CLI

Use the activated Marvain environment. Select the intended configuration with the root `--config` and `--env` options. The selected environment must define the full HTTPS `resources.HubRestApiBase`, including any stage prefix. The CLI does not discover a deployment. Supply a human Cognito access token through `MARVAIN_ACCESS_TOKEN` using the approved sign-in environment. The Hub requires agent membership and a linked active human principal.

The examples use shell variables for actual agent, source, brief and operation UUIDs. Replace them with values from your environment and service receipts. These commands do not configure providers or grant permission to collect data.

## Review coverage and resume one page

```sh
marvain --json research sources --agent-id "$AGENT_ID"
marvain --dry-run research sync --agent-id "$AGENT_ID" --source-id "$SOURCE_ID" --lane history
marvain --json research sync --agent-id "$AGENT_ID" --source-id "$SOURCE_ID" --lane history
marvain --json research sync --agent-id "$AGENT_ID" --source-id "$SOURCE_ID" --lane changes
```

1. Inspect `collect`, `search`, `archive`, `status` and the two lane records from `GET /v1/research/{agent_id}/sources`. An empty inventory means no visible sources for this principal.
2. Choose exactly one authorized source. Each sync reads the current position and submits it to `POST /v1/research/{agent_id}/sources/{source_id}/sync`. A new history lane starts with a null position. Provider cursors stay in the Hub.
3. Repeat the history command to resume. Inspect `pages`, `at_end`, and `gaps` separately. A completed history lane may return its coverage record. A page boundary does not resolve reported gaps.
4. Use the changes lane only once the Hub supplies its position. Reaching its current end permits later changes. A conflict stops the command. Review the current position before continuing. No command starts polling, repeats a page automatically or creates a schedule.

## Ask privately

Use a private terminal. Answers, excerpts and citations are printed to standard output. Supply questions through the hidden prompt or standard input. No command accepts question text or credentials as an argument.

```sh
marvain research read --agent-id "$AGENT_ID" --source-id "$SOURCE_ID"
marvain research ask --agent-id "$AGENT_ID" --source-id "$SOURCE_ID" --current
marvain research ask --agent-id "$AGENT_ID" --mode synthesis --save --operation-id "$OPERATION_ID"
marvain --json research briefs --agent-id "$AGENT_ID"
marvain research open --agent-id "$AGENT_ID" --brief-id "$BRIEF_ID"
```

| Command | Supported operation |
| --- | --- |
| `read` | `POST /v1/research/{agent_id}/sources/{source_id}/read` searches the first page of one non-archivable source. Inspect `more` and `gaps`. No brief is saved. |
| `ask` | `POST /v1/research/{agent_id}/answers` retrieves authorized excerpts by default. The private audience and historical revisions are selected initially. Repeat `--source-id` to restrict the selection. Omitting it lets the Hub select eligible sources. Use `--mode synthesis` only when external model processing is permitted. |
| `ask --save` | Supply a fresh operation UUID for each new private request. Reuse the same UUID and identical options and question after an interrupted request. A saved brief uses the question as its private title. The CLI omits that title from output. No matching evidence yields no saved brief. |
| `briefs` | `GET /v1/briefs/{agent_id}` returns private pointers. Pass `next_before` to `--before` to request another page. |
| `open` | `GET /v1/briefs/{agent_id}/{brief_id}` retrieves the selected brief. Opening it neither acknowledges reading nor delivers a copy elsewhere. |

The `--audience shared` and `--audience team` options prepare unsent results under that audience’s grant. Saving is private only. The root `--dry-run` option on `ask` or `sync` previews intent without reading the question, credentials, inventory or evidence.
