# Research and private briefs

Use **Research** to compare material that the signed-in human may use together. **Private briefs** keeps an answer, its supporting revisions and the recipient's corrections together across sessions. An unsent team or shared-room draft starts a fresh search under that audience's grants. A question about what someone said and what the camera saw requires evidence for each part. A missing frame cannot establish the number of fingers someone held up.

## How evidence reaches a brief

~~~mermaid
flowchart TD
    P[Human principal and agent membership] --> G{Source and purpose grant}
    G -->|One permitted read| T[Private transient excerpts]
    G -->|Archival permitted| S[Provider page or pinned export]
    G -->|Selected native session| H[Admin, owner and session identity check]
    H --> C[Currently exportable memories]
    S --> V[Private S3 object version]
    C --> V
    V --> L[TapDB revision, authorization and lineage]
    L --> I[Searchable Aurora passages]
    I --> A{Audience, combination and processor}
    A --> D[Unsent draft]
    A --> B[Private brief with claims and citations]
    B --> R{Current authority for every input}
    R -->|Allowed| O[Recipient inbox]
    O --> F[Private correction linked to claim]
    O --> N{Channel and recipient preferences}
    N --> E[Hold, offer or provider receipt]
    R -->|Withdrawn| W[Withhold brief]
~~~

TapDB owns semantic identities, relationships and claim history. The archive keeps the exact object version. Aurora holds search projections, cursors, request identities and delivery state. An inbox pointer conveys no permission. Each open re-evaluates all input revisions, including uncited passages sent to synthesis. For a native session it also resolves the original memories through the current scene export policy.

## First use

1. An operator selects the integration account and [binds one grant](research_bindings.md) for each authorized scope. Choose the [source selector and provider permissions](research_sources.md) explicitly. The same person using two accounts does not inherit permission to combine their sources.
2. In **Research**, choose the agent and review the account, history and changes for each source. Import the next page explicitly. For a [native session](colleague.md), use **Import session with identity check**. For a read-only source that disallows archival, request one private page and review the remaining coverage.
3. Ask a question using **Local excerpts** to see source text. Choose model comparison only for an approved processor. The configured model receives the private question and selected passages for private synthesis. For a team or room draft it receives audience-eligible passages and a fixed instruction. Review the draft before using it. No draft sends a message.
4. To return later, save a private brief. Open **Private briefs** using the same principal. Correct a numbered claim separately from its bracketed evidence numbers. A correction stays attributed to the recipient. The original evidence remains available under its grant.
5. For a follow-up, choose at least two combinable sources, enter a question and expiry, then authorize the comparison. A matching changes import can prepare a private inbox brief when the returned evidence spans multiple selected sources and includes a changed revision. Stopping the topic ends future preparation. No timer, background polling or external dispatch is created.

## Hub operations

The browser uses the same human-authorized API as other clients. Use the deployed Hub base URL and prefix `/v1/research/{agent_id}` for these operations. Human sign-in, active agent membership and a linked active principal are required. The [CLI guide](research_cli.md) covers interactive commands.

| Method and suffix | Request and result |
| --- | --- |
| GET `/sources` | Returns visible account and source UUIDs, availability and per-lane coverage. No provider cursors or credentials. |
| POST `/sources/{source_id}/sync` | Supply `lane` of history or changes and the recorded `position`. Use null to begin history. One receipt covers one page. A follow-up outcome is separate from the import. |
| POST `/sources/{source_id}/read` | Supply `question` for a non-archivable first-page read. Results stay out of the archive, model and inbox. |
| POST `/sources/{source_id}/import-session` | An owning administrator presents the one-use `X-Marvain-Identity-Check` for this session's private memory export. Returns eligible record count, including previously imported versions. |
| POST `/answers` | Supply a UUID `operation_id`, `question`, `audience` of private, team or shared, `mode` of excerpts or synthesis and boolean `save`. Optional `source_ids`, `history` and `per_source` constrain retrieval. Only private answers can be saved. |
| POST or GET `/topic` | POST requires an operation UUID, question, source UUIDs, mode and timezone-aware `expires_at`. GET reports off, active, expired or unavailable. One current topic per recipient and agent. |
| POST `/topic/{operation_id}/stop` | Stop the selected comparison. Prior briefs retain their original restrictions. |
| POST `/briefs/{brief_id}/corrections` | Provide `operation_id`, one-based `claim_number` and `correction`. A different correction requires a new operation. |

See [private brief delivery](brief_delivery.md) for the inbox API, deferral, quiet hours, destination enrollment and provider receipts. Satellite offers require trusted evidence of a private audience. The archive currently reports an unknown physical audience, so these offers remain suppressed. Dot has an authenticated pull contract. An agent handoff or a message to a second workspace requires separate authority.

## Deployment and recovery

For a pre-research database, run `marvain deployment migrate-research` once from the release checkout with the selected root configuration and environment. The operator command applies the two 20261215 migrations in one Aurora transaction. A failed statement rolls back both migrations. An unknown commit outcome needs operator reconciliation before any repeat. A new database uses the current schema and skips this command. Next apply `marvain deployment grant-operational-access` and run `marvain deployment initialize-canonical` with `--stage research` and the release registry on the selected builder. This one-time upgrade uses TapDB runtime authoring with existing prefix rights. It neither provisions sequences nor overwrites occupied coordinates. Release the Hub, responder, planner and tool runner from one reviewed revision. The SAM stack provides the retained versioned research bucket and Hub access to its research prefix. Keep the prior accepted release and bindings identifiable before changing production.

The operator needs permission to promote a version of the selected 4.x binding secret. Synthesis requires `research_model`, the Hub's OpenAI credential and processor permission for each input. Optional `research_work_events` entries bind a trusted event to one `agent_id`, `principal_euid` and `brief_id`. They can supply `completed_at`, `deadline_at`, `previous_deadline_at` and `material_change_at` as timestamps with offsets. Text in a message cannot advance a deadline. Push requires both endpoint parameters and a matching publish permission on the runtime boundary. Leave push disabled without enrollment.

| Symptom | Recovery |
| --- | --- |
| Import stopped or position conflicts | Use the source's recorded position. Resolve the provider failure before resuming that lane. A completed page stands even if its follow-up was unavailable. Ask a fresh private question to recover the missed comparison. |
| Private save interrupted | Repeat the identical operation UUID and request. The Hub resumes the selected archive version. A changed request needs a new operation UUID. |
| Answer omits material | Review the selected sources, coverage, observed times and citations. A completed traversal can still have gaps. Text search ranks one passage per revision and cannot establish that a fact never occurred. |
| Brief no longer opens | Resolve current grants and original memory permissions. Generate a new answer from remaining eligible material. Disconnection allows continued reuse only where granted. Revocation withholds dependent results. Neither operation erases stored bytes. |
| Alert outcome unknown | Retain the reservation and reconcile the original provider operation. Do not resend through a different destination. Provider acceptance and recipient reading are separate outcomes. |
| Release needs reversal | Stop affected imports or withdraw the relevant grant. Use the previous accepted application release through the owning deployment process. Preserve versions, lineage, projections and receipts. Database reversal or physical removal requires its own authorized recovery procedure. |
