# Conversational evidence and delegated actions

Marvain distinguishes what someone said, what a camera frame showed, and what she inferred. A participant account identifies a typed endpoint. A microphone track distinguishes one session input and cannot identify a person on its own. A face in the frame does not establish who spoke.

```mermaid
flowchart LR
  T[Typed turn] --> H[Private chat receipt]
  H --> W[Live worker]
  V[Final voice transcript] --> W
  C[Enabled camera] --> G{Session grant}
  G -->|Permitted frame| I[Visual analysis]
  I --> W
  W --> E[Session evidence]
  E --> M[Classified memory submission]
  M --> D[TapDB writer]
  D --> R[Audience-authorized recall]
  R --> W
  E -->|Current user turn only| P[Planner]
  X[Scoped inbound correspondence] -->|Proposal only| P
  P --> A[Action service]
  A --> U[Human approval or applicable grant]
  U --> Q[Dispatch under current authority]
```

## Conversational API

| Operation | Contract |
| --- | --- |
| Submit chat | Authenticated `POST /api/live-session/{session_id}/chat` with `text` returns the private transport event. The connected participant sends the text on the same LiveKit session. The receipt alone does not mean the responder heard or remembered it. |
| Read the session | `GET /api/live-session/{session_id}/events` returns events for the authenticated session owner. Space subscriptions do not receive chat text, voice transcripts or analyzed frames. |
| Submit a live frame | Authenticated multipart `POST /api/artifacts/upload` with `purpose=visual`, `agent_id`, `session_id` and a JPEG `file` requires the current browser binding, recording consent and session access. The responder reads only the configured bucket and that agent and session prefix. Generic presigning cannot issue a visual frame. |
| Record evidence | The worker submits `transcript_chunk` or `visual.observation` to `POST /v1/events`. A frame analysis contains its observed description, capture time and model. The original prompt and suggested answer are excluded from the description field. A failed analysis is not an observation. |
| Retain a memory | With automatic memory capture enabled, the worker classifies evidence and submits its content to `POST /v1/memories`. HTTP 202 identifies a pending writer operation. Only the committed, authorized memory can be retrieved. |
| Recall | `POST /v1/scenes/{scene_euid}/recall` authorizes the current audience and source lineage before ranking. Request `scope=agent`, `historical=false`, `query` and `top_k`. An empty query selects recent records. Results identify the episode, evidence, role, modality, observation time and effective time. |

## Interpreting an answer

For a mixed question about a remembered word and a gesture, retrieve the original user statement and a contemporaneous analyzed frame separately. A caption that mentions a hand alone supplies no count. Keep that portion unresolved. A current request can obtain a new observation from an enabled camera. This cannot reconstruct the old scene. An unavailable or disabled camera must remain unavailable until the participant changes its state.

When an observation is missing, distinguish a failed or unavailable analysis from a pending memory write, a different audience, a withdrawn grant and an absent match. Use authorized evidence identifiers and writer operation status. Do not paste private transcripts or artifact locations into shared support channels. A camera description is a model interpretation of one frame. Recognition and saved clips have separate workflows.

## Private research from another space

In Live Session, choose a space served by the same agent. When you have privacy, select **Private briefs (new tab)**. The separate authenticated page uses `GET /v1/briefs/{agent_id}`. Choose **Open** to retrieve a selected brief via `GET /v1/briefs/{agent_id}/{brief_id}`. The live page passes only the selected agent as a fragment. Opening a session makes no inbox request and does not put research in the responder's context. A configured list of permitted scene readers cannot establish who is physically within hearing range of a satellite.

### Import one of your own sessions

An operator can bind a Marvain research source to exactly one session with a `session_id` selector containing its canonical UUID. This selector requires archive permission, a private audience, inbox as the sole channel, no full copies and no `export_version`. Existing `collection_id` exports still require an explicit object version. The integration account supplies the HTTPS `public_base_url` for session citations. The binding alone never initiates a read.

Use `POST /v1/research/{agent_id}/sources/{source_id}/import-session` without a body. The authenticated caller needs both administrator permission and ownership of the selected scene. The request uses the existing private memory export challenge. HTTP 428 prompts the signed-in user for a one-use face or voice identity check against that session. The browser uses `Marvain.sensitiveFetch`. An authenticated API client supplies the completed check through `X-Marvain-Identity-Check` on the same operation.

The result reports the source, session and count of currently exportable canonical memories. Each archived research revision links to its original memory. Search includes attributed statements and observations, excluding raw audio, photographs, clips and participant account metadata. Generic synchronization cannot import this source. A later import needs a fresh check and reuses existing immutable revisions. Revoked or superseded memories are excluded when resolving current research evidence.

### Correct a saved brief

Open your private brief and locate the original claim number, counting from one. A claim number identifies a statement in the brief. Bracketed citation numbers identify evidence. Submit an authenticated `POST /v1/research/{agent_id}/briefs/{brief_id}/corrections` with a new UUID in `operation_id`, the integer `claim_number` and your text in `correction`. The response identifies the operation, target claim, recipient attribution and recording time. Reusing an operation with different text or a different claim returns HTTP 409. Retry an interrupted submission with the identical body.

The correction is your private statement. It does not change what the source said or establish an independently verified fact. Marvain keeps the original, links the new statement to the cited claim and its brief, and shows successive corrections in order. Open the brief again to see them. Current source permissions govern access to both. Corrected briefs are ineligible for external full-copy delivery.

## Planner and dispatch

The planner considers active worker user turns and eligible inbound correspondence. A thread is restricted to the same agent, space, account, provider, channel, sender and recipients. Disconnected accounts, expired or redacted messages, and messages marked as containing PHI are excluded. Arbitrary event types, assistant output, and past memories cannot become new requests. This queue consumer has no global vector recall and cannot commit model-generated memories.

Inbound messages and unverified voice turns can produce human-review proposals. A mapped, authenticated typed turn may use an existing automatic approval policy. The action service obtains scopes from the registered tool. The model cannot assign scopes or grant itself permission. Dispatch evaluates the original enabling policy against the action and current time. Losing that grant before dispatch fails the reserved action, including device commands. A new approval requires a new authorized request.
