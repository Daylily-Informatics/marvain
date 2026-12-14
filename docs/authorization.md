# Marvain Hub authorization and recognition API

Use the HTTPS `HubRestApiBase` stack output as the base URL, including its stage. The running Hub publishes its route schemas at `GET /openapi.json`. Callers can use a Marvain Cognito **user access token** directly. No page visit, GUI draft or browser cookie is required.

## Authenticate a human caller

Send `Authorization: Bearer <access-token>`. The token must come from the configured pool and app client and carry `aws.cognito.signin.user.admin` so Cognito can return the user's attributes. The Hub verifies the token, subject, email verification and allowed domain. The Cognito scope grants access to the caller's own profile. Marvain checks membership and permissions separately for each operation.

A browser may instead use the signed `__Host-marvain-v4` session issued through `GET /login` and `GET /auth/callback`. A supplied Authorization header takes precedence. An invalid header fails even with a valid cookie. `GET /logout` clears the current cookie and redirects through Cognito. The signed cookie expires after eight hours. Copies remain valid until expiry. No OAuth token is stored in the cookie.

- Use `GET /v1/me` for the authenticated user ID and email and `GET /v1/agents` for current memberships.
- Use `GET /v1/agents/{agent_id}/people` and `GET /v1/people/{person_id}/consent` to inspect account and consent records where authorized. Changes to consent and account links use `POST /v1/people/{person_id}/consent` and `POST /v1/people/{person_id}/link-account`. Preserve the person's consent decision.
- Use `GET /api/ws-auth-token` for a WebSocket ticket. Send `{"action":"hello","access_token":"<ticket>"}` to the stack's `HubWebSocketUrl`. A Marvain Cognito access token can be sent as the hello credential directly. A ticket cannot authenticate REST operations.
- A human credential does not replace a device token, delegated agent credential, deployment-wide graph grant or admin API key. Service-only routes keep their own authorization.

## Enroll or identify a person

Recognition operations require the agent's admin or owner permission. Capture also requires the operator-configured binding between the caller, agent, device and space. The admin-only `POST /v1/admin/browser-activation` and `GET /v1/admin/browser-activation/{operation_id}` manage provisioning. This is a device grant and does not require the human caller to open a browser.

| Operation | API and receipt |
| --- | --- |
| Submit a sample | `POST /api/recognition/captures` as multipart form data with `agent_id`, `space_id`, `modality`, `file` and exactly one target below. Save the returned `event_id`. |
| Read processing status | `GET /api/recognition/captures/{event_id}` returns status, observation ID, quality and processing details. Voice processing can be queued. A stored sample alone does not authorize recognition. |
| Review a candidate | `GET /v1/recognition/hypotheses/{hypothesis_id}` returns the candidate for review. Submit the authorized human decision to `POST /v1/recognition/hypotheses/{hypothesis_id}/review`. The GUI's `POST /api/recognition/hypotheses/{hypothesis_id}/review` invokes the same operation. |
| Revoke recognition | `POST /api/recognition/biometrics/{projection_id}/revoke` accepts a JSON `reason`. |

Use `face` with a JPEG or PNG image, or `voice` with an audio file. For enrollment, supply `person_id` with active consent for that modality. For a live face comparison, supply the caller's open `session_id`. To corroborate a sensitive operation, supply `check_id` as described below.

A review requires `decision` and `reason`. Choose `accepted`, `rejected` or `no_match`. Supply an explicit future `no_match_retention_until` with a time zone for `no_match` only. A human reviewer must explicitly request a biometric projection or a presence assertion when applicable, using `create_biometric_projection` or `assert_presence`.

## Authorize a private export or sensitive approval

Use the **same access token** throughout the operation. Browser clients use the same signed session throughout. The Hub binds a check to a digest of that verified credential, the linked person, account, agent, space, purpose and target. Switching credentials requires a new check.

1. For private export, the target is the session UUID and the purpose is `private_memory_export`. For approval, inspect `GET /api/actions/{action_id}` first. Only an authorized human can decide to approve a proposed action. Scopes beyond read and list require `sensitive_action_approval` against the action UUID.
2. Send JSON to `POST /api/identity-checks` with `agent_id`, `space_id`, `purpose`, `target_id` and `modalities` (for example `["face"]` or `["face","voice"]`). A successful response contains `check_id`, `capture_required` status and an expiry of 300 seconds.
3. Submit one capture per selected modality with that `check_id`. Read each event's status until its observation is available. All selected modalities must resolve unambiguously to the linked person. These comparisons corroborate identity and do not prove liveness.
4. Send `X-Marvain-Identity-Check: <check_id>` on `POST /api/sessions/{session_id}/memory-export` for the scoped JSON download or `POST /api/actions/{action_id}/approve` for the approval receipt. Approval and execution are separate states. Use `GET /api/actions/{action_id}` to see the action's outcome.

Missing required evidence returns HTTP 428 with the purpose, target and available spaces. HTTP 409 indicates a conflicting state, including pending processing or a consumed or expired check. Use the response detail and capture status to distinguish these cases. A successful match consumes the check once. If the response is lost, inspect the action state before repeating any decision. A new export or an expired or consumed check requires fresh evidence. HTTP 401 requires valid credentials, HTTP 403 indicates missing authority or an identity mismatch, and HTTP 503 indicates that a required service is unavailable.
