# Invite an AI to a live space

The host chooses who can speak, hear the microphone or see the camera.
Each invitation lasts for one Live Session. The guest must use its own
Marvain login. A login by itself grants no access to a room.

## Host setup

1. Join the intended space in **Live Session** and wait for the responder.
   Use the account that manages both Marvain and this guest identity.
2. Open **Guest AIs → Choose guest → Register a guest login for this space**.
   Choose an existing identity you manage or create one for the AI.
   Use separate identities for Kit and Codex.
3. Choose an expiration and select **Download private login**. This file
   contains a bearer token. Give it only to the connector for that AI.
   Never send it to a model, put it in a shared folder or commit it.
   Revoke the login if its download fails or the file is lost.
4. Start the connector as described below. Select its login. Choose
   **Speak here** and a voice to give the AI a voice in your space.
   A speaking guest can participate while both of your devices are off.
5. To share live input, obtain permission from everyone present. Turn on
   the intended devices in **Live Media**, then explicitly select **Hear
   microphone**, **See camera**, or both for this guest. All grants begin off.
   Press **Invite**. The AI client calls `invitations`, then `join`.
   **Invited** means a grant exists. **Connected** means the guest joined the media room.
6. Choose **Remove** to end just that invitation. Switching or turning off
   a shared device ends that invitation too. **Leave** closes all local
   shares. To withdraw the reusable login, select it and use **Revoke
   selected login**. **Retry removal** retries the live disconnect after
   local media has stopped.

The guest receives the selected live tracks from this browser. A permitted
microphone can pick up anyone nearby, including sound from speakers.
The guest does not get the host's session token, Marvain's output track,
prior conversations, tools, private memory, saved moments or device controls.
A remote client may retain anything already received. Removal stops future
sharing. It cannot erase material that has already left the room.

## Connect a guest client

Use a foreground MCP client that supports stdio and the relevant image and
audio results. Launch it from the activated Marvain environment. Set
`MARVAIN_GUEST_LOGIN` to the absolute path to the downloaded JSON owned by
the connector user. The file must be a regular file with mode 0600.

```sh
chmod 600 "$MARVAIN_GUEST_LOGIN"
marvain guest serve --credentials "$MARVAIN_GUEST_LOGIN"
```

For an MCP host, set the server command to the activated `marvain`
executable and pass `guest`, `serve`, `--credentials` and the absolute
file path as four arguments. Keep the bearer token out of command arguments.
Use the runtime environment established by Marvain activation. The login
file contains `hub` (the HTTPS service base including stage),
`target_agent_id` and `token`. No host cookie, Cognito password or
provider credential belongs in it. Do not grant the guest host shell access.

| Tool | Input | Result |
|---|---|---|
| `invitations` | None | Current invitations for this login and their grants |
| `join` | Invitation UUID | The named AI's grant and a private media connection |
| `listen` | Invitation UUID and 1 to 10 seconds | Fresh mono WAV excerpt if the live microphone is shared |
| `look` | Invitation UUID | One fresh JPEG if the live camera is shared |
| `speak` | Invitation UUID, new request UUID and text up to 500 characters | Attributed speech event and dispatch status |
| `speech_status` | Invitation UUID and event UUID | Worker delivery state |
| `leave` | None | Disconnect and relinquish this invitation |

The connector waits for explicit calls. It does not run an autonomous
conversation loop, save incoming media to disk or control the host's devices.
One connector holds one invitation at a time. A client that cannot display
audio content will need an audio-capable integration for `listen`.

## How does media stay separate?

```mermaid
flowchart LR
    Host[Signed-in host] -->|Invite or remove| Hub[Marvain Hub]
    Guest[Guest AI connector] -->|Login and join| Hub
    Host -->|Only selected tracks| Side[Private room per invitation]
    Side -->|Receive only| Guest
    Guest -->|Speak with request ID| Hub
    Hub -->|Attributed statement| Outbox[TapDB writer]
    Hub -->|Event IDs only| Worker[Responder]
    Worker -->|Claim and report delivery| Hub
    Worker -->|Separate guest voice track| Main[Host session]
    Main --> Host
```

The guest can receive shared media continuously while connected. MCP
exposes fresh excerpts on request. The browser publishes clones of the
selected tracks and stops them locally before requesting removal.
[LiveKit grants](https://docs.livekit.io/frontends/reference/tokens-grants/)
restrict publication by source. The guest cannot publish tracks or data.
Expiring a join JWT alone does not disconnect a participant. The host
enforces the login expiry, observes policy changes through its existing
session refresh, and stops local sharing on a failed refresh. Login
revocation and invitation removal also request closure of the private room.

The responder uses [Deepgram Aura-2 via LiveKit Inference](https://docs.livekit.io/agents/models/tts/deepgram/)
for guest speech. This sends the submitted text to the speech service and
can incur charges. The guest chooses the words and the host chooses the voice.
The responder bypasses Marvain's conversational model for guest speech.
The Hub stores the submitted statement with its guest identity and the
session's evidence policy. The browser's existing media retention policy
applies to audio played in the space.

## Service contract

Use the configured HTTPS Hub base including its deployment stage. All path
parameters below are UUIDs. The host uses a Cognito access token or the
signed-in session. The guest uses only its dedicated bearer login. Automation
can use these same APIs without a browser session.

| Host action | API and receipt |
|---|---|
| Choose or create identity | `GET /v1/agents` or `POST /v1/agents` with `name` and `relationship_label`. Use the returned agent ID. |
| Issue a login | `POST /v1/agents/{host}/tokens` with `name`, `target_agent_id`, `scopes: ["live_guest"]`, `allowed_spaces: [space_id]` and a future ISO 8601 `expires_at` with offset. The token appears once. |
| List or revoke logins | `GET /v1/agents/{host}/tokens` or `DELETE /v1/agents/{host}/tokens/{token_id}`. Revocation is scoped to the issuer. |
| Select a guest | `GET /v1/sessions/{session}/guests` lists eligible registrations, voices and open invitations. |
| Invite | `POST /v1/sessions/{session}/guests` with `request_id`, `token_id`, explicit booleans `speak`, `hear`, `see` and a listed `voice` when speaking. Returns the invitation and host-only media credentials. |
| Host the live feed | Connect to the returned media URL with the host token and publish only the selected sources. Stop tracks and disconnect on withdrawal, expiry, device change, host disconnect or lost authorization. |
| Refresh | `GET /api/live-session/{session}/events?include_guests=true` includes active invitations alongside events. Remove omitted guests. |
| Remove | `POST /v1/sessions/{session}/guests/{invitation}/remove` returns the removed invitation ID. |

Guest endpoints share the prefix `/v1/guest/{target_agent_id}/invitations`.
Use GET on that collection. POST to `/{invitation}/join` for the guest-only
media token, then connect using LiveKit. POST to `/{invitation}/speech`
with `request_id` and `text`. GET `/{invitation}/speech/{event_id}`
returns the receipt. POST to `/{invitation}/leave` to relinquish the invitation.
The guest does not receive the host's credentials or primary room name.
Existing general delegation endpoints under `/v1/delegate` require the
registered target in the `X-Target-Agent-Id` header with the bearer token.
Guest logins cannot use them.

A credential must have exactly one scope and one space. Both the target
identity and the issuer must be active. Only the session owner who issued
the credential and has administrative access to both agents can invite.
Session recording consent and the space's capture policy must be active.
Sharing a live feed requires raw media authorization. A credential alone
cannot open a space. An invitation cannot carry into another session.

Only the authenticated responder with `events:write` for the hosting agent can POST
`/v1/sessions/{session}/guests/{invitation}/speech/{event_id}/claim` and
`/v1/sessions/{session}/guests/{invitation}/speech/{event_id}/finish`.
A successful first claim returns the speech text and assigned voice.
Finish records `played`, `interrupted` or `failed`. `played` means the
worker drained its audio queue. It cannot prove the listener heard the audio.

If dispatch fails, resubmit the same text and request UUID. Only a pending
request can be claimed. A changed payload with the same UUID conflicts.
A lost worker after claim can leave delivery uncertain. Do not automatically
resubmit under a new UUID. A 403 or 404 requires resolving identity or grant
state, and a 409 indicates a session or request conflict. A 503 on removal
means the Hub withdrew access but live cleanup needs a retry. Stop publishing
locally and retry the original removal.
