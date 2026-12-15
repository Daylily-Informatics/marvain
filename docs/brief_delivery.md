# Private briefs

A saved research answer creates a pointer in the authenticated recipient's inbox. The archive owns the answer and its evidence. Aurora stores recipient preferences, delivery state and receipts. A pointer confers no access to the answer. Every inbox operation checks the human principal, and every brief operation reopens the source grants. The Hub omits withdrawn items from listings.

```mermaid
flowchart LR
    A[Archive saves answer] --> B[Recipient inbox]
    B --> C{Current grants and recipient settings}
    C -->|Hold or missing enrollment| D[Decision receipt]
    C -->|Private pull| E[Inbox, Dot or satellite]
    C -->|Reserved| F[Gmail, Slack DM, Twilio or SNS]
    E --> G[Recipient action]
    F --> H[Provider receipt]
    G --> B
```

## Supported Hub API

Use Marvain human bearer credentials or a signed browser session. The UI at `/briefs` loads `GET /v1/agents`. All operations below use the prefix `/v1/briefs/{agent_id}`. No client can supply a principal, message, destination address, audience or urgency override.

| Method | Suffix | Behavior |
|---|---|---|
| GET | empty | List pointers and shared state. Pass the returned `next_before` UUID as `before` for the next page. |
| GET | `/preferences` | Fetch revision and settings. Revision zero and null settings mean no delivery grant. |
| PUT | `/preferences` | Replace settings with the expected revision. Remove retired destinations here. |
| GET | `/{brief_id}` | Explicit private open with body, state, policy decisions, a suggested destination and receipts. Routine findings stay in the inbox. With a pending trusted deadline the suggestion prefers eligible discreet notices in this order — push, SMS, Dot, Slack DM, email. It never reserves a destination, sends a copy or asserts that a provider is online. Opening leaves read status unchanged. |
| POST | `/{brief_id}/actions` | Record an action at the current inbox revision. |
| PUT | `/{brief_id}/timing` | Apply an explicit daily quiet interval after a separate early or late feedback receipt. |
| POST | `/{brief_id}/dispatch` | Authorize and offer one named channel using the latest grants and destination. A pull client consumes its response privately. |

To grant only private inbox and Dot offers, send the following JSON to the preferences endpoint with the current revision.

```json
{
  "revision": 0,
  "settings": {
    "timezone": "America/Los_Angeles",
    "quiet_start": "22:00",
    "quiet_end": "07:00",
    "silence": false,
    "allow_material_changes": true,
    "destinations": [{"channel":"inbox"}, {"channel":"dot"}]
  }
}
```

Use null for both quiet times to clear the interval. A destination appears at most once. For each action or dispatch, supply a new UUID as `operation_id` and the brief's `revision`. On transport interruption reuse the same request ID. Replays return the existing receipt without repeating the offer. HTTP 409 requires reviewing the current state. Revoked or absent briefs produce HTTP 404.

- For an action supply `action` as `read`, `dismiss`, `complete`, `defer`, `resume`, `too_early`, `well_timed` or `too_late`. Only `defer` takes `until`, a future timestamp with UTC offset. Deferral requests a later offer. Resume clears the deferral. Timing feedback records a receipt without marking the brief read or changing authority. Completion retires offers for this brief. It does not complete work in other systems.
- For dispatch also supply `preference_revision` and `channel`. A policy decision of `eligible` is only a preview. Dispatch checks provider availability. The endpoint sends exactly one requested destination. No background job or automatic channel switch is installed.

## Adjust timing across devices

In an open brief, choose **Too early** or **Too late**. Marvain records the feedback immediately. **Keep current settings** leaves delivery unchanged. **Apply daily quiet hours** updates future offers for this recipient and agent across devices. For an early offer choose a later end to quiet hours. For a late offer choose an earlier start. With no existing interval, choose both times. Set a time zone in Delivery preferences before using this feature.

An API client can submit the same change with `PUT /v1/briefs/{agent_id}/{brief_id}/timing`. Supply `feedback_id` from the action receipt's `operation_id`, the current `preference_revision`, and explicit `quiet_start` and `quiet_end` values in 24-hour HH:MM format. For example, if a 07:30 notice was too early, extend an existing 22:00–07:00 interval to 22:00–08:00. The response returns the updated preferences and revision. A concurrent preference change can cause HTTP 409. Review the current settings before applying the choice again.

This operation can only establish or extend quiet hours. Use Delivery preferences to shorten, replace or remove them. It preserves silence, recipient grants, deadline exceptions and the original time zone. A good-timing response only records feedback. None of these choices alters read status.

## Enrolling destinations

The recipient grants each channel through preferences. Every underlying source must permit that channel. Private delivery never uses the shared agent transcript or integration message history.

| Channel | Required setup and result |
|---|---|
| `inbox` | A signed-in human opens the saved pointer. Explicit dispatch returns a discreet offer. |
| `dot` | An authenticated private client pulls a discreet offer. Append its open_fragment to the configured Hub base URL plus `/briefs`. The recipient signs in and chooses **Open linked brief**. This route does not dispatch MCP handoff events or transfer human authority to a software principal. |
| `satellite` | A private client pulls an offer with fresh private audience evidence. A new listener or unknown scene suppresses the offer. No speech or room broadcast is generated. |
| `email` | Active Gmail account, `gmail:message:send` and one mailbox. Uses [Gmail messages.send](https://developers.google.com/workspace/gmail/api/guides/sending). |
| `slack` | Active Slack account, `slack:message:write` and a direct conversation ID starting with D. Uses [chat.postMessage](https://docs.slack.dev/reference/methods/chat.postMessage/). |
| `sms` | Active Twilio account, `twilio:sms:send` and one E.164 destination. Only a notice and an authenticated link are sent. |
| `push` | Enrolled private mobile endpoint in the Hub region. Uses [SNS Publish](https://docs.aws.amazon.com/sns/latest/api/API_Publish.html) and [APNS or GCM payloads](https://docs.aws.amazon.com/sns/latest/dg/sns-send-custom-platform-specific-payloads-mobile-devices.html). |

All four external destinations require an operator-issued `enrollment_id` UUID. Gmail, Slack and Twilio also require `integration_account_id` in preferences. Configure the account's default space, exact `config.allowed_destinations` and HTTPS `config.public_base_url` including any stage without a trailing slash. Retain the account's normal provider credentials. Add a `brief_recipient` object to its Secrets Manager secret with the following fields.

| Field | Value |
|---|---|
| `agent_id`, `principal` | Authorized agent UUID and actual human principal from the identity binding |
| `channel`, `enrollment_id`, `state` | One channel, unique enrollment UUID and `active` |
| `destination`, `public_base_url` | Exact private address or endpoint and trusted Hub base URL |
| `integration_account_id`, `space_id` | Matching integration account UUID and its default space UUID for Gmail, Slack or Twilio |
| `allow_full_copy` | Explicit boolean grant only when a private mailbox or direct conversation can retain a full copy |

For push set stack parameters `MarvainBriefPushEndpointArn` and `MarvainBriefPushSecretArn` together. Use a dedicated secret under the authorized integrations path containing the same recipient object, omitting account and space fields. The secret's destination must equal the configured mobile endpoint ARN. Mark the secret binding retired and withdraw the preference when a phone leaves service. Issue a fresh enrollment UUID for its replacement. Pending requests cannot select a replacement address.

## Disclosure and timing

A private offer contains a generic prompt and a private reference. A nonsensitive title can appear in private Dot or email only with `allow_title` and trusted private audience evidence. Sensitive titles never appear. Existence-sensitive briefs stay in the authenticated inbox. The built-in research service currently treats ambient context as unknown. Satellite delivery therefore needs a live trusted audience integration. Client-supplied assurances cannot enable it.

For email and Slack DM only, `receive_full_copy` requires the recipient secret's `allow_full_copy` grant and current `allowed_full_channels` approval from every source. The option is exclusive with title previews. The Hub sends a generic subject and a plain-text attachment for email, or generic notification text and a private [Slack section](https://docs.slack.dev/reference/block-kit/blocks/section-block/) for bodies up to 3,000 characters. A known shared audience blocks full copies. External copies are subject to provider access and retention after delivery. Revocation stops future sends and opens through Marvain. External copies cannot be recalled by this API.

Silence, dismissal, read receipts and completed work stop further offers. An unanswered offer suppresses repetition across channels. A recipient can explicitly defer for another offer. Trusted operator work events supply `material_change_at`, `previous_deadline_at`, `deadline_at` and `completed_at`. A verified earlier future deadline can override a quiet interval or deferral only when permitted and when waiting would miss the deadline. The change must follow the start of each active hold and any earlier offer.

A dispatch receipt distinguishes `suppressed`, `outstanding`, `offered`, `reserved`, `accepted`, `declined` and `unknown`. Provider acceptance is separate from human receipt and timing feedback. Missing configuration remains outstanding. Review an ambiguous provider outcome before initiating another offer. No automatic retry occurs. Neither the Hub nor a connected provider can recall a request already handed off when a preference changes.
