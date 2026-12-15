# Manage a research grant

An operator changes one grant in the selected deployment's existing 4.x binding secret. This command never reads source documents or provider credentials. The Hub evaluates the current principal, membership, grant and source account when research is requested.

```mermaid
flowchart LR
    S[Selected environment] --> B[Current 4.x bindings]
    G[One approved grant] --> H[Hub membership and account]
    H --> C[Candidate binding version]
    B --> C
    C -->|Promote if current version still matches| A[Active bindings]
    A --> R[Hub research authorization]
```

## Select one environment

Use the activated Marvain CLI and explicit root `--config` and `--env` options. Set `CONFIG` and `GRANT_FILE` to absolute file paths. The selected environment must contain `aws_profile`, `aws_region`, `stack_name` and the exact `sam.parameter_overrides.MarvainV4BindingsSecretArn` issued for that stack's `v4-bindings` secret. Conflicting profile, region or stack overrides stop the command.

The operator needs `secretsmanager:GetSecretValue` for the binding. Changes also use `secretsmanager:PutSecretValue` and `secretsmanager:UpdateSecretVersionStage`. Bind and amend require the configured HTTPS `resources.HubRestApiBase` and a human agent administrator's Cognito access token supplied through `MARVAIN_ACCESS_TOKEN`. The CLI uses `GET /v1/agents/{agent_id}/memberships` and `GET /v1/agents/{agent_id}/integration_accounts/{integration_account_id}`. A removed or offline provider does not prevent revocation.

## Prepare one approved grant

Use the existing agent UUID and the human principal issued by TapDB and recorded in the server's `humans` bindings. Select a distinct operational source UUID for each new grant. Retain that UUID through amendments. The grant file must contain one JSON object with the following fields. Keep the file private and outside the repository. Exclude credentials and tokens.

| Fields | Values |
|---|---|
| `agent_id`, `principal_euid`, `source_id` | The same selections supplied to the command |
| `provider`, `account_id`, `external_account_id`, `credentials_secret_arn` | Exact active integration account values. Use the integration account UUID for `account_id`. The credentials ARN must be under the stack's integrations path. |
| `region`, `purpose`, `status`, `expires_at` | The selected AWS region, `research`, `active` and a timestamp with offset or explicit null |
| `scope`, `export_version` | One approved [provider selector](research_sources.md). Specify the S3 version for an authorized Dot or Marvain export and omit it otherwise. |
| `read`, `archive`, `reuse`, `after_disconnect`, `combine` | Separate booleans for acquisition, retention, reuse, continued use after disconnect and cross-source synthesis |
| `audiences`, `processor` | An explicit array drawn from `private`, `shared`, `team`, and a processor of `local` or `openai` |
| `sensitive`, `existence_sensitive` | Separate booleans for content sensitivity and whether a notice could reveal a private fact |
| `channels`, `full_channels` | Permitted [private destinations](brief_delivery.md) and an explicit subset of `email` or `slack` allowed to retain a full copy. Use empty arrays when none are permitted. |

For a native Marvain session use the exact session UUID in the single selector {"session_id":"<service-issued UUID>"}. Use only the private audience and inbox channel, set archive to true, leave full_channels empty and omit export_version. The account's public_base_url must be the trusted HTTPS Hub URL including its deployment stage. An agent administrator who owns the scene must complete the [private session identity check](colleague.md) for each import. A binding alone cannot export a session.

## Apply an operation

Each line below represents a separate decision. Run only the selected operation. Root `--dry-run` previews the phase, agent and source without opening the grant, reading a secret or contacting the Hub.

```sh
marvain --config "$CONFIG" --env "$ENVIRONMENT" research bindings status --agent-id "$AGENT_ID" --principal-euid "$PRINCIPAL_EUID" --source-id "$SOURCE_ID"
marvain --config "$CONFIG" --env "$ENVIRONMENT" research bindings bind --agent-id "$AGENT_ID" --principal-euid "$PRINCIPAL_EUID" --source-id "$SOURCE_ID" --grant-file "$GRANT_FILE"
marvain --config "$CONFIG" --env "$ENVIRONMENT" research bindings amend --agent-id "$AGENT_ID" --principal-euid "$PRINCIPAL_EUID" --source-id "$SOURCE_ID" --grant-file "$GRANT_FILE"
marvain --config "$CONFIG" --env "$ENVIRONMENT" research bindings disconnect --agent-id "$AGENT_ID" --principal-euid "$PRINCIPAL_EUID" --source-id "$SOURCE_ID"
marvain --config "$CONFIG" --env "$ENVIRONMENT" research bindings revoke --agent-id "$AGENT_ID" --principal-euid "$PRINCIPAL_EUID" --source-id "$SOURCE_ID"
```

| Operation | Effect |
|---|---|
| `status` | Reports the configured state or `unbound`. Review effective rights through [research sources](research_cli.md). |
| `bind` | Adds one active grant. Repeating an identical grant leaves the version unchanged. |
| `amend` | Replaces one complete grant or reconnects a disconnected account. Changes to authority, scope or disclosure policy can partition evidence, so previous results may become unavailable. A different provider or account requires a fresh source UUID. |
| `disconnect` | Stops acquisition. Search continues only where the grant allows archival reuse after disconnect and remains valid. |
| `revoke` | Stops acquisition and reuse, keeping the retired grant and its history. A later authorization requires a new source UUID. |

The receipt reports the selected source, operation, status, change flag and binding version. It says nothing about provider reachability, archive coverage or delivery. A change writes a [candidate version](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutSecretValue.html) and [moves AWSCURRENT](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_UpdateSecretVersionStage.html) from the original version. A concurrent update can reject promotion. Review the active binding in that case before resubmitting. The command never automatically retries a conflicting promotion.
