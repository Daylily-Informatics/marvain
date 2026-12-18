# Agent Hub (AWS SAM) — Multimodal Personal Agent Hub + Satellites

This repository is a **concrete starter** for a "rank‑4+" multimodal personal agent hub:

- **Authoritative Hub** (single source of truth): identity graph, memory tiers, consent/policy, presence, sessions
- **Satellites** (devices / awareness bubbles): authenticate as unique devices, send events, receive commands
- **Autonomy**: scheduled ticks + background planner
- **Tool execution**: permission-scoped, auditable
- **Tamper-evident audit**: append-only objects in S3 Object Lock (WORM)

AI components (not AWS-specific):

- **OpenAI Realtime API**: low-latency speech-to-speech + multimodal I/O
- **OpenAI Responses API**: deliberative planner + tool calling
- Optional: **OpenAI Agents SDK** tracing

Realtime media plane:

- Designed to pair with **LiveKit** (Cloud first or self-host later). The Hub provides the sideband control channel and persistent state.

## Research, recall and private briefs

Start with [Research and private briefs](docs/research.md) for source permissions,
version history, private comparisons, follow-up and recovery. See
[Conversation and recall](docs/colleague.md) for live evidence and attribution.
Source access, inbox delivery and permission to act are separate decisions.

## Marvain 4.2 deployment

The CLI uses `cli-core-yo==3.0.3`. The Hub uses FastAPI, Jinja2 and
`daylily-auth-cognito[web,cli]==4.0.0` with Marvain's own Cognito pool,
Hosted UI and Google identity provider. LSMC Login and Login GUI 4.5.18 are
separate services. Marvain has no broker dependency.

Start browser sign-in at the stack's `CognitoLoginUrl`. The Hub prepares
one-use PKCE transactions in the stack's DynamoDB table, with a ten-minute
expiry. Use HTTPS for callbacks and sign out. After upgrading, sign in
again and start any pending identity checks with the new credential.
See the [authorization and recognition API](docs/authorization.md) for
the bearer, session, WebSocket and consent contracts.

The Hub and responder must deploy together. Both use the stack's
`LiveKitAgentName` as `LIVEKIT_AGENT_NAME`. A persona name is not a
dispatch address. Operator command `marvain deployment room-dispatches
--room "$ROOM"` calls LiveKit's dispatch API for that exact room and
reports job status and worker IDs without message or media content.

### Database identities

Marvain uses `daylily-tapdb==16.0.0` with the `gui` extra for the Hub.
Keep the existing Aurora cluster and pool when upgrading. Review
[TapDB 16 migration](https://github.com/Daylily-Informatics/daylily-tapdb/blob/16.0.0/docs/tapdb-16-release-notes.md)
with the database owner first. Resolve outstanding writes using the old
template coordinates. Keep issued IDs, lineage and stored template definitions
unchanged. Marvain reads the 32 exact historical `MVN` definitions from
4.0.23 and their linked XRF identifiers through the same access policies.
The Hub and writer resolve operational source receipts under either stored
coordinate in one query. New records use only the current `marvain` templates
and typed references. An original command can replay its adopted result.
Do not submit a previously written source as a new command.
Fresh schema initialization is for empty databases only.

| Stack input or output | Purpose |
| --- | --- |
| `MarvainAuroraSecretArn` output | Database operator only. No Lambda receives the owner credential. |
| `OperationalDbSecretArn` input | Data API and TLS connection credential for Marvain-owned operational tables. The `DbSecretArn` output exposes this reference. |
| `TapdbRuntimeSecretArn` and `TapdbRuntimeUsername` inputs | Separate constrained TapDB principal bound to `/tmp/marvain-tapdb.json` for Hub and writer. |

Use a personal PlatformPowerUser profile for Ohio operator commands. Pass
the explicit config, environment, profile and region on every invocation.
Use the database owner's native TapDB 16 operator environment and the
historical registries for adoption. Require PostgreSQL 18.6 tools and
the supported Aurora writer patch. Fresh stacks select Aurora PostgreSQL 18.6. Manage existing engine upgrades separately.

Follow the [in-place migration guide](https://github.com/Daylily-Informatics/daylily-tapdb/blob/39704d4/docs/marvain-migration-to-16.md)
for the exact operator commands. This installation uses a shared, explicitly
owned public schema. Run the [TapDB migration operator](https://github.com/Daylily-Informatics/daylily-tapdb/tree/d21a33d)
in its own environment. Its hosted identity support and Aurora migration
fixes are separate from the application's pinned 16.0.0 package. Preserve
the original registry for inventory. Supply the current registry for new
template claims. After migration, use native `tapdb db data seed` with
`--skip-existing` and `tapdb db runtime-principal bind` with its reviewed
plan. Both commands must receive `--hosted-config-identity /tmp/marvain-tapdb.json`.
The operator's local configuration path must never become the hosted identity.

1. Run `marvain deployment migration-inputs --deployer-profile "$DEPLOYER_PROFILE" --execution-role-name "$CFN_ROLE_NAME" --target-version 18.6`
   with the database operator selected through the root CLI option `--profile`.
   The operator reads Aurora and the stack. Only the personal
   `MarvainOhioDeployer` session reads the execution role. A denied lookup
   leaves the command unsuccessful. For the specific implicit PostgreSQL schema owner
   case, `marvain deployment align-public-owner` names the database owner
   explicitly. It refuses to take another owner's schema.
2. Create each credential once with `marvain deployment create-database-secret`
   and use native `tapdb db runtime-principal bootstrap` for each login.
   Use `marvain_operational` with `marvain deployment grant-operational-access`
   after creating the operational tables. The login gets no future-table,
   delete or TapDB grants. Bind the separate TapDB runtime through its native
   operator after migration at the hosted path. Use TLS with verify-full.
3. The writer commits the resulting identifier in the TapDB inbox before
   committing operational status. A redelivery reuses that result. Before
   switching, reconcile old processed receipts with their written projections
   through the TapDB ORM. The operator-only command
   `marvain deployment adopt-writer-results --operator-config "$OPERATOR_CONFIG" --attribution "$ACTOR" --cluster "$CLUSTER"`
   plans in a read-only transaction. Under the preserved migration's
   maintenance authority, after quiescence and before activating the writer,
   apply the same operation with an attributed write and `--apply`. A missing
   or conflicting projection aborts the transaction. Reruns leave adopted
   receipts alone. This procedure never reconstructs an identifier.
   Dot stays disabled unless separately provisioned. Enabling it needs
   an independent tenant binding and transport login, plus explicit grants on
   the two Dot event tables for the service and writer.
4. Build from an exported numeric tag on the approved regional EC2 host. Activate the
   tagged tree at `/home/ubuntu/marvain-$RELEASE` and run the maintained
   [release script](infrastructure/build_release.sh) in an ubuntu tmux
   session with the tag, instance ID, builder role ARN, worker repository URI,
   recognition repository URI and explicit AWS region in that order. It publishes both images and
   packages SAM. The builder needs no database credentials.
5. Use `marvain deployment prepare-release-config` with both published
   digest URIs, version, runtime secret ARNs and TapDB username. It writes
   a new private config with the selected personal profile. Keep the release
   bundle and parameter file together. The administrator manages the
   stack-specific Lambda permissions boundary and execution role.
   Both the deployer and CloudFormation execution role need
   `cloudformation:CreateChangeSet` on the regional SAM transform
   `arn:aws:cloudformation:us-east-2:aws:transform/Serverless-2016-10-31`.
   A transform denial before stack execution requires correcting the policy
   on the denied principal. Reuse the staged release after the correction.
   Leave the migrated database and paused traffic in place.
6. After database adoption and runtime binding, select the authorized
   deployer profile explicitly. Deploy both services using the same release
   with `marvain deploy --no-guided --prebuilt-template "$SAM_TEMPLATE" --execution-role-arn "$ROLE_ARN"`.
   Use the CloudFormation disposition for deployment and the LiveKit room
   dispatch for routing. Keep the writer paused if the data cutover stops.

### Identify databases and consumers before retirement

Use the personal Ohio operator profile with the original environment.
Run these read-only commands before taking down the stack or its Data API.
Keep their output in the private maintenance record.

```bash
operator=(marvain --json --config "$APP_CONFIG" --env "$ENVIRONMENT"
          --profile "$OPERATOR_PROFILE" --region "$REGION" deployment)
"${operator[@]}" retirement-inventory
"${operator[@]}" retirement-consumers
"${operator[@]}" retirement-references --scan-region us-east-2 --scan-region us-east-1
"${operator[@]}" retirement-network
```

The inventory includes the selected stack and names prefixed with its name
and a hyphen. Review each independently. A null policy means the template
omits DeletionPolicy. AWS applies the resource type's default. The consumer
report identifies database owners, logins, current client sessions and
matching regional CloudFormation parameters. Paused applications may have
no sessions. Shared credentials, hard-coded clients and historical users
cannot be excluded by this report. Check the deployed template for internal
references. The references command lists stacks named for Marvain and
looks for stack imports, parameter and output references, and Lambda
environment or layer references across the supplied regions. It reports
names only. The network command lists VPC interfaces and active peerings
in the selected deployment region. Neither covers external OAuth clients,
third-party integrations or all access through shared AWS accounts.
Present affected resources, users, retention and unresolved
dependencies before asking for destructive approval. These read commands
do not authorize teardown.

After explicit retirement approval, select the original inventory receipt
for `deployment retire-build-assets --inventory "$INVENTORY"`. The default
lists the source bucket and three ECR repositories owned by the release
prerequisite stack. Adding `--apply` permanently removes their object
versions and image digests. Application artifact and audit buckets are
outside this command. Keep the build assets if the release must be
redeployable without a rebuild. The command does not delete stacks.
Use CloudFormation's final stack disposition to record each deletion.
Resolve a failed deletion through the administrator before retrying.
The normal deployment role cannot perform a full teardown.

### Recover a failed application update

Keep the saved maintenance record and keep traffic paused. The database
conversion runs independently of CloudFormation. An application rollback
does not undo the database conversion. Never reopen the previous Hub or
responder against an incompatible schema.

Use the original stack events to identify both the first deployment error
and any failure to reverse changes. Use the UTC start of each operation
to isolate the affected resources. The command omits resource properties.
Treat service error text as private operational evidence.

```bash
marvain --json --config "$APP_CONFIG" --env "$ENVIRONMENT" \
  --profile "$OPERATOR_PROFILE" --region "$REGION" deployment stack-failures \
  --started-at "$STARTED_AT"
```

If an IAM event reports a missing entity, correlate its request ID with
CloudTrail before retrying. A prior rollback can remove a boundary and then
stop while restoring a policy. Retrying the removal against the same role
can fail even if the role still exists. The operator uses the personal Ohio
profile to read global IAM events in us-east-1 for the stack execution role.
CloudTrail delivery can lag stack events. An empty interval is inconclusive.

```bash
marvain --json --config "$APP_CONFIG" --env "$ENVIRONMENT" \
  --profile "$OPERATOR_PROFILE" --region "$REGION" deployment rollback-iam-events \
  --started-at "$STARTED_AT"
```

Match each failure to the preceding successful changes. If a boundary
was already removed, have the administrator restore the expected
pre-rollback state on the affected roles before continuing. Keep traffic
paused while the administrator resolves policy drift.

For example, a change set that only
references existing queues and the Aurora cluster can still require
`sqs:GetQueueAttributes` and `rds:DescribeDBClusters` on the execution
role. Use `marvain deployment resource-ids` with the explicit operator
profile to identify the stack-owned targets for the administrator.

If the stack reaches `UPDATE_ROLLBACK_FAILED`, use the original maintenance
record to show the target and its associated execution role.

```bash
marvain --json --config "$APP_CONFIG" --env "$ENVIRONMENT" \
  --profile "$OPERATOR_PROFILE" --region "$REGION" deployment continue-rollback \
  --record "$RECORD"
```

Resolve the rollback failure with the administrator before using `--apply`.
Restoring a role's previous configuration can require removing a newly
attached boundary. After removing it, a policy conditioned on that boundary
cannot restore the previous inline policy. Review both
`iam:DeleteRolePermissionsBoundary` and `iam:PutRolePolicy` for the
specific affected roles with the administrator. Do not leave recovery
exceptions in the normal deployment role. Obtain approval for
the rollback's resource changes. The command continues the rollback
without forcing completion, skipping resources or passing a new role.
The request ID records submission. Follow the stack through
`UPDATE_ROLLBACK_COMPLETE` using `marvain status` with the same operator
settings. If it fails again, use the new failure event to scope recovery.
Retry the selected tagged release only after addressing the original
deployment error. See [ContinueUpdateRollback](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_ContinueUpdateRollback.html).

### Maintenance and recovery

Use the operator environment in [the Conda definition](environment.yaml).
For an existing Marvain environment install the specified PostgreSQL 18.6
package with Conda. This supplies TapDB's native backup and restore tools
without replacing the workstation's other PostgreSQL installation.

Run `marvain --json --config "$APP_CONFIG" --env "$ENVIRONMENT" --profile "$OPERATOR_PROFILE" --region "$REGION" deployment maintenance-inputs`
before maintenance. Save the JSON privately with the change record. It
includes Aurora recovery times in UTC, the writer and parameter groups,
enabled schedules, queue mappings, Lambda concurrency and responder count.
A null concurrency means unreserved. Restoring it to zero would leave the
function paused.

With the operator's explicit AWS config and profile, select the source cluster
in TapDB's provider snapshot settings and use `tapdb --config "$SOURCE_CONFIG" --json backup create --class provider-snapshot`.
Preserve the receipt and pass its returned snapshot identifier to
`marvain deployment await-snapshot --snapshot "$SNAPSHOT_ID"` using the same
stack, profile and region. The RDS waiter reports when the asynchronous
snapshot is available. Live snapshots do not contain later writes.

Keep external recovery evidence. Quiesce producers and drain work before a
final capture. `marvain deployment migration-backlog` reports the owning
Marvain projection and outbox states together with approximate SQS counts.
A quiet SQS queue alone does not establish that a record was written. Use the [TapDB migration procedure](https://github.com/Daylily-Informatics/daylily-tapdb/blob/16.0.0/docs/operator-migrations.md)
for the logical backup, native fences and historical adoption. An Aurora
major upgrade cannot be reverted in place. Restoring a snapshot creates a
separate cluster. Keep the original protected and reconcile identifiers
issued since that recovery point before resuming any writer. Restore only
the consumers, schedules, responder count and entry points that were active
in the maintenance record.

Use `deployment maintenance-traffic --record "$RECORD" --phase close-ingress`
to pause the producer schedules, responder, Hub and WebSocket entry points.
Leave delivery enabled while outstanding work completes. After draining, use
`--phase pause-consumers` to pause the dispatcher, queue mappings and other
functions. Allow invocations already running to finish. Keep the original
private record for both resumption phases. After an authorized recovery or
successful cutover, run `--phase resume-consumers`, then `--phase open-ingress`.
Restore a completed deployment only after its runtime bindings are ready.

For an approved in-place major change, after the final recovery capture, use
`deployment upgrade-aurora --cluster "$CLUSTER" --version-target "$VERSION" --cluster-parameter-group "$CLUSTER_GROUP" --instance-parameter-group "$INSTANCE_GROUP"`.
Adding `--apply` submits the change immediately. Record the RDS request ID.
Use RDS lifecycle events to follow the change. An accepted request does not
establish the writer patch required by `tapdb aurora version`.
Use `deployment await-upgrade` for the outcome. If RDS returns to the old
version, use `deployment upgrade-events` and `deployment upgrade-diagnostics`
to identify the cause before retrying. For a diagnosed memory shortfall,
record the existing Serverless v2 range with `deployment aurora-capacity`
and use the approved temporary range for the upgrade only. Restore the
recorded range after the engine operation. The migration guide includes
the capacity commands and the evidence for the Ohio instance.

## Implementation Status

Current implementation status is generated from repository checks in
`docs/IMPLEMENTATION_STATUS.generated.md` (generated by `scripts/generate_implementation_status.py`).
Treat planning documents as proposals unless they explicitly reference this generated status file.

## Route Coverage

HTTP route coverage is enforced with dynamic smoke tests:

- [tests/test_route_smoke_api.py](tests/test_route_smoke_api.py) enumerates every FastAPI route in [functions/hub_api/api_app.py](functions/hub_api/api_app.py) and fails if any route returns `404` or `500`.
- [tests/test_route_smoke_gui.py](tests/test_route_smoke_gui.py) does the same for GUI and local-control routes in [functions/hub_api/app.py](functions/hub_api/app.py).

WebSocket entrypoints are covered separately:

- [tests/test_ws_connect_handler.py](tests/test_ws_connect_handler.py) covers `$connect`.
- [tests/test_ws_disconnect_handler.py](tests/test_ws_disconnect_handler.py) covers `$disconnect`.
- [tests/test_ws_message_handler.py](tests/test_ws_message_handler.py), [tests/test_ws_actions.py](tests/test_ws_actions.py), and [tests/test_ws_device_callbacks.py](tests/test_ws_device_callbacks.py) cover `$default` message handling and action callbacks.

These are route-entry smoke/contract tests, not full behavioral proofs for every endpoint.

### TapDB graph API

Marvain mounts TapDB’s native DAG v2 routes directly on the Hub API. Use a Marvain
Cognito access token in the `Authorization: Bearer` header. A signed-in browser
can use its authenticated session. The API does not require opening the GUI.

The API and mounted read-only GUI both require a deployment-wide graph grant.
Set the SAM parameter `TapdbGraphReaderSubjects` to the comma-separated
verified Cognito subjects approved to read across all agents in this pool.
The empty value grants nobody access. Local GUI startup uses that same parameter.
Standalone API processes read `MARVAIN_TAPDB_GRAPH_READER_SUBJECTS`.
Email-domain admission and agent membership confer no graph permission.

| GET route | Purpose |
| --- | --- |
| `/api/dag/manifest` | Discover the advertised contract and query limits. |
| `/api/dag/v2/search?q=...` | Search visible records. |
| `/api/dag/v2/object/{euid}` | Retrieve an exact persisted object. |
| `/api/dag/v2/data?start_euid=...&depth=1` | Follow visible lineage from a returned identifier. |

TapDB 16 binds each runtime login to its resolved configuration path. Hosted Hub
and writer processes share a runtime login. Dot requires a separate login whose
tenant scope includes its configured agent UUID. The operator owns schema changes
and template seeding. An existing pre-11 database requires TapDB’s reviewed
integrity adoption before schema apply. Existing template coordinates and external
identifiers require an explicit data cutover before running the updated service.

For local API startup set `MARVAIN_TAPDB_CONFIG_SOURCE=file` and
`MARVAIN_TAPDB_CONFIG_PATH` to the absolute file bound to a local runtime
principal. Keep operator credentials out of the runtime config.
The former `initialize-prefixes` command has been retired. TapDB owns
issuer registration during fresh schema application. On existing databases
use its [preserved migration procedure](https://github.com/Daylily-Informatics/daylily-tapdb/blob/16.0.0/docs/operator-migrations.md)
with the original issuance profile and a reviewed runtime binding.
`marvain init tapdb` uses `MARVAIN_TAPDB_OPERATOR_CONFIG_PATH` on the
operator host. For fresh databases only, the hosted builder command `marvain deployment initialize-canonical`
uses `--stage login`, `--stage schema` and `--stage seed` in order. For Dot’s dedicated principal,
pass `--dot-tenant-id` with its binding’s exact agent UUID.

## Repo layout

- `template.yaml` — SAM/CloudFormation stack (Hub REST API, WebSocket API, Aurora Postgres Serverless v2 + Data API, SQS, S3, IAM)
- `layers/shared` — shared python library (RDS Data API, auth, policy, audit)
- `functions/hub_api` — FastAPI on Lambda (REST)
- `functions/ws_*` — WebSocket handlers (connect/disconnect/message)
- `functions/planner` — consumes transcript events, calls OpenAI Responses, writes memories + proposed actions
- `functions/tool_runner` — executes approved actions and persists results
- `apps/agent_worker` — container skeleton for LiveKit Agent + OpenAI Realtime
- `sql/` — DB schema
- `scripts/` — helper scripts (DB init, backup/export)

## Environment (Conda; primary)

This repo uses a **Conda** env named `marvain` (Python **3.12**, matching the Lambda runtime).

```bash
source ./activate
marvain doctor
```

The activation script creates the `marvain` Conda environment from `environment.yaml` when it is missing and installs this checkout in editable mode.

## Destructive reset for disposable installations only

Skip this section on upgrades. Destroying the production stack can remove
the database, Cognito identities and credentials.

If you want a true “start over”, follow `QUICKSTART.md` (full workflow). The commands below are the same idea, but inlined here for convenience.

> Safety: the commands below can delete AWS resources and local state.

### A) AWS: delete the CloudFormation stack

1) (Recommended) capture the bucket names **before** teardown:

```sh
source ./activate
marvain --profile <aws-profile> --region <aws-region> monitor outputs
# optional: write outputs into your config for later reference
marvain --profile <aws-profile> --region <aws-region> monitor outputs --write-config
```

2) Tear down the stack:

```sh
marvain --profile <aws-profile> --region <aws-region> teardown --yes --wait
```

### B) AWS: best-effort delete retained S3 buckets

In `template.yaml`, both buckets are configured with `DeletionPolicy: Retain`:

- `ArtifactBucket` (Retain)
- `AuditBucket` (Retain + **S3 Object Lock**, default 10-year governance retention)

That means stack deletion will **not** delete them.

If you captured `ArtifactBucketName` / `AuditBucketName`, try:

```sh
# Replace these with values printed by: marvain ... monitor outputs
ARTIFACT_BUCKET="..."
AUDIT_BUCKET="..."

# Artifact bucket: usually deletable once emptied
aws s3 rb "s3://${ARTIFACT_BUCKET}" --force

# Audit bucket: may fail if it contains Object-Lock-protected objects
aws s3 rb "s3://${AUDIT_BUCKET}" --force
```

#### If you forgot to run `monitor outputs`

If the stack still exists, you can often recover the bucket names from CloudFormation outputs:

```sh
STACK_NAME="marvain-<user>-<env>"  # e.g. marvain-major-dev (from your config)
aws cloudformation describe-stacks \
  --stack-name "${STACK_NAME}" \
  --query 'Stacks[0].Outputs[?OutputKey==`ArtifactBucketName` || OutputKey==`AuditBucketName`].[OutputKey,OutputValue]' \
  --output table
```

If the stack is already deleted, you have to fall back to heuristics (less reliable). A common one is that CloudFormation-generated bucket names include the stack name, so you can list buckets and filter by substring:

```sh
STACK_NAME="marvain-<user>-<env>"  # must match the stack name you deployed
aws s3api list-buckets --query 'Buckets[].Name' --output text \
  | tr '\t' '\n' \
  | grep "${STACK_NAME}" || true
```

If you get multiple candidates, you can identify the **audit** bucket by checking whether Object Lock is enabled (it will typically succeed for the audit bucket and fail for the artifact bucket):

```sh
for b in $(aws s3api list-buckets --query 'Buckets[].Name' --output text | tr '\t' '\n' | grep "${STACK_NAME}" || true); do
  if aws s3api get-bucket-object-lock-configuration --bucket "$b" >/dev/null 2>&1; then
    echo "${b}  (ObjectLock: enabled)"
  else
    echo "${b}  (ObjectLock: not enabled / unknown)"
  fi
done
```

If `AuditBucket` deletion fails due to Object Lock retention, the practical “reset” approach is:

- leave the audit bucket alone, and/or
- deploy a new stack name (fresh resources) instead of trying to hard-delete locked audit history.

### C) Local: delete config, build artifacts, and the Conda env

1) Remove local config (this deletes your saved device token):

```sh
# OPTIONAL: backup first
cp -v "${XDG_CONFIG_HOME:-$HOME/.config}/marvain/marvain-config.yaml" \
  "${XDG_CONFIG_HOME:-$HOME/.config}/marvain/marvain-config.yaml.bak" 2>/dev/null || true

# Delete config (canonical + legacy fallbacks)
rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/marvain/marvain-config.yaml" \
      "${XDG_CONFIG_HOME:-$HOME/.config}/marvain/marvain.yaml" \
      "${XDG_CONFIG_HOME:-$HOME/.config}/marvain/config.yaml" \
      "$HOME/.marvain/config.yaml"
```

2) Remove repo build artifacts:

```sh
rm -rf .aws-sam
```

3) Remove the Conda environment:

```sh
conda env remove -n marvain
```

## Deploy (AWS)

Prereqs:

- Conda (Miniconda/Mambaforge)
- AWS credentials configured (profile/region)
- SAM CLI available as `sam`
- Docker

### 1) Build

```bash
marvain build
marvain build --dry-run
```

### 2) Deploy (guided)

```bash
marvain config init --profile <aws-profile> --region <aws-region> --env dev
marvain deploy
marvain deploy --dry-run
```

Notes:

- `marvain deploy` defaults to **guided** (interactive) SAM deploy.
- For a fully non-interactive deploy (no stdin prompts), use:
  - `marvain deploy --no-guided`
- `deploy` runs a `sam build --clean` first so Lambda functions include vendored dependencies.

Notes:

- `marvain config init` writes to `${XDG_CONFIG_HOME:-~/.config}/marvain/marvain-config.yaml` by default.
- Treat that config as **secret** once you run `marvain bootstrap` (it will store a device token).
- If you choose to write a repo-local config (e.g. `--write marvain.yaml`), it is gitignored.

### 3) Initialize the database schema (pgvector + tables)

```bash
marvain init db
```

### 4) Bootstrap your first agent/space/device

```bash
marvain bootstrap --agent-name Forge --space-name home
marvain bootstrap --dry-run --agent-name Forge --space-name home
```

### 5) Start the Local GUI

The GUI runs locally on your machine and connects to deployed AWS resources (Aurora, Cognito, S3).

```bash
# Write stack outputs to marvain-config.yaml
marvain monitor outputs --write-config

# Start the local GUI server (background mode, default)
marvain gui start

# Or just `marvain gui` (defaults to start)
marvain gui
```

Visit [https://localhost:8084/](https://localhost:8084/) to sign in through Marvain's Hosted UI.

#### GUI Lifecycle Commands

| Command | Description |
|---------|-------------|
| `marvain gui start` | Start GUI server (background by default) |
| `marvain gui stop` | Stop the running GUI server |
| `marvain gui restart` | Stop then start the GUI server |
| `marvain gui status` | Show whether GUI is running, PID, port |
| `marvain gui logs` | Show/tail GUI server logs |

**Options:**

```bash
# Start in foreground (blocking, Ctrl+C to stop)
marvain gui start --foreground

# Use different host/port
marvain gui start --host 0.0.0.0 --port 8080

# Disable auto-reload
marvain gui start --no-reload

# Force kill (SIGKILL instead of SIGTERM)
marvain gui stop --force

# Follow logs in real-time
marvain gui logs --follow

# Show last 100 lines of logs
marvain gui logs --lines 100
```

**Files:**
- PID file: `.marvain-gui.pid` (in repo root)
- Log file: `.marvain-gui.log` (in repo root)

## Invite a guest AI

Use **Live Session → Guest AIs** to invite a registered AI to speak, hear
the microphone or see the camera for one session. Each permission starts
off. See the [host controls, MCP connector and API contract](docs/live-guests.md).

## Run the realtime agent worker (local)

The agent worker is a fully functional LiveKit voice agent that connects to OpenAI's
Realtime API, ingests transcripts to the Hub, and hydrates conversation context
(recent events + recalled memories) on session start.

```bash
cd apps/agent_worker
export LIVEKIT_URL=...
export LIVEKIT_API_KEY=...
export LIVEKIT_API_SECRET=...
export OPENAI_API_KEY=...
export HUB_API_BASE=...
python -m worker
```

## Notes

- **Privacy mode** is enforced at the Hub: when ON, events are accepted but not persisted or queued.
- Device auth uses opaque device tokens (hash stored server-side). Swap to Cognito/IoT later if desired.
- Audit is written to an S3 Object Lock bucket with a hash chain (verify offline).
  
## AND

- I'd like marvain to be able to manage other agents on my and its behalf. 

### Daylily Virginia deployment

Use the dedicated `marvain-daylily` profile in `us-east-1` for `marvain4-prod`.
The Daylily administrator provisions [the deployment role](infrastructure/daylily_operator.py)
once. The profile assumes that role from `daylily-service`. The deployment uses
CloudFormation with the operator session and a runtime permissions boundary.
Keep the builder and provider credentials in the same account and region.
Run `marvain deployment update-builder-stack` to apply a corrected prerequisite
template after a failed resource creation. Use the builder outputs for the
tagged release and pass the region as the final build argument.
For a new database, use the login stage for both the operational and TapDB
runtime credentials. Apply operational grants only to `marvain_operational`.
Use the TapDB login for schema and seed. Keep the responder count at zero
until the new worker token is bound to the agent.

For an update, run `marvain deployment release-baseline --destination "$PRIVATE_RECORD"`
with the selected Virginia configuration. Use a new absolute filename outside
Git. The private record includes the original stack template, parameters,
responder revision and Aurora recovery window. Keep the previous packaged
release and distinguish the active revision from a user acceptance receipt.

Use `marvain deployment builder-access` for the instance and SSH ingress.
For a builder with Session Manager enabled, the administrator can authorize
`builder-ssh --builder-instance-id "$BUILDER_ID"` in the
[Daylily provisioning script](infrastructure/daylily_operator.py). This targets
a single instance and the operator's own session. It leaves inbound rules intact.
Use the [AWS Session Manager SSH transport](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-getting-started-enable-ssh-connections.html)
with OpenSSH's ProxyCommand set to
`marvain --config "$MARVAIN_CONFIG" --env prod deployment builder-ssh-transport`.
Keep the existing trusted host key and operator SSH identity. Run the release
build as ubuntu in a named tmux session on the selected builder.

For the first research release, build and publish the tagged bundle before
applying [the additive database changes](docs/research.md#deployment-and-recovery).
On a provisioned database, select `marvain deployment initialize-canonical`
with the tagged registry and `--stage research` once. It authors the four
research definitions as the runtime user in one transaction. TapDB rejects
occupied coordinates and requires existing allocators. The bootstrap seed
stage provisions allocators and cannot run against the public schema.
Use the staged digest configuration with
`marvain deploy --no-guided --prebuilt-template "$SAM_TEMPLATE"` under the
Virginia operator session. Record the CloudFormation outcome before adopting
the new image parameters. Stop the dedicated builder when finished. Source
enrollments and delivery permissions are separate decisions.
