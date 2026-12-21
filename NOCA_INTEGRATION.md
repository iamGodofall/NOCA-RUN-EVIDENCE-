# NOCA Run Evidence integration guide

This guide describes the supported source adapters and the intended host
capture deployment for NOCA. It is a compatibility guide, not an NVIDIA
endorsement or a certification of live NOCA runtime behavior.

The code and examples are tested with synthetic source fixtures and local
mock HTTP services. A live NOCA installation, target VM and OpenShell bypass
rehearsal are still release gates.

## 1. Choose the NOCA source mode

Native and Codex use the autonomous task store. Lite uses a separate session
and request store. Do not mix Native/Codex task records and Lite session
records in one package.

### Native or Codex: preferred public CLI snapshot

While the task still exists in its sandbox:

~~~bash
noca task events cua-1 --task-id YOUR_TASK_ID > task-events.json

noca-evidence create-noca \
  --input task-events.json \
  --output task-cli-evidence.json \
  --private-key signing-key.pem
~~~

The current Native event command returns a flat top-level task_id/events
object. The adapter also accepts the earlier wrapped command/ok/data.events
response. It preserves full source event rows, including type and
workflow_context when present.

The CLI event import records completeness_claimed=false. A returned response
does not authenticate the source, prove every event was exported, or supply
an externally verifiable checkpoint.

### Native or Codex: read-only database snapshot

If the database is securely copied before sandbox teardown, the adapter
supports schema version 1 of tasks.sqlite3:

~~~bash
noca-evidence create-noca-db \
  --state-dir /path/to/copied-agent-state \
  --task-id YOUR_TASK_ID \
  --output task-database-evidence.json \
  --private-key signing-key.pem
~~~

The adapter exports the task row, all visible step revisions, requests
including approval payloads and persisted responses, and matching event rows
inside one read-only transaction. The completeness claim is limited to those
matching rows visible in that transaction. The adapter does not authenticate
the database file or its history before acquisition.

### Lite: session snapshot

Lite keeps session and request history in lite.sqlite3:

~~~bash
noca-evidence create-noca-lite \
  --state-dir /path/to/copied-agent-state \
  --session-id YOUR_LITE_SESSION_ID \
  --output lite-session-evidence.json \
  --private-key signing-key.pem
~~~

The Lite adapter exports one session and its request rows from the version-1
schema in a read-only transaction. Lite does not persist response bodies in
this store. It also redacts/truncates request-body text and stores artifact
references rather than the artifact bytes. The companion preserves these
limits rather than inventing missing data.

## 2. Capture model and controller traffic

NOCA model traffic and target-controller traffic cross different host
boundaries. The intended deployment uses two gateways:

- Model Router gateway beside the NOCA host's Model Router.
- Controller gateway beside the target VM's Computer, Browser and Terminal
  services.

Each host writes its own collector journal with a distinct collector ID and
local hash chain. The package preserves separate collector groups. It does
not infer a globally ordered timeline from unsynchronised clocks.

### Model Router gateway

The example model route is in examples/capture-proxy-model.json.

~~~bash
noca-evidence proxy \
  --config /etc/noca-evidence/model-proxy.json \
  --journal /var/lib/noca-evidence/model-router.jsonl \
  --check-config

noca-evidence proxy \
  --config /etc/noca-evidence/model-proxy.json \
  --journal /var/lib/noca-evidence/model-router.jsonl \
  --collector-id noca-model-router-host
~~~

The NOCA provider base_url must point at the gateway listener root. The
OpenAI-compatible router appends the incoming /v1/... request path, so the
provider base_url must not itself append /v1 when the gateway route forwards
that path unchanged.

Supply the gateway's inbound proxy token and actual provider key through the
host service manager or protected secret mechanism. The gateway removes the
inbound Authorization header by default and injects the configured provider
key upstream.

### Target VM controller gateway

The example routes Computer, Browser and Terminal prefixes to their local
HTTPS services. It requires listener TLS certificate/key files and an
upstream CA bundle.

~~~bash
noca-evidence proxy \
  --config /etc/noca-evidence/controller-proxy.json \
  --journal /var/lib/noca-evidence/target-vm.jsonl \
  --check-config

noca-evidence proxy \
  --config /etc/noca-evidence/controller-proxy.json \
  --journal /var/lib/noca-evidence/target-vm.jsonl \
  --collector-id noca-target-vm
~~~

The sample gateway uses a dedicated bearer token stored in a protected file.
On POSIX systems, the file must be a regular non-symlink file and group/other
permissions are rejected. The gateway reads the token for every request to
support rotation without restart.

The upstream NOCA controller auth contract supports sha256-v1 token-file
entries. Derive the SHA-256 digest from the exact token bytes without a
trailing newline and configure the controller processes to use the hashed
token-file format. Configure the NOCA agent to trust the gateway listener
certificate and use its supported auth_token_ref or auth_token_file option.
Do not paste the raw token into committed configuration.

### Important deployment constraints

The gateway is a bounded HTTP proxy, not a transparent replacement for all
NOCA transports.

- Complete responses are buffered up to the configured limit, hashed and
  fsynced before delivery. SSE framing is preserved, but time-to-first-token
  is not.
- Oversized or truncated responses are recorded as response_incomplete with
  the digest of the captured prefix only. The partial response is not
  delivered as complete.
- Chunked inbound request bodies and Expect: 100-continue are rejected.
- WebSocket upgrades are not captured.
- Upstream redirects are blocked to avoid silent route escapes.
- No automatic retry is performed for state-changing operations.
- The gateway caps request/response sizes, aggregate buffer budget, concurrent
  in-flight requests and active worker connections.
- The gateway does not enforce host firewall or OpenShell network policy.

Before use, verify that the actual NOCA client HTTP behavior is compatible
with these constraints. Latency-sensitive streaming routes are not supported
by this gateway yet.

## 3. Prevent direct-route bypass

A gateway only observes traffic which crosses the gateway. A deployment is
not complete while the agent or sandbox can reach the provider or controller
directly.

The live deployment must:

1. Route model inference through the Model Router gateway.
2. Route Computer, Browser and Terminal service URLs through the target VM
   gateway.
3. Deny the sandbox direct access to target controller ports and provider
   destinations used by the task.
4. Apply firewall and OpenShell rules at the actual relevant namespaces and
   interfaces.
5. Execute direct-port and direct-provider bypass attempts from the real
   sandbox network namespace and retain the results.

The current gateway and CLI do not create these firewall or OpenShell rules.
They do not prove network-path exclusivity. Until bypass testing is complete,
host capture coverage must be described as not established.

## 4. Assemble one evidence package

### Native/Codex task plus both host journals

Export the task database and host journals before sandbox or host cleanup:

~~~bash
noca-evidence create-noca-evidence \
  --state-dir /path/to/copied-agent-state \
  --task-id YOUR_TASK_ID \
  --capture-journal model-router.jsonl target-vm.jsonl \
  --output task-evidence.json \
  --private-key signing-key.pem
~~~

The command combines the task snapshot with each independently verified host
journal under the task run ID. Collector groups remain distinct and must have
unique collector IDs.

### Lite session plus both host journals

~~~bash
noca-evidence create-noca-lite-evidence \
  --state-dir /path/to/copied-agent-state \
  --session-id YOUR_LITE_SESSION_ID \
  --capture-journal model-router.jsonl target-vm.jsonl \
  --output lite-session-evidence.json \
  --private-key signing-key.pem
~~~

The Lite source schema and run-ID namespace remain separate from Native and
Codex. The report retains Lite's response-body-unavailable limitation.

## 5. Verify on an independent machine

Obtain the public verification key and its expected fingerprint through a
channel independent of the evidence package.

~~~bash
noca-evidence verify \
  --input task-evidence.json \
  --public-key verify-key.pem \
  --expected-fingerprint TRUSTED_PUBLIC_KEY_SHA256

cd go-verifier
go test ./...
go vet ./...
go build -o noca-evidence-verify ./cmd/noca-evidence-verify

./noca-evidence-verify \
  --input ../task-evidence.json \
  --public-key ../verify-key.pem \
  --expected-fingerprint TRUSTED_PUBLIC_KEY_SHA256
~~~

Both implementations validate the outer package and every nested host
capture group. A valid signature establishes integrity relative to the
supplied key. It does not establish source authenticity, collector identity,
trusted timestamps, human identity or complete network coverage.

## 6. Reconcile the evidence

~~~bash
noca-evidence reconcile \
  --input task-evidence.json \
  --public-key verify-key.pem \
  --expected-fingerprint TRUSTED_PUBLIC_KEY_SHA256 \
  --output reconciliation.json
~~~

Exit status meanings:

| Exit | Result |
|---|---|
| 0 | corroborated, explicit identifier agreement only |
| 2 | signature or hash-chain verification failed |
| 3 | deterministic semantic inconsistency |
| 4 | one or more host responses incomplete |
| 5 | unknown linkage or insufficient cross-source evidence |

The reconciler checks Native/Codex request lifecycle and approvals, step
revision references, model request accounting, Lite request/error totals,
host collector groups, explicit correlation identifiers and artifact
observation-to-handoff consistency.

It never treats a normal NOCA request ID as a guaranteed cross-host
correlation ID. Current upstream clients do not guarantee a task-scoped ID
shared across model and controller traffic. A shared explicit ID remains a
link hint, not proof of causality or exact request/response pairing. Unknown
is the correct outcome when linkage is unavailable.

## 7. Release-blocking live rehearsal

Before the project is described as live-compatible or production-ready,
complete and retain the following on exact pinned NOCA commits:

1. Native task through the real Model Router gateway.
2. Real Computer, Browser and Terminal operations through the target gateway.
3. One real human approval and confirmation of its persisted decision.
4. Firewall/OpenShell direct-route bypass attempts from the actual sandbox.
5. Upstream refusal, timeout, partial response, size limit, token rotation,
   certificate failure and collector-write failure.
6. Export before teardown and verify on another machine with Python and Go.
7. Tamper tests for task database copy, collector record, journal header,
   artifact digest, outer chain and package signature.
8. Repeat for Codex and Lite.
9. Retain source commits, deployment configs, evidence packages,
   reconciliation reports, CI logs and independent verifier outputs.

Until these checks pass, the accurate status is experimental evidence and
provenance tooling with synthetic fixtures and mock-service tests. Do not
claim production certification, complete coverage, non-repudiation or an
official NVIDIA integration.
