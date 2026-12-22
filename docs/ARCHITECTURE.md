# Architecture and trust boundaries

## System overview

NOCA Run Evidence has three independent source classes:

1. NOCA execution state. Native/Codex task database, Lite session database,
   or operator-supplied Native task-event JSON.
2. Host-side capture. Digest-only HTTP exchanges observed at the NOCA Model
   Router and target controller boundaries. Each host writes its own local
   journal and chain.
3. Artifact provenance. Explicit pre-handoff file observations and later
   handoff rechecks, each bound by digest and size.

The collector does not treat these sources as interchangeable. Imported
agent history stays labelled as imported. Host observations stay labelled as
collector observations. Derived reconciliation findings remain a separate
report.

## Data flow

~~~text
                    NVIDIA NOCA
            +-------------------------+
            | Native / Codex task DB  |
            | Lite session DB         |
            | Task-events CLI JSON    |
            +------------+------------+
                         |
                         v
                 Read-only adapters
                         |
               +---------+----------+
               |                    |
               v                    v
         Task source events    Lite request events
               |                    |
               +---------+----------+
                         |
                         v
                Evidence package builder
                         |
              +----------+-----------+
              |                      |
              v                      v
       Model Router gateway   Target VM gateway
       local capture journal  local capture journal
              |                      |
              +----------+-----------+
                         |
                         v
              Multi-collector packaging
                         |
                         v
                SHA-256 outer event chain
                         |
                         v
                Ed25519 signed manifest
                         |
                         v
                 Portable JSON evidence
                         |
              +----------+-----------+
              |                      |
              v                      v
        Python verifier      Independent Go verifier
              |                      |
              +----------+-----------+
                         |
                         v
               Semantic reconciliation
                         |
                         v
      corroborated / inconsistent / incomplete / unknown
~~~

The gateways, adapters and verifiers are separate components. A successful
component test does not prove end-to-end deployment compatibility.

## Source adapters

### Native and Codex

The SQLite adapter reads tasks.sqlite3 in one read-only transaction. It
exports the selected task row, all visible step revisions, request rows
including approval payloads and persisted responses, and ordered task event
rows. The completeness claim is restricted to those rows visible in the
read transaction. It does not authenticate the database file or prove the
database was not modified before import.

The CLI JSON adapter accepts the current flat {task_id, events} response and
the earlier wrapped envelope. It does not claim completeness because the
operator controls which event responses are supplied.

### Lite

Lite is a separate session/request store. Its adapter reads lite.sqlite3 in
one read-only transaction and exports one selected session plus its ordered
request rows. Lite response bodies are not stored by the upstream database.
Request bodies are redacted/truncated upstream. The adapter records these
limitations rather than reconstructing missing content.

Native/Codex and Lite evidence use distinct package run-ID namespaces. The
reconciler rejects a mixed Native/Codex task header and Lite session header
inside one package.

## Host gateways

The host capture gateway is a bounded HTTP reverse proxy.

- Model gateway runs beside the NOCA Model Router.
- Controller gateway runs beside the target VM's Computer, Browser and
  Terminal services.
- Each gateway writes an independent collector journal and hash chain.
- Raw request and response bodies are buffered only within configured limits
  and are never written to the capture journal.
- The response digest is committed and fsynced before a complete upstream
  response is released to the caller.
- A truncated or oversized response is marked response_incomplete. The
  gateway does not release it as a complete response.
- The gateway has no automatic retry for state-changing operations.
- Inbound authorization is not forwarded by default. Common API-key, cookie,
  access-token, session-token and forwarded-identity headers are stripped.
  Upstream credentials are injected from protected files or environment
  variables.
- Upstream TLS verification is mandatory for HTTPS destinations.
- Response headers follow a strict allowlist. Only selected standard headers
  and X-Request-ID/X-RateLimit metadata are forwarded. Arbitrary X- headers
  and Set-Cookie are stripped.

The gateway currently buffers each full response up to its configured limit
before delivery. SSE framing is preserved, but time-to-first-token is not.
Chunked request transfer-encoding and Expect: 100-continue are not supported.
WebSocket upgrades are not captured. The proxy is not yet a transparent
replacement for every NOCA controller or model provider transport.

The gateway does not configure host firewalls, modify OpenShell policies, or
prove route exclusivity. If the agent or sandbox can reach a controller or
provider directly, the corresponding host capture coverage is incomplete or
unknown.

## Evidence package and verification

The outer package format remains noca-evidence/0.1. Its ordered event chain
binds each event to the prior hash. The Ed25519 signature binds the manifest.
The expected public-key fingerprint is a separate trust pin and should be
obtained outside the package.

Each embedded noca-host-capture/0.1 collector group is revalidated after
packaging by both the Python verifier and the separate standard-library Go
verifier. A valid outer package signature is not enough if a nested capture
chain is malformed or its event semantics are contradictory.

The Go verifier is an independent implementation of verification logic. It
does not authenticate the collector, the source database or the key owner.
The local hash chain is not an externally witnessed transparency log.

## Semantic reconciliation

The noca-reconciliation/0.1 report runs only after signature and chain
verification. It checks source consistency, request lifecycle transitions,
approval decisions, step revision references, model request accounting,
Lite request counts, capture group integrity and artifact handoff claims.

Status definitions:

- corroborated: at least one explicit shared identifier agrees and no known
  contradiction or incomplete host response was detected.
- inconsistent: a deterministic contradiction was detected.
- incomplete: at least one response was explicitly captured only partially.
- unknown: cryptographic verification passed, but explicit cross-source
  linkage or required capture evidence is unavailable.

Corroborated means identifier agreement only. It does not prove that two
records describe the same physical action, prove causality, or establish
network-path completeness. Current upstream NOCA client code does not provide
a guaranteed shared task-scoped correlation ID across Model Router and
controller requests. Unknown is therefore expected until a supported
correlation mechanism is present.

## Security invariants

- Evidence event ordering and content are bound into the outer SHA-256 chain.
- The Ed25519 signature covers the evidence manifest.
- The public-key fingerprint must be checked against a value distributed
  independently.
- Each host journal has its own collector ID, local sequence, genesis hash
  and final hash.
- Capture journal writers bind appends to the original regular-file identity,
  reject symlink/non-regular replacements, and enforce the expected file size
  before and after each fsynced append.
- Windows capture journals are created with a protected owner/SYSTEM DACL.
  Append handles reject reparse points and non-disk files, then validate the
  DACL before and after each append.
- Windows journal readers use a private-file handle, reject broad or inherited
  DACLs and revalidate the DACL after the bounded read.
- POSIX journal readers check owner-only permissions before and after a
  snapshot, and compare file identity, size, mode, modification time and
  inode change-time across the read.
- POSIX capture journals are created with owner-only permissions.
- Journal creation flushes the new file, requests macOS F_FULLFSYNC where
  supported, and on POSIX fsyncs the parent directory before reporting
  readiness.
- Failed journal or proxy initialization does not delete a path by name. An
  empty created journal is left for operator review.
- Nested journals are validated by two separate implementations.
- Raw HTTP payloads and authorization headers are not persisted by the
  gateway.
- Protected credential files are checked for regular-file status and
  restricted POSIX permissions, opened with no-follow semantics where
  supported, and read for each request so rotation is effective.
- Artifact hashing rejects symlinks where the platform provides no-follow
  opens and checks file identity, size and modification time across the read.
- CLI and database imports preserve their exact declared collection scope.
- A successful signature or hash check is never labelled as proof of event
  truth, source authenticity, collector identity, operator identity, trusted
  time or network-path coverage.

## Release-blocking validation

The following are not certified by current mock-service tests:

- Live NOCA Native execution through the Model Router gateway.
- Live Computer, Browser and Terminal traffic through the target-VM gateway.
- OpenShell and firewall policy enforcement against direct-route bypass.
- Human approval recording with independently authenticated operator identity.
- Cross-host correlation and causal ordering.
- Codex and Lite live deployment compatibility at pinned NOCA commits.
- Streaming latency behavior and full transport compatibility.
- Independent-machine package verification using separately distributed key
  fingerprints.

Do not describe the project as production-certified or as an official NVIDIA
integration until these gates are passed and reproducible records are kept.
