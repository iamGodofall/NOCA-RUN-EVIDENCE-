# Threat model

## Purpose and security claim

NOCA Run Evidence is an offline-first evidence packaging, verification and
reconciliation system for computer-use agents. It binds supplied source
records and host-side observations into a portable package using a
project-defined SHA-256 event chain and an Ed25519 manifest signature.

The security claim is deliberately narrow:

A valid package demonstrates that the records inside the package are
internally consistent with the v0.1 canonicalisation, hash-chain and
signature rules, relative to the public key supplied to the verifier. An
embedded host-capture journal must also pass its own nested chain and semantic
checks in both the Python and independent Go verifiers.

This is not a claim of source authenticity, event truth, full collection
coverage, operator non-repudiation, trusted time, or proof of real-world
action.

## Assets

- Integrity and ordering of exported evidence events.
- Binding between a run identifier and its event sequence.
- Ed25519 signature validity relative to a supplied public key.
- Integrity of each embedded host collector's local sequence and hash chain.
- Correct representation of incomplete, failed and not-attempted exchanges.
- Byte-level binding between a recorded artifact observation and a later
  handoff recheck.
- Confidentiality of model prompts, controller payloads, approval material,
  credentials and other operational data during capture and export.
- Correct distinction between corroborated, inconsistent, incomplete and
  unknown reconciliation results.

## Trust boundaries and components

### NOCA source stores

Native/Codex task databases, Lite session databases and CLI event responses
are imported source material. The adapters read SQLite in read-only
transactions and preserve declared scope. They do not authenticate the
database file, prove the database was not edited before collection, or prove
an operator supplied every required source record.

The Native/Codex database snapshot covers the selected task row, visible
step revisions, requests and matching task events in one read transaction.
Lite has a separate session/request schema. Lite response bodies are not
persisted in the source database and are not reconstructed.

### Host capture gateways

The model-router gateway and target-controller gateway observe traffic only
when the relevant request traverses those gateway processes. Each host has
its own collector identity, sequence and local hash chain. The gateways
buffer bounded HTTP request and response bodies in process memory, compute
digests and byte counts, commit the record to the journal and fsync before
releasing a complete response.

Raw request and response bodies and authorization values are not written to
the capture journal. They may still exist in source services, process memory,
network buffers, operating-system caches, logs outside this application or
upstream providers. The gateway does not erase those copies.

The gateways do not configure firewall rules, OpenShell network policy,
namespace routing or provider/controller ACLs. They do not prove that direct
traffic paths are blocked. A task able to bypass the gateway has incomplete
or unknown host capture coverage.

### Evidence packaging and signing

The package builder receives source events and optional host journals, checks
the local collector chains, constructs the outer event chain and signs the
manifest using a local Ed25519 private-key file.

A signature protects the package after signing. A hash chain protects record
ordering and detects alterations relative to its retained predecessor hashes.
Neither mechanism proves that the source records were genuine before
collection or that the collector told the truth.

### Verification

Python and Go independently validate the outer package and embedded host
journal groups. The Go verifier uses the standard library and does not call
the Python implementation. Independent implementations reduce shared-code
risk, but they still implement the same project-defined format and are not a
formal proof of implementation correctness.

The verifier must receive a public key and should receive an expected
fingerprint obtained through an independent authenticated channel. A
public-key fingerprint embedded in the package is not a trust anchor.

### Semantic reconciliation

Reconciliation runs only after successful cryptographic verification. It
compares source-store records, task lifecycle events, host capture groups and
artifact handoff events. A shared identifier is only a link hint. The result
corroborated means explicit identifier agreement, not causality or proof that
two records represent the same physical action.

## In-scope threats and mitigations

### Modification after evidence packaging

Threat: An attacker alters, inserts, removes or reorders package events,
changes manifest fields, substitutes digests or replaces the signature.

Mitigation: The outer SHA-256 chain and Ed25519 manifest signature bind the
ordered package. The verifier checks exact field sets, chain links, duplicated
manifest fields, signature and key fingerprint. An independently supplied
fingerprint pin protects against accidental or malicious substitution of the
verification key.

### Modification of an embedded collector journal

Threat: A journal record, digest, sequence, outcome or collector-local link
is changed after capture or during package preparation.

Mitigation: Each journal has a domain-separated local hash chain. Python and
Go revalidate the nested group after packaging. They check sequence, genesis,
previous hashes, record hashes, final hash, digest/length pairing, timestamps
and response-outcome semantics. The writer creates its journal exclusively,
flushes the new file before returning, requests macOS F_FULLFSYNC where
supported (falling back to fsync when unavailable), and on POSIX fsyncs the
parent directory to persist the new directory entry. Each append is bound to the original
regular-file identity. Before and after an append the writer checks the open
descriptor, non-following path identity, owner-only POSIX mode and expected
file size. Replaced paths, symlinks, non-regular files and out-of-band size
changes poison the writer rather than redirecting output. Failed initialization
or proxy startup does not unlink the journal by pathname. A newly created empty
file is left for operator review, avoiding deletion of a replacement file.

Limitation: Anyone able to rewrite the entire journal before packaging can
recompute the local chain. The outer signature then authenticates the
packager's statement about the rewritten bytes, not the original observation.

### Incorrect outcome semantics

Threat: A collector labels an incomplete or failed exchange as a complete
response, or records bytes for a request which was never attempted.

Mitigation: Journal creation, Python verification and Go verification enforce
the explicit outcomes response_received, response_incomplete, transport_error
and not_attempted. Oversized and truncated responses record only the captured
prefix digest and are not delivered as complete responses. Requests rejected
before forwarding are marked not_attempted. No automatic retries are applied
to state-changing operations.

### Credential crossover and disclosure

Threat: Agent bearer credentials, provider keys or controller tokens leak
between trust boundaries or enter logs and evidence.

Mitigation: Authorization forwarding is disabled by default. Common API-key,
cookie, access-token, session-token, cloud-credential, client-IP, and
forwarded/authenticated/remote identity headers are stripped before upstream
forwarding. Prefix-based blocks cover X-Forwarded-*, X-Authenticated-*,
X-Remote-* and X-Envoy-*. Headers nominated by the client's Connection header
are also removed. Routes may use separate inbound and upstream credentials. Protected credential files reject symlinks and broad
POSIX permissions, are opened with no-follow semantics where supported, and
are read per request to allow rotation. Listener TLS
private-key paths also reject symlinks and group/other POSIX permissions, and
certificate/key material is parsed during configuration validation. Diagnostics
exclude headers, payloads, token values, full exception text and full paths.

Limitations: Host administrators, privileged processes, debuggers, memory
dumps and the operating system remain able to access process memory or
credential files. On Windows, private key and credential files are checked
against a protected DACL. The file owner must match the default owner SID in
the process token's TOKEN_OWNER information. Access grants are restricted to
the owner-rights SID and LocalSystem. Inherited, inheritable, callback and
unsupported ACEs are rejected. This is a host-local file ACL control, not
protection from an administrator, SYSTEM, malware running as the same user,
or a compromised process.

### Capture journal metadata disclosure

Threat: A local user reads or modifies host-capture metadata, including route
names, request paths, correlation identifiers, target labels, status codes,
sizes and timings. A replaced path or changed DACL redirects the writer or
exposes later records.

Mitigation: POSIX journals are created with owner-only permissions, and
verification checks the opened descriptor and final path for broad permissions
before accepting a bounded snapshot. On Windows, the journal is created with
a protected owner/SYSTEM-only DACL before any record is written. Each append
opens the existing journal through a regular disk-file handle without following
the final reparse point, validates the owner/SYSTEM DACL before writing, and
validates again after fsync. Verification opens the journal through a
private-file handle and validates the DACL before and after the bounded read.
File identity, change-time and expected-size checks are also enforced across
the snapshot. A failed check makes verification invalid or poisons the writer.

Limitations: The controls do not protect against SYSTEM, an administrator,
malware running as the journal owner, a compromised process or untrusted
parent directories. They do not provide encryption at rest or an external
authenticity attestation.

### Malicious or malformed HTTP input

Threat: Oversized bodies, slow clients, duplicate authentication headers,
path traversal, malformed content lengths, protocol upgrades or connection
floods consume resources or alter routing.

Mitigation: The gateway uses bounded request and response sizes, aggregate
buffer budget, request concurrency limit, worker connection cap, incoming
socket timeout, strict origin-form path validation, nested percent-decoding
checks, duplicate Content-Length and Authorization rejection, no-follow
credential opens, and explicit rejection of chunked request bodies,
Expect: 100-continue and upgrades.

Limitations: The gateway is not a general-purpose internet-facing reverse
proxy. It has not passed a dedicated external penetration test, protocol
fuzz campaign or live NOCA transport compatibility rehearsal.

### Upstream redirect and route escape

Threat: An upstream redirects the agent to an unobserved endpoint, allowing
the following request to bypass the gateway.

Mitigation: The gateway does not forward upstream Location headers and
converts redirect responses into an explicit failure. The agent's configured
routes should point only to the gateway.

Limitation: The gateway does not by itself block direct network access to
other endpoints. Firewall and OpenShell enforcement plus bypass attempts
from the actual sandbox namespace are mandatory release gates.

### Artifact replacement or symlink substitution

Threat: A file path changes during digest calculation, resolves through a
symlink to an unintended file, or is replaced between observation and
handoff.

Mitigation: Artifact hashing uses no-follow opens where available, requires a
regular file, and checks file identity, size and modification time before and
after the read. The handoff check rehashes bytes and compares digest and byte
count against the recorded baseline.

Limitations: These checks do not supply an atomic filesystem snapshot or
prove the identity of the process which created, selected or delivered the
file. Privileged writers, hostile filesystems and platform-specific races
remain outside the current assurance model. Artifact references in Lite
source records are not automatically fetched or hashed.

### Reconciliation false positives

Threat: An ordinary NOCA request ID, timestamp proximity or similar metadata
is incorrectly interpreted as proof that a host observation belongs to a
specific task action.

Mitigation: Only explicit correlation_id or request_id_ref fields are used as
cross-source candidates. Ordinary request_id fields are not automatically
treated as cross-source links. The report returns unknown when there is no
explicit shared identifier. Gaps in NOCA event sequence values are permitted
because the source sequence is global across tasks.

Limitation: A shared identifier is caller-supplied metadata unless its
generation and propagation are independently authenticated. It is not proof
of causality, exact pairing or action completion.

## Out of scope and not solved

- A compromised NOCA agent, controller, provider or collector fabricating
  records before export.
- A compromised collector host, kernel, privileged administrator or process.
- A malicious trusted operator approving or signing false evidence.
- Stolen signing keys, signing-key compromise or malicious key custody.
- Proof that an action happened in the physical world or achieved its goal.
- Authenticated source database snapshots or authenticated CLI export
  checkpoints.
- Trusted timestamps, anti-rollback storage or cross-host clock integrity.
- Complete network coverage, absence of direct-route bypass or capture of
  manual activity outside configured HTTP routes.
- Human operator identity for a decision persisted in NOCA's requests table.
- Response-body recovery for Lite source requests.
- WebSocket capture, chunked request-body support or latency-preserving
  streaming capture.
- Confidentiality, access control, availability or durable retention of
  exported evidence once the package leaves the collector.

## Key custody

The private key must be held outside the untrusted agent process and sandbox.
The current PEM workflow is intended for development and controlled
experiments. Private-key reads require a regular non-symlink file, enforce a
64 KiB input cap, reject POSIX permissions granting group or other access,
and on Windows open without following reparse points and validate a protected
owner/SYSTEM-only DACL. New key pairs use exclusive file creation, owner-only
private-key permissions and file fsync. On Windows, the protected security
descriptor is supplied during CREATE_NEW, before private-key bytes are written.

Evidence JSON outputs are written to owner-only temporary files in the
destination directory, fsynced, atomically replaced, and followed by a
directory fsync on POSIX. On Windows, new private keys receive a protected
owner/SYSTEM-only DACL before key bytes are written. These controls reduce
accidental disclosure and partial-file exposure. They do not encrypt private
keys or protect against privileged administrators or compromised accounts, or control
access after the evidence file is delivered.

Production use requires independent key custody, narrow signing
authorization, rotation and revocation procedures, secure backup, audit of
signing operations and preferably hardware-backed keys or an independently
administered signing service. Consumers must distribute or compare the public
key fingerprint through a trusted channel independent of the evidence
package. A fingerprint embedded in the package is not a trust anchor.

## NOCA import-specific limitations

The Native CLI adapter accepts the current flat task_id/events response and
the earlier wrapped response. It preserves the complete event objects but
does not authenticate the source JSON or prove every event was exported.
SQLite adapters depend on internal versioned schemas. Their completeness
claims are limited to the selected task/session rows visible in one
read-only transaction.

NOCA Lite stores sessions and request metadata in a separate lite.sqlite3
database. Response bodies are not persisted there. Request bodies are
redacted/truncated upstream, and free-form secrets might survive. Lite
screenshot/artifact references are metadata only.

A source export header may be covered by the signed package and reported as
signed_and_chain_verified. This means only that the metadata bytes are in the
validated chain and signed manifest. It does not prove the collector actually
queried the source, that the source database is authentic, or that a source
completeness assertion is truthful.

## Release requirements

Before public release as a serious NOCA integration, complete and retain:

1. A live Native task using a pinned NOCA commit, actual Model Router and real
   Computer, Browser and Terminal controller services through both gateways.
2. A separate Codex and Lite rehearsal against pinned versions.
3. Firewall and OpenShell policy tests proving direct provider/controller
   bypass is blocked from the real sandbox namespace.
4. Token rotation, TLS validation, upstream refusal, timeout, truncation,
   size-limit, collector-write failure and process restart tests.
5. A real approval workflow with an independently authenticated operator
   identity mechanism, or explicitly keep operator identity out of scope.
6. Cross-source correlation proven by an upstream-supported task-scoped
   identifier or hook, otherwise retain unknown reconciliation outcomes.
7. Independent-machine verification with public-key fingerprint distributed
   separately.
8. Security review, transport/protocol fuzzing, reproducible release
   artifacts, SBOM and signed release provenance.

Until those gates pass, describe the project as experimental evidence and
provenance tooling with mock-service tests, not a production-certified audit
or non-repudiation system.
