# Host-side capture journal

The project includes a digest-only journal core in
noca_evidence.collector.CaptureJournal and a bounded HTTP gateway exposed
through the noca-evidence proxy CLI. The gateway is tested against deterministic
mock services. A live NOCA installation and target-VM deployment have not yet
been validated.

## Record an observed exchange

~~~python
from noca_evidence.collector import CaptureJournal, StreamingBodyDigest

request_digest = StreamingBodyDigest()
response_digest = StreamingBodyDigest()
for chunk in request_chunks:
    request_digest.update(chunk)
for chunk in response_chunks:
    response_digest.update(chunk)

journal = CaptureJournal("capture.jsonl")
journal.append_exchange(
    capture_type="controller_exchange",
    boundary="terminal-controller",
    method="POST",
    path="/execute",
    request_body=request_digest.finish(),
    response_body=response_digest.finish(),
    outcome="response_received",
    status_code=200,
    correlation_id="opaque-task-reference",
    action_id="host-minted-action-0001",
    target_label="isolated-test-vm",
    elapsed_ns=elapsed_nanoseconds,
)
~~~

For a complete transport failure before response headers, use
outcome="transport_error", response_body=None and omit status_code. For a
complete response with an empty body, pass b"". If only a prefix of a response
was captured, use outcome="response_incomplete" with the digest for the
captured prefix and the received HTTP status. Never label a partial body as
response_received.

The journal records SHA-256 and byte length, never the request or response
payload. StreamingBodyDigest hashes chunks as they pass through a stream
without buffering or retaining the complete body. Attach only a finished
digest, and call finish() only after EOF unless the record is explicitly
response_incomplete. The digest is a collector-supplied claim about the bytes
the caller passed to update(). It is not an attestation that a network request
actually traversed this code.

The journal strips query strings and fragments from paths. Callers should
still use route templates and must not place secrets in path segments, labels
or correlation IDs.

On Windows, journal verification and artifact snapshot reads open the final
path component with `FILE_FLAG_OPEN_REPARSE_POINT` and inspect the resulting
file handle. Reparse points and directories are rejected before bytes are
read. This check does not establish trust in parent directories or prevent a
privileged actor from changing the directory tree. Keep evidence paths inside
operator-controlled directories with restrictive access.

Journal files contain operational metadata even though raw HTTP bodies are
not retained. POSIX creation uses owner-only permissions. On Windows, the
journal is created with a protected owner/SYSTEM-only DACL before the first
record is written. Appends use a handle opened without following the final
reparse point and require a regular disk file with the expected owner/SYSTEM
DACL. The ACL is checked before and after each fsynced append. Verification
also opens the journal through the private-file reader, rejects broad,
inherited or unsupported DACL entries, and rechecks the DACL after the bounded
read. A DACL failure makes verification invalid and poisons a writer whose
append validation fails. POSIX verification checks owner-only permissions
before and after the snapshot. Both platforms compare opened-file identity,
size and modification metadata against the final path while the read handle
stays open.

The journal is exclusively created and the empty file is flushed
before the writer reports ready. macOS requests F_FULLFSYNC for file handles
where supported and falls back to fsync when unavailable. On POSIX, the parent
directory is also fsynced so the new directory entry is persisted. Windows
flushes the newly created file handle. If validation, binding or TLS startup fails after file
creation, the empty journal is left in place for operator review. The process
does not unlink by pathname because the path might have been replaced.

Each record has a collector-local sequence and a domain-separated SHA-256
chain. The journal uses strict LF-only JSONL framing. CR and CRLF separators
are rejected to avoid ambiguous record boundaries. Appends are serialized among threads using one journal object,
flushed and fsynced. The writer creates the file exclusively, records its
device/inode/mode identity and expected byte length, then checks both the open
descriptor and non-following path identity before and after each append.
Replaced paths, symlinks, non-regular files, permission changes and
out-of-band size changes poison the writer and prevent further appends. Use
one writer process per journal file. Existing non-empty files are deliberately
refused. Automatic append/recovery is not implemented, so a possibly
truncated or attacker-modified journal cannot silently become a trusted
continuation.

## Action identity for report reconciliation

A mediated controller or router should mint an opaque `action_id` before
forwarding an operation and pass that same value to both the capture writer and
the agent-facing request context. The journal stores it separately from
`correlation_id`: a task/request correlation hint is not an action identity.
The capture writer validates and preserves a supplied ID but does not mint one,
because only the mediation boundary knows which exact operation is being
authorized and forwarded. Existing v0.1 records without `action_id` remain
verifiable; newly written records include the field (null when not supplied).
Do not retrofit IDs from timestamps, paths or body digests.

## Verify and package one journal

~~~python
from noca_evidence.collector import verify_capture_journal
from noca_evidence.collector import normalize_capture_journal
from noca_evidence.core import create_evidence

status = verify_capture_journal("capture.jsonl")
if not status["valid"]:
    raise RuntimeError(status["errors"])

run_id, events, source_summary = normalize_capture_journal(
    "capture.jsonl",
    run_id="noca-task-123",
)
package = create_evidence(events, run_id, "private.pem")
~~~

~~~bash
noca-evidence create-capture \
  --input capture.jsonl \
  --run-id noca-task-123 \
  --output host-capture-evidence.json \
  --private-key private.pem

noca-evidence verify \
  --input host-capture-evidence.json \
  --public-key public.pem \
  --expected-fingerprint YOUR_TRUSTED_FINGERPRINT
~~~

## Combine model and controller capture

NOCA model inference and target-controller traffic cross different host
boundaries. A typical deployment therefore produces separate journals:
one beside the NOCA Model Router and another beside the target VM's Computer,
Browser and Terminal controllers.

Each collector keeps its own identity, local sequence, genesis hash and
final hash. Package both journals into one NOCA task evidence package with an
explicit task ID:

~~~bash
noca-evidence create-capture \
  --input model-router.jsonl target-vm.jsonl \
  --run-id noca-task-123 \
  --output task-evidence.json \
  --private-key private.pem
~~~

The command verifies every journal independently before signing. Each journal
is embedded as a contiguous collector group. Collector IDs must be distinct.
Packages support up to 32 journals. An explicit run ID is required when
combining more than one journal.

For a full Native/Codex package, include the task database as well:

~~~bash
noca-evidence create-noca-evidence \
  --state-dir /path/to/noca/state \
  --task-id YOUR_NOCA_TASK_ID \
  --capture-journal model-router.jsonl target-vm.jsonl \
  --output task-evidence.json \
  --private-key private.pem
~~~

This command combines task metadata, all visible step revisions, request
records and persisted approval responses with the host capture groups in one
signed package. The task database is read in a read-only transaction. This
does not authenticate the database file itself.

For Lite, use the separate Lite database and session ID:

~~~bash
noca-evidence create-noca-lite-evidence \
  --state-dir /path/to/noca/state \
  --session-id YOUR_NOCA_LITE_SESSION_ID \
  --capture-journal model-router.jsonl target-vm.jsonl \
  --output lite-session-evidence.json \
  --private-key private.pem
~~~

Lite request rows do not include response bodies in the source store. The
combined package preserves this limitation and does not invent Native task
steps or approval events.

Group order follows the order of paths supplied to the command. The package
does not merge independent clocks into a globally ordered timeline and does
not infer causality from timestamps. Cross-host ordering requires explicit
correlation and reconciliation evidence. A shared task ID, request ID or
operator-supplied correlation ID is useful metadata, not proof of causation.

The Python verifier and independent Go verifier check every embedded group.
They reject missing headers, orphan observations, duplicate collector IDs,
non-contiguous groups, record-count mismatches, invalid record chains and
semantic contradictions.

## HTTP gateway

The HTTP gateway is available through the command:

~~~bash
noca-evidence proxy \
  --config examples/capture-proxy-model.json \
  --journal model-router.jsonl \
  --collector-id model-router-host
~~~

The gateway supports explicit route allowlists, upstream TLS verification,
separate inbound and upstream bearer credentials, protected credential files,
bounded request and response sizes, and journal fsync before releasing a
complete response. In-flight slots remain reserved until buffered
responses are delivered or discarded. Only selected standard response headers
and X-Request-ID/X-RateLimit metadata are forwarded. Arbitrary X- headers and
Set-Cookie are stripped. The gateway does not retry state-changing calls.

The gateway also bounds active worker connections independently from
in-flight upstream requests. Excess TCP connections are closed before HTTP
parsing and counted by the local health endpoint. Such a rejected connection
has no parsed task/request identity and is not misrepresented as a task
capture record. The loopback-only health endpoint reports route names,
rejected connections and diagnostic retention. At most 128 redacted
diagnostic records are held in memory.

Protected bearer files must be regular non-symlink files. On POSIX systems,
group and other permissions are rejected. Files are opened with no-follow
semantics and checked again before their contents are read. Tokens are not
written to the journal, route diagnostics or command output.

Responses exceeding the configured capture limit or interrupted mid-response
are marked response_incomplete. The gateway hashes only the captured prefix,
stops reading, commits that record, and returns an error instead of releasing
a response as complete. A network failure before response headers is marked
transport_error.

The gateway currently buffers full responses up to the configured limit
before releasing them. SSE framing is preserved, but time-to-first-token is
not. Do not use the gateway for latency-sensitive streaming calls yet.
Incoming chunked transfer-encoding and Expect: 100-continue are not supported.
The target VM and model-router deployment templates have not yet been
validated against a live NOCA installation.

## Security and assurance limits

- A valid journal proves only that its records are internally consistent with
  the journal hash chain. Anyone able to rewrite the entire file can recompute
  that chain.
- Packaging signs the journal with the configured Ed25519 key. This protects
  the exported package after signing, but does not prove the collector observed
  the claimed traffic or that the key belongs to a named operator.
- provenance="observed" means the collector process says it observed bytes at
  the named boundary. It is not an independent attestation of the process,
  host, network path or upstream service.
- The gateway does not enforce host firewall rules or OpenShell egress policy.
  A direct route around the gateway makes capture coverage incomplete.
- The proxy does not capture WebSocket upgrades or independently authenticate
  a human approval ceremony. Persisted NOCA approval responses are imported
  from the task database, but this project does not establish the operator's
  identity.
- Raw payloads are not retained in the journal. The gateway temporarily
  buffers bounded request and response bodies in process memory. A reviewer
  cannot reconstruct a request or response from the digest alone.
- The evidence package does not merge unsynchronised clocks into a global
  timeline. Cross-host causality requires separate reconciliation evidence.
- The current formats are experimental and versioned independently as
  noca-host-capture/0.1 and noca-evidence/0.1. Future incompatible changes
  require explicit versioning and cross-language conformance tests.

Do not describe this as a tamper-proof audit system or an official NVIDIA
integration. Live NOCA, target-VM, OpenShell bypass and failure-mode rehearsals
are release gates.
