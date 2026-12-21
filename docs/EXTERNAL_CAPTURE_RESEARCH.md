# External capture research and implementation direction

**Status:** research note, checked 2026-12-21. This document describes a design direction, not an implemented capture proxy.

## Why this matters

The current companion signs evidence after an operator exports it. This protects the exported package against later undetected modification, but it does not independently observe what happened before export. A compromised agent or sandbox can fabricate its own event history before the evidence package is created.

NVIDIA/NOCA issue #73 asks for a stable event export covering task events, approval decisions, and completion evidence. The issue author also links an independent reference implementation: https://github.com/AbeerRao/ample-noca-demo. That repository is useful prior art, not an NVIDIA-maintained component or an endorsement of this project.

## Prior-art architecture observed

The linked demo describes three host-side capture seams:

1. **Model boundary:** a shim in front of the model endpoint records model requests and responses outside the sandbox.
2. **Controller boundary:** a reverse proxy in front of the Computer, Browser, and Terminal HTTPS controllers records request/response digests, status, and selected observation/artifact identifiers. It also keeps the upstream controller credential on the host rather than forwarding it into the sandbox.
3. **Human approval boundary:** a host-side wrapper invokes the NOCA approval command with an argument vector and records the operator's decision separately from the sandbox's own task database.

It also exports the NOCA task database read-only and cross-checks sandbox claims against independently captured host approvals and controller calls. Its README documents a local demonstration ledger and an optional external receipts service for stronger timestamp and write-once-storage features. The reference implementation uses its own Ample receipts SDK and service model; this companion does not depend on that SDK or service.

## What this companion should build

The next major capability should be a **self-contained host-side evidence collector** that emits the existing NOCA Evidence format, rather than merely importing the agent's own logs.

### Collector components

- **Controller observation proxy:** optional reverse proxy for each NOCA controller. Capture method, normalized path, request/response byte lengths and SHA-256 digests, HTTP status, transport outcome, controller kind, target label, and selected opaque observation/session identifiers. Do not store bearer tokens or raw authorization headers.
- **Approval recorder:** a host-side wrapper around the supported approval command. Record the exact task/request identity, approve/deny decision, operator identity label, command exit status, and a digest of the sanitized command context. Do not infer approval from a later SQLite row.
- **Model-boundary recorder:** optional OpenAI-compatible router shim. Record request/response digests, endpoint class, run/task correlation, status and timing. Make raw prompt retention opt-in and separately protected; the default should be digest-only.
- **Source-log reconciler:** import the task/session history after or during execution and compare its claimed events against external observations. Report unmatched claims and unmatched external records; never silently rewrite the source log to make it agree.
- **Offline receipt exporter:** write a signed, append-only evidence package that the existing Python and Go verifiers can validate without a network connection.

### Required evidence semantics

Every collector event should distinguish:
- observed: directly seen by the host collector at a defined boundary;
- imported: copied from a NOCA-provided log or database;
- derived: computed from other recorded evidence;
- unknown: not available or not safely inferable.

Every record should include a stable collector instance ID, monotonically increasing collector-local sequence, wall-clock timestamp plus monotonic elapsed duration where available, run/task/session correlation when supplied, capture method/version, and an explicit source trust level. The collector must never describe an imported agent claim as an independently observed action.

For controller calls, preserve both request and response digests. A response observation identifier is not itself proof of the screenshot or artifact bytes; if the response contains bytes, hash the exact bytes before parsing or transforming them. For file handoff, bind the verification-time digest to a stable artifact identifier and rehash the same artifact at handoff, producing unchanged, changed, missing, or unknown.

## Threat model and limitations

A host-side proxy improves evidence quality only for traffic that actually traverses it. Direct controller access, a second route to the model provider, manual desktop activity, or an unwrapped approval command can bypass capture. The collector should therefore expose coverage gaps and fail closed when configured as a mandatory enforcement boundary.

A host collector is not automatically trustworthy. A compromised operator host, collector process, signing key, clock, or storage can still fabricate or suppress records. Stronger deployments need a separately protected signing key, key identity/pinning, trusted timestamps, and optionally an independently administered append-only transparency or WORM store. The existing Ed25519 signature proves package integrity relative to the supplied key; it does not prove the collector's identity or honesty.

A proxy must not weaken NOCA's security boundary. It must preserve TLS verification, validate the upstream destination at startup, reject path traversal and redirects, enforce request/response size limits, strip hop-by-hop headers, never log credentials, and keep the real upstream credential outside the sandbox. Any caller-supplied correlation header is untrusted metadata until reconciled against an authoritative host-side task/session identity.

## Implementation sequence

1. **Protocol first:** specify a versioned collector event schema and threat model before adding a proxy. Keep collector events distinct from imported NOCA events.
2. **Digest-only controller recorder:** the journal now has a standard-library core for canonical event construction, byte hashing, sequence allocation, and signed export. A streaming digest accumulator can hash chunks without retaining payloads. Remaining work: bind this primitive to actual request/response forwarding, then test transport failure, non-JSON bodies, large bodies, missing response bodies, duplicate identifiers, and bypass/coverage reporting.
3. **Read-only controller proxy:** add an optional Python ASGI adapter only after the core is testable independently. Make TLS/auth configuration explicit and default to refusing unsafe upstream URLs.
4. **Approval wrapper:** record host decisions before or after invoking NOCA with exact argument arrays; distinguish command failure from a successfully applied decision.
5. **Reconciliation:** compare imported NOCA task events, external controller receipts, and host approvals without treating any single source as universally authoritative.
6. **Independent verification:** extend the Go verifier only after the event schema and canonicalization rules are versioned and backed by cross-language golden vectors.

## Explicit non-goals

- Do not claim NVIDIA affiliation, upstream integration, or acceptance.
- Do not claim that a local hash chain is tamper-proof or that a signature proves event truth.
- Do not parse undocumented NOCA internals as if they were stable APIs.
- Do not require a paid receipts service or GitHub Actions for the basic collector.
- Do not store raw prompts, screenshots, secrets, or controller credentials by default.
- Do not treat proxy coverage as complete unless every relevant route is demonstrably forced through it.

## Current status

The repository now also provides a digest-only host capture journal core, a `create-capture` path, and a streaming body-digest accumulator that accepts completed SHA-256/length observations without requiring the whole payload in memory. The streaming accumulator is a primitive for a future host integration, not a proxy or proof of traffic interception. The journal chain is verified and packaged in the existing signed evidence format. It still does **not** provide a live HTTP proxy, enforce that traffic traverses the collector, capture host approval decisions, or reconcile external observations against NOCA task history. Live NOCA integration has not been verified.
