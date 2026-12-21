# External capture research and implementation status

Research snapshot: 2026-12-21. This document distinguishes implemented
components from proposed or unvalidated capabilities.

## Problem statement

An agent's own event log is useful for diagnostics, but it is not an
independent record of what crossed the host or controller boundary. A
compromised agent may omit, alter or fabricate events before export. A signed
package protects what was signed from later modification. It does not make
the signed source truthful.

NVIDIA/NOCA issue #73 discusses the need for a stable external event export
contract. Issue #80 discusses binding artifact digests at verification and
rechecking them at handoff. Both are upstream discussion points, not accepted
NOCA APIs.

Prior art includes Abeer Rao's Ample NOCA Demo:
https://github.com/AbeerRao/ample-noca-demo
It describes host-side model shims, controller proxies, approval wrappers,
task database export and reconciliation. This project is independent and
does not depend on Ample's receipts SDK or external service.

## Implemented in this repository

### Digest-only collector

noca_evidence.collector.CaptureJournal records:

- collector ID and monotonically increasing collector-local sequence;
- route/boundary, method and normalized path;
- request and response SHA-256 digests and byte lengths;
- outcome, HTTP status, timestamp, elapsed duration and optional correlation
  metadata;
- a domain-separated collector-local hash chain with fsync per record.

The journal does not retain raw request/response bodies. Its local chain
establishes internal consistency, not source authenticity. Anyone able to
rewrite the entire journal can recompute the chain.

### Bounded HTTP capture gateway

noca_evidence.gateway and the noca-evidence proxy CLI provide a tested HTTP
reverse-proxy component with:

- explicit route-prefix allowlists and supported method lists;
- HTTPS upstream verification and optional pinned local connection address;
- separate inbound route authentication and upstream credential injection;
- protected credential files, per-request reads and token rotation;
- authorization isolation by default;
- bounded request/response sizes, aggregate memory budget and concurrency
  limits;
- journal fsync before releasing a complete upstream response;
- explicit response_incomplete outcomes for interrupted or over-limit
  responses, with prefix digests only;
- no automatic replay of state-changing requests;
- redacted diagnostics which do not store payloads, tokens or full exception
  text.

The proxy is currently exercised against deterministic local mock services.
It buffers complete responses before delivery, so time-to-first-token is not
preserved. Chunked request transfer-encoding, Expect: 100-continue and
WebSocket upgrades are not supported. Live NOCA installation compatibility
has not yet been verified.

### Multi-host and source packaging

create-noca-evidence combines a Native/Codex task database snapshot with
multiple independent host journals. create-noca-lite-evidence does the same
for a Lite session snapshot. Each collector group keeps its own local chain.
The package does not infer a global timeline from unsynchronised clocks.

### Verification and reconciliation

The Python verifier and separate standard-library Go verifier independently
validate the outer signed package and every embedded host journal.

noca-evidence reconcile performs semantic checks after cryptographic
verification. It checks Native/Codex request lifecycles, approval decisions,
step revisions, reserved model-request accounting, Lite request/error counts,
host observations and artifact handoff digests.

The status corroborated means an explicit shared identifier agrees. It does
not prove causality, source authenticity or exclusive network-path coverage.
The current NOCA client does not guarantee a shared task-scoped correlation ID
across model and controller requests. Without an explicit link, the report
returns unknown.

### Artifact byte provenance

Artifact observation and handoff helpers hash bytes through a no-follow file
open where supported, check file identity and metadata during the read, and
record unchanged, changed, missing or unknown. They do not prove the identity
of the process that created or supplied the file.

## What still needs to be built or validated

1. Live NOCA integrations. Rehearse the Model Router gateway against a
   pinned NOCA version and deterministic test provider. Rehearse each
   controller route against real NOCA Computer, Browser and Terminal services.
2. Enforced path coverage. Configure and test firewall/OpenShell policies
   so direct controller/provider routes are blocked from the actual agent
   network namespaces. The gateway does not configure these policies itself.
3. Supported correlation. Work with upstream-supported metadata or hooks
   so model, controller and task evidence share a trustworthy task-scoped
   reference. Do not infer causality from approximate timestamps or ordinary
   HTTP request IDs alone.
4. Approval ceremony. Capture a real operator decision at the host
   boundary, with operator identity sourced from an independently trusted
   authentication mechanism. A stored NOCA approval response alone does not
   identify the human.
5. Streaming transport. Design a bounded streaming recorder that commits
   chunk digests incrementally, detects truncation, preserves backpressure and
   records exactly which bytes were delivered. The current proxy buffers full
   responses and is unsuitable for latency-sensitive streaming routes.
6. Lite live rehearsal. Validate the Lite session exporter and host capture
   path against a real pinned NOCA Lite session. Lite request rows do not
   include response bodies.
7. Artifact linkage. Bind artifact observations to upstream observation IDs
   and transfer/handoff lifecycle records where a supported stable contract
   is available.
8. Independent security review. Review parser, proxy, file access,
   credential rotation, memory bounds, TLS, concurrency, collector storage,
   key handling and release process.
9. Reproducible releases. Add signed release artifacts, SBOM, provenance,
   checksums, compatibility matrix, versioned schema docs and a clean-machine
   install/verify rehearsal.

## Prior-art comparison and differentiation

Ample NOCA Demo provides a broader integrated demonstration of controller
proxies, approval wrappers, receipts and external trust-service options. NOCA
Run Evidence currently differentiates through its explicit evidence package
format, offline verifier, independent Go implementation, digest-only
collector journal, bounded gateway, Native/Codex and Lite source adapters,
multi-host packaging and semantic reconciliation.

Do not claim to be the first NOCA audit tool or claim an upstream endorsement.
The stronger technical position is interoperability, reproducible negative
tests, precise assurance boundaries and demonstrated live compatibility.

## Threat model and non-goals

A capture gateway improves evidence only for traffic that traverses it.
Direct controller access, a second model-provider route, manual desktop
activity, an unwrapped approval command, or bypass from another network
namespace creates coverage gaps.

A host collector is not automatically trustworthy. A compromised host,
collector process, signing key or storage system can fabricate or suppress
records. Stronger deployments need independently protected signing keys,
authenticated operator identity, external timestamps and optionally an
independently administered append-only or WORM store.

The project must not claim tamper-proof audit, non-repudiation, complete
coverage, trusted time, event truth, or production readiness on the strength
of SHA-256 and Ed25519 alone. It is not an official NVIDIA product or
integration.
