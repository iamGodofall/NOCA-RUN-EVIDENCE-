# Upstream research proposal: portable, verifiable NOCA run evidence

This document records an independent integration direction. It is not an
upstream pull request, an NVIDIA proposal already accepted by maintainers, or
a claim of NVIDIA endorsement.

## Problem statement

Computer-use agents operate across several trust boundaries. NOCA's own task
history is useful for debugging and reconstructing agent state, but a local
task log is not an independent record of every HTTP exchange which crossed a
host or controller boundary. Separately, a controller response does not by
itself prove that the requested action achieved its intended real-world
effect. Artifact transfer integrity does not, by itself, bind bytes to the
agent's earlier verification observation.

A useful evidence system therefore needs distinct source records:

- Agent-reported execution state, decisions and lifecycle.
- Host-side observations of model and controller traffic.
- Human approvals with an independently authenticated operator identity.
- Artifact byte digests at observation and later handoff.
- Explicit evidence of capture scope, gaps, failure and bypass.

The system should retain these sources separately, bind them into a portable
package, and report what is known, unknown, incomplete or contradictory.

## Current NOCA interface gaps observed on 2026-12-21

The source snapshot examined for this proposal was NVIDIA/NOCA main commit
ccf20b80fa8633a611d3690a40a612aca763dc09. Recheck upstream before relying on
these observations.

1. Native task-event export emits task_id and events, but does not itself
   provide an externally verifiable snapshot checkpoint or a continuation
   cursor for a multi-page audit export.
2. Native/Codex task history is held in tasks.sqlite3 inside the sandbox.
   The database is removed with the sandbox lifecycle, so external export must
   occur before teardown.
3. Lite has a separate lite.sqlite3 session/request database. Its response
   bodies are not persisted there.
4. NOCA's task event stream includes model_request_started, request_queued,
   response_recorded, progress and request transition events. Approval
   decisions are stored in the requests table response field. The
   response_recorded event itself carries only request_id.
5. Current Model Router and target-service clients do not guarantee a shared
   task-scoped correlation identifier across all model and controller
   exchanges. The Computer controller generates a service-local request ID in
   its response header, but this is not by itself a task-level correlation
   contract.
6. A controller's successful HTTP response is not a general proof that the
   intended real-world effect occurred. Long-running or asynchronous
   operations require a separately recorded completion/observation result.

## Related upstream discussions

- Issue #73: stable event export or hook for external audit consumers.
  https://github.com/NVIDIA/NOCA/issues/73
- Issue #80: record artifact digest at verification and recheck at handoff.
  https://github.com/NVIDIA/NOCA/issues/80

These issues are discussion points, not accepted interface specifications.
The companion implementation remains independent and does not modify NOCA.

## Companion implementation available for interoperability

The NOCA Run Evidence development branch implements:

- Current flat Native task-events import and compatibility with the earlier
  wrapped envelope.
- Read-only Native/Codex tasks.sqlite3 export for task metadata, all visible
  step revisions, request rows, approval payloads/responses and matching
  task events within one SQLite read transaction.
- Read-only Lite lite.sqlite3 session export, preserving the fact that
  response bodies are not in the source store.
- An offline signed evidence package using a project-defined SHA-256 chain
  and Ed25519 manifest.
- An independent standard-library Go verifier for the v0.1 package format.
- A digest-only host journal with collector-local chain and semantic
  verification, validated by both Python and Go after packaging.
- Bounded mock-tested HTTP gateways for model and controller routes, with
  TLS verification, credential isolation, protected token files, request and
  response limits, active connection limits, failure semantics and no
  automatic action retries.
- Multi-host evidence packaging for Native/Codex and Lite.
- Semantic reconciliation for request lifecycles, approvals, step revisions,
  model request accounting, Lite request totals, artifact handoff and
  explicit correlation hints.

This list describes source code and automated mock-service tests. The live
NOCA, target VM, OpenShell and firewall integration has not yet been
validated.

## Suggested upstream interface improvements

The following are proposals for stable contracts, not assumptions about
existing NOCA capabilities.

### 1. Snapshot-consistent task evidence export

Provide an export contract with:

- A task ID and stable export/snapshot ID.
- Source schema version and exact event sequence range.
- A source-generated checkpoint or final digest.
- Continuation cursor bound to the same snapshot.
- Explicit truncation and omission indicators.
- Task metadata, step revisions, request records, approval decisions,
  event history and artifact references in a documented versioned schema.
- A machine-readable export which remains available to authorised host-side
  consumers before sandbox teardown.

The contract should distinguish a complete snapshot from a caller-selected
event window. A caller-supplied --limit value is not an authenticated
checkpoint.

### 2. Host capture integration hooks

Expose stable hooks around the host Model Router and target service clients,
or provide a supported external proxy configuration contract. The evidence
interface should include:

- Task ID and an opaque run ID.
- Model request ID and controller request ID.
- Step ID and substep where available.
- Boundary and service identity.
- Request/response byte digests and byte counts.
- HTTP status and transport outcome.
- Whether the record represents the full response or an incomplete prefix.
- A monotonic per-source sequence or another ordering mechanism.
- A documented behaviour for retries, redirects, streaming and upgrades.

The hook must distinguish a host observation from an agent assertion. The
export must also disclose coverage gaps and direct-route policy state where
the platform has evidence of enforcement.

### 3. Human approval record

Provide a versioned approval record which contains the approval request
identity, exact call being approved, decision, timestamp, authenticated
operator principal and the policy/version evaluated. Bind the approval to
the subsequent controller operation where possible.

A persisted approve/deny value without an authenticated principal is not
evidence of who made the decision.

### 4. Artifact provenance lifecycle

Bind observation-time artifact digest, size, format and an opaque source
observation ID to the transfer/handoff record. Recheck the same bytes at
handoff and report unchanged, changed, missing or unknown. Preserve a stable
artifact identifier across the NOCA observation and transfer lifecycle.

Transfer checksum verification proves transfer integrity, not by itself
that the transferred bytes are the ones previously observed by the agent.

### 5. Correlation and causality

Provide a supported opaque task-scoped correlation ID which the host Model
Router, agent service client and controller services propagate without
allowing the agent model to arbitrarily choose another task's ID. Document
the trust source and replay rules.

A common identifier supports linkage. It does not automatically establish
causality. Causal claims still require ordering and operation lifecycle
evidence at the relevant boundaries.

## Interoperability principles

- Prefer versioned public schemas to direct reads of private SQLite internals.
- Keep raw prompts, credentials and controller payloads out of default
  retained evidence. Provide opt-in protected payload retention only where
  there is a clear operational/legal need.
- Preserve the distinction between imported agent history and independently
  observed host activity.
- Make incomplete, unknown and failed outcomes explicit.
- Keep offline package verification available without a hosted service.
- Support independent verifier implementations and published cross-language
  test vectors.
- Do not describe signatures as proof of event truth or source authenticity.
- Permit external tools to consume a stable event export without requiring
  an upstream code change for each integration.

## Contribution policy

At the last check, NVIDIA/NOCA CONTRIBUTING.md said external pull requests
were not being accepted and asked external contributors not to open PRs.
Recheck the current policy before any upstream issue or contribution. This
document is research and interoperability planning only. No upstream PR
should be submitted unless maintainers invite it or policy changes.

## Release and research status

The companion has not passed live NOCA integration, target VM deployment,
firewall/OpenShell bypass, streaming, human-identity or external security
review. Those are explicit release gates. The project should not claim
production readiness, full capture coverage, non-repudiation or NVIDIA
endorsement until the corresponding properties have been independently
demonstrated.
