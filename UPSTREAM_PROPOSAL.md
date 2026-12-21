# Upstream research proposal: verifiable NOCA run evidence

## Summary

NOCA records task and audit events inside its sandbox runtime. This independent companion demonstrates an offline-verifiable evidence layer: exported events are bound to a SHA-256 hash chain and an Ed25519-signed manifest. It also supports byte-level artifact observations and handoff rechecks, so a reviewer can detect when a deliverable differs from the bytes recorded earlier.

## Current upstream context — checked 2026-12-21

- The current operator-facing read command is `noca task events <target> --task-id <id> [--limit N]`; current docs say omitting `--limit` returns the whole task event log, while `--limit N` returns only the most recent N events. This is a point-in-time response, not an authenticated export checkpoint.
- Current NOCA supports Native, Codex and Lite modes. Lite session/request history is stored separately in `lite.sqlite3`; this companion now has a separate version-1 Lite schema adapter, rather than treating Lite as task-event data.
- Current NOCA also has host-managed artifact transfers with SHA-256 transfer verification and `noca transfer list/status`. The public docs describe these as broker-record inspection commands but do not specify a stable machine-readable transfer-record schema; this companion does not yet import transfer receipts. Transfer integrity is distinct from binding an artifact digest to the agent's verification observation and rechecking at handoff.
- The agent's task event store is under the sandbox state directory, normally `/app/.noca_runs/tasks.sqlite3`. The task store is removed when the sandbox is torn down.
- NVIDIA/NOCA issue [#73](https://github.com/NVIDIA/NOCA/issues/73), opened 2026-12-20, proposes a stable event export or hook for external audit consumers, including task events, exact-call approvals and completion evidence. It was open with no assignee or milestone when checked.
- NVIDIA/NOCA issue [#80](https://github.com/NVIDIA/NOCA/issues/80), opened 2026-12-20, proposes recording an artifact SHA-256 at verification and rechecking it at handoff. It was open with no assignee or milestone when checked.
- The current upstream contribution policy says external pull requests are not being accepted; do not open a PR unless maintainers invite it or the policy changes.

## What this companion implements

- Import of the current documented task-event JSON envelope while preserving source sequence, kind and data.
- Explicit non-completeness for operator-supplied event snapshots.
- A compatibility-sensitive, read-only SQLite fallback with snapshot-scoped completeness.
- SHA-256 event chaining, Ed25519 manifest signatures and independent public-key fingerprint pinning.
- A second, dependency-free Go verifier for the v0.1 evidence format, tested against a Python-generated golden fixture and float-formatting vectors.
- A read-only Lite session adapter that preserves session lifecycle, request/error counts and persisted request records within one SQLite snapshot.
- Published canonical JSON and hash-chain test vectors.
- Signed artifact digest observations and signed handoff checks reporting `unchanged`, `changed`, `missing`, or `unknown`.

## What this prototype does not establish

The adapter signs only the records supplied by the operator. It does not authenticate the source JSON or database, prove that every approval or completion record was exported, prove event truth, or attest to the collector. The artifact feature compares bytes at two explicit local reads; it is not yet wired into NOCA's agent observation or artifact-transfer lifecycle.

## Contribution status

This is an independent research companion, not an upstream patch or NVIDIA-endorsed integration. NVIDIA/NOCA's current [CONTRIBUTING.md](https://github.com/NVIDIA/NOCA/blob/main/CONTRIBUTING.md) states that external pull requests are not being accepted. Issues may be opened for reproducible bugs or feature requests. Do not open a PR unless maintainers invite it or the policy changes.
