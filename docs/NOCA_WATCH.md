# NOCA upstream watch

**Last checked: 2026-12-21.** This is a manually maintained research snapshot, not an automatic feed. Recheck upstream before making compatibility or contribution decisions.

## Current project state

- Repository: https://github.com/NVIDIA/NOCA
- Public project name: NVIDIA-Labs Open Computer Agent (NOCA).
- Latest public release observed: [v0.0.1](https://github.com/NVIDIA/NOCA/releases/tag/v0.0.1), published 2026-12-16.
- Latest main-branch commit observed: [ccf20b80](https://github.com/NVIDIA/NOCA/commit/ccf20b80fa8633a611d3690a40a612aca763dc09), 2026-12-19.
- Current operator task read command: `noca task events <target> --task-id <id> [--limit N]`.
- Current main-branch Native task-events implementation emits a flat JSON object with top-level `task_id` and `events`. Its event rows contain `seq`, `kind`, `type`, `data`, and `workflow_context`. The command writes this payload directly, without a `command/ok/data` wrapper. Older or alternate builds may expose the wrapped response, so the companion adapter accepts both shapes.
- Native task state is normally stored under `/app/.noca_runs/tasks.sqlite3` inside the sandbox. Sandbox teardown removes the task store, making timely export important.
- The current CLI reference says omitting `--limit` returns the whole task event log; `--limit N` returns only the most recent N events. Prefer no limit for a whole-log snapshot. This is still a point-in-time response without an authenticated checkpoint or continuation cursor, and there is no documented external JSONL sink/webhook.
- Current NOCA has three execution modes: Native, Codex and Lite. Lite request/session history is stored separately in `lite.sqlite3`; the companion's v0.5.0 release includes an independent Go verifier; its v0.4.0 adapter supports the documented version-1 `lite.sqlite3` schema for one selected session. It records session metadata and persisted request rows, but response bodies are not stored upstream, request bodies are redacted and truncated to 4,000 characters, and screenshot/artifact references are not copied or hashed. Upstream notes that configured secret values are not scrubbed from free-form request fields. This is a compatibility-sensitive schema adapter, not a public export API.
- Current architecture documents host-managed artifact transfers through a transfer broker, with SHA-256 transfer verification and `noca transfer list/status`. The docs describe these as broker-record inspection commands, but the public CLI reference does not specify a stable machine-readable transfer-record schema. The companion therefore does not parse transfer status yet. Transfer records retain metadata, not an independent backup of file contents; transfer integrity is not equivalent to the proposed observation-time digest binding and handoff recheck in issue #80.

## Main-branch compatibility boundary

The public v0.0.1 release and the moving `main` branch must not be treated as interchangeable. The current main-branch `CHANGELOG.md` has an **Unreleased** section recording breaking changes and migration work, including:

- a new host configuration root at `~/.noca`; old settings, credentials, gateway registrations and VM records are not automatically imported;
- the current agent distribution is installed as `noca-agent` and invoked with `python -m noca_agent`;
- native task state is documented under `/app/.noca_runs`, with MCP configuration under `/sandbox/.noca`;
- the environment-variable prefix changes to `NOCA_*`;
- the CLI build currently requires Go 1.26.12.

These are main-branch facts, not assumptions about the contents of the v0.0.1 release assets. Before running against a live installation, pin the intended release/commit and inspect that version's own CLI and agent documentation. The current Lite implementation at main commit `ccf20b80` still creates `lite.sqlite3` with schema version 1 and the `sessions` / `requests` tables supported by this companion adapter. This confirms schema compatibility at that commit only; it does not turn the internal database into a stable public API.

## High-priority upstream discussions

### Issue #73 — stable event export or hook

https://github.com/NVIDIA/NOCA/issues/73

Opened 2026-12-20. The proposal identifies the risk of external audit tools reading internal SQLite directly before sandbox teardown. It asks for a stable event stream/export hook covering task events, exact-call approvals and completion evidence. At the time checked: open, no assignee, no milestone, no comments.

**Companion response:** import the current flat Native JSON shape as well as the earlier wrapped envelope, and preserve the complete supplied event objects; do not claim source authenticity. Current NOCA docs state that omitting `--limit` returns the whole task event log; bounded `--limit` exports remain snapshots of the most recent N events. Treat direct SQLite access as a compatibility-sensitive fallback. The next integration milestone is a versioned external event contract with explicit cursor, snapshot boundary, approval/completion coverage, and retention semantics.

### Issue #80 — artifact digest at verification and handoff

https://github.com/NVIDIA/NOCA/issues/80

Opened 2026-12-20. The proposal records an artifact SHA-256 alongside an observation and rechecks the file at handoff, reporting `unchanged`, `changed`, `missing`, or `unknown`. At the time checked: open, no assignee, no milestone, no comments.

**Companion response:** v0.3.0 adds explicit signed artifact observations and signed handoff rechecks; v0.5.0 adds an independent Go verifier for the existing evidence format. This is a generic companion workflow, not a patch to NOCA's observation/transfer lifecycle. It does not yet automatically bind a digest to a native NOCA observation ID or transfer event.

## Contribution policy

Current upstream [CONTRIBUTING.md](https://github.com/NVIDIA/NOCA/blob/main/CONTRIBUTING.md) says the project is not accepting contributions and asks external contributors not to open pull requests. It says external PRs will be closed without review. Issues for reproducible bugs or feature requests are allowed. Recheck this policy before any upstream submission.

## Other recent issue signals

The open issue list observed on 2026-12-21 included reports/proposals about Windows text input, screenshot timing, duplicate screenshots after computer actions, plan schema mismatch, missing-text scrolling errors, Windows support and local-model coordinate/action schemas. These are useful compatibility signals, not verified root-cause findings.

## Release and architecture notes

The v0.0.1 release is signed and publishes CLI/controller assets with checksums and signed controller manifests. The current main-branch docs describe a Go host CLI, Python agent runtime, linked target controllers, host transfer broker, and Native/Codex/Lite execution modes. Native/Codex task history is in `tasks.sqlite3`; Lite request history is separate in `lite.sqlite3`. The latest docs also clarify that `task events` without `--limit` returns the whole event log, while `--limit N` returns the most recent N events. Do not assume older `noca-agent events` examples or internal database layouts are stable public interfaces.

## Companion implementation status

- v0.5.0 adds a separate Go implementation of the v0.1 evidence verifier, with a Python-signed golden fixture. It is a second implementation of the evidence format, not an upstream NOCA integration or endorsement.
- The Lite adapter records session request and error counts from the same read snapshot, preserves the original screenshot path as metadata, and does not fetch screenshot bytes.
- The Native/Codex SQLite adapter now exports the task snapshot, all step revisions, all request records including approval payloads/responses, and the ordered task events from one read-only transaction.
- A digest-only host capture journal records controller/model exchange metadata with request/response SHA-256 digests, a collector-local sequence and a separate hash chain. `create-capture` packages verified records into signed v0.1 evidence. The new `StreamingBodyDigest` accumulator hashes chunks without retaining full bodies and can pass finished digest/length pairs to the journal. This is still a capture primitive only: no live proxy, mandatory routing, host approval recorder, or NOCA reconciliation exists; collector authenticity remains unestablished.
- Added a regression test for a valid Lite session containing zero request rows. It checks that the empty-session export remains a valid, signed evidence package with zero request/error counts.

## Watch checklist for each future update

1. Read the latest NOCA release and main-branch commit.
2. Recheck CONTRIBUTING.md before planning an upstream PR.
3. Recheck issues #73 and #80, including comments, assignees, labels and state.
4. Review the current task CLI protocol and event envelope before changing the adapter.
5. Check for public event export, continuation/snapshot semantics, approval records and artifact handoff hooks.
6. Update this document's checked date and distinguish upstream facts from companion-project assumptions.
