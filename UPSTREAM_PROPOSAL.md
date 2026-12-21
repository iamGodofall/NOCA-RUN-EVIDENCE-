# Upstream research proposal: verifiable exports of NOCA task events

## Summary

NOCA records task and audit events in SQLite and exposes them through `noca-agent events`. Its audit records are diagnostic; they do not prove task success or authorize replay. This independent companion demonstrates one possible additional capability: export existing event records into an offline-verifiable Ed25519-signed package with a SHA-256 hash chain, preserving original seq, kind and data.

## Existing NOCA behavior researched

- `Store._event` inserts task events into SQLite's `events(task_id, kind, payload)` table.
- `Store.events` returns seq, kind and decoded data ordered by seq, using an exclusive after cursor and bounded limit.
- `noca-agent events` wraps results in a CLI envelope with command, task_id, ok and data.events.
- NOCA also verifies signed agent images and signed VM service-package manifests.

Relevant source:
- https://github.com/NVIDIA/NOCA/blob/main/agent/src/noca_agent/store.py
- https://github.com/NVIDIA/NOCA/blob/main/agent/src/noca_agent/cli.py
- https://github.com/NVIDIA/NOCA/blob/main/agent/docs/guides/budgets-and-audit.md
- https://github.com/NVIDIA/NOCA/blob/main/docs/signed-agent.md

## Proposed narrow capability

An optional export command or documented extension point could emit a stable, versioned evidence package from existing task events. Requirements should include task ID and format version in a signed manifest; preservation of source sequence and event data; explicit snapshot and pagination semantics; explicit completeness; private keys outside the agent sandbox; offline verification against an independently trusted public key; privacy filtering; and separation from task-success assessment and replay authorization.

## What this prototype does not establish

The CLI adapter signs only supplied JSON and sets `completeness_claimed=false`. The SQLite adapter claims completeness only for rows matching one task and visible in one read-only transaction. Neither authenticates the database, proves events truthful, or attests to the collector. A modified database can still be signed.

## Contribution status

This is a research proposal and independent companion implementation, not an upstream patch. NVIDIA/NOCA's published contribution policy has stated that external pull requests are not being accepted. Do not open a PR unless maintainers invite it or the policy changes.
