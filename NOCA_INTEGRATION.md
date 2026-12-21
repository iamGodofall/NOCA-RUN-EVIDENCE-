# Importing real NOCA task events

This adapter targets the current public `noca task events` JSON response shape documented by NVIDIA/NOCA's task CLI protocol. It is an independent companion integration and has not yet been tested against a live NOCA installation.

## 1. Preferred: export through the public NOCA CLI

While the task still exists in its sandbox, export its event snapshot:

    noca task events cua-1 --task-id example --limit 1000 > events.json

The current documented host command exposes `--limit`; its task-event protocol returns a JSON envelope containing `command`, `task_id`, `ok`, and `data.events`. Import the saved response:

    noca-evidence create-noca \
      --input events.json \
      --output example-evidence.json \
      --private-key signing-key.pem

The adapter preserves the returned event sequence (`seq`), kind and data. It checks task identity and strictly increasing source sequence numbers. Sequence gaps are valid because the source sequence is database-global. The adapter records `completeness_claimed=false`: a returned snapshot does not prove that all task events were exported.

The public task CLI reference currently documents a positive `--limit` but does not document an external JSONL sink, webhook, or public continuation cursor for this command. Do not assume that a single response contains the complete history of a task with more events than the requested limit. NVIDIA/NOCA issue [#73](https://github.com/NVIDIA/NOCA/issues/73), opened December 20, 2026, specifically proposes a stable event export or hook for external audit consumers, including approval decisions and completion evidence. Until a stable interface exists, preserve the raw response and record the exact collection scope.

## 2. Experimental fallback: direct SQLite snapshot

The current native agent stores task state under the sandbox state directory, normally `/app/.noca_runs/tasks.sqlite3`. If an operator can securely copy that database before sandbox teardown, the adapter can read the supported schema version 1 in a read-only SQLite transaction:

    noca-evidence create-noca-db \
      --state-dir ./copied-agent-state \
      --task-id example \
      --output example-evidence.json \
      --private-key signing-key.pem

This path depends on NOCA's internal SQLite schema and is therefore a compatibility-sensitive fallback, not a stable public integration. NVIDIA/NOCA issue #73 explicitly describes the fragility of requiring external tools to read internal SQLite before sandbox cleanup. Its completeness statement is limited to matching rows visible in one database snapshot; it does not prove the database was authentic or unmodified before collection.

## 3. Verify independently

    noca-evidence verify \
      --input example-evidence.json \
      --public-key verify-key.pem

The verification key must be trusted independently, for example by comparing its SHA-256 fingerprint through a separate trusted channel.

## Important limitations

- The adapter does not authenticate the source JSON or database.
- A CLI event snapshot cannot prove omitted pages or omitted event categories.
- The current public host CLI documents `--limit`, not a stable external pagination/sink contract.
- SQLite completeness is scoped only to matching task rows visible in one read transaction.
- Neither adapter proves that a collector queried the claimed source or that source events are truthful.
- The tool does not modify NOCA's event writer, approval flow, task lifecycle, or artifact transfer path.
- Free-form task/chat content and screenshots may contain private data; protect exported evidence accordingly.
- A valid signature proves integrity relative to the signing key after export, not event truth or trustworthy capture.
