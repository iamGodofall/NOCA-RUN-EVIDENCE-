# Importing real NOCA task events

This adapter targets the current public `noca task events` JSON response shape documented by NVIDIA/NOCA's task CLI protocol. It is an independent companion integration and has not yet been tested against a live NOCA installation.

## 1. Preferred: export through the public NOCA CLI

While the task still exists in its sandbox, export its event snapshot:

    noca task events cua-1 --task-id example > events.json

The current Native implementation emits a flat JSON object containing top-level `task_id` and `events`. Earlier or alternate builds may emit the wrapped `command`, `task_id`, `ok`, and `data.events` envelope. The adapter accepts both formats and preserves full source event objects. Import the saved response:

    noca-evidence create-noca \
      --input events.json \
      --output example-evidence.json \
      --private-key signing-key.pem

The adapter preserves the returned event sequence (`seq`), kind, data, and the full source event object, including optional `type` and `workflow_context`. It checks task identity and strictly increasing source sequence numbers across supplied files. The current CLI does not expose a public continuation cursor, so repeated `--limit` calls are not a documented pagination workflow; prefer the single unbounded whole-log response. Sequence gaps are valid because the source sequence is database-global. The adapter records `completeness_claimed=false`: a returned snapshot does not prove that all task events were exported.

The current CLI reference states that omitting `--limit` returns the whole task event log; supplying `--limit N` returns only the most recent N events. Prefer the unbounded command above when capturing a complete task-log snapshot. This is still a point-in-time CLI response, not an authenticated export checkpoint: the response does not itself prove source authenticity, and there is no documented public continuation cursor or external JSONL sink/webhook. If you use `--limit`, record that the capture is intentionally bounded and do not call it a complete history. NVIDIA/NOCA issue [#73](https://github.com/NVIDIA/NOCA/issues/73), opened December 20, 2026, specifically proposes a stable event export or hook for external audit consumers, including approval decisions and completion evidence. Until a stable interface exists, preserve the raw response and record the exact collection scope.

## 2. Experimental fallback: direct SQLite snapshot

The current native agent stores task state under the sandbox state directory, normally `/app/.noca_runs/tasks.sqlite3`. If an operator can securely copy that database before sandbox teardown, the adapter reads schema version 1 in a read-only SQLite transaction. The export includes the task row, all step revisions, all request payloads and responses (including approval decisions), and all matching events:

    noca-evidence create-noca-db \
      --state-dir ./copied-agent-state \
      --task-id example \
      --output example-evidence.json \
      --private-key signing-key.pem

This path depends on NOCA's internal SQLite schema and is therefore a compatibility-sensitive fallback, not a stable public integration. Note that current NOCA Lite sessions use a separate `lite.sqlite3` database; this adapter supports the native task `tasks.sqlite3` schema only and does not capture Lite request history. NVIDIA/NOCA issue #73 explicitly describes the fragility of requiring external tools to read internal SQLite before sandbox cleanup. Its completeness statement is limited to matching rows visible in one database snapshot; it does not prove the database was authentic or unmodified before collection. Task queries, plans, step results, request payloads and responses are included in the signed package. Protect the output as sensitive operational data.

## 3. Verify independently

    noca-evidence verify \
      --input example-evidence.json \
      --public-key verify-key.pem

The verification key must be trusted independently, for example by comparing its SHA-256 fingerprint through a separate trusted channel.

## Important limitations

- The adapter does not authenticate the source JSON or database.
- A CLI event snapshot cannot prove omitted pages or omitted event categories.
- Omitting `--limit` is documented to return the whole task event log; using `--limit N` returns only the most recent N. This remains a point-in-time response without an authenticated checkpoint or continuation cursor.
- Lite session requests are stored separately in `lite.sqlite3` and are not covered by this native task-event adapter.
- SQLite completeness is scoped only to matching task rows visible in one read transaction.
- Neither adapter proves that a collector queried the claimed source or that source events are truthful.
- The tool does not modify NOCA's event writer, approval flow, task lifecycle, or artifact transfer path.
- Free-form task/chat content and screenshots may contain private data; protect exported evidence accordingly.
- A valid signature proves integrity relative to the signing key after export, not event truth or trustworthy capture.


## 4. Lite session evidence

NOCA Lite does not use the autonomous task event store. It records sessions and controller requests in a separate `lite.sqlite3` database. To capture one session:

    noca-evidence create-noca-lite --state-dir ./copied-agent-state --session-id SESSION_ID --output lite-session-evidence.json --private-key signing-key.pem

The adapter supports the documented version-1 Lite schema and reads it in a read-only SQLite transaction. It records session status/timestamps and request sequence, service, method, path, parameters, redacted/truncated request body, status code, error, and artifact reference. The source database does not persist response bodies, so they cannot be reconstructed. Referenced screenshots/artifacts are not copied or hashed by this adapter.

Completeness is scoped to all request rows for the selected session visible in one SQLite read transaction. This does not prove source authenticity or that the database was not modified before collection. This adapter is compatibility-sensitive because it depends on the internal Lite SQLite schema.
