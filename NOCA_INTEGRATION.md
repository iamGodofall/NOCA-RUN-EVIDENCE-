# Importing real NOCA task events

This adapter targets the documented `noca-agent events` CLI response shape. It is not an NVIDIA-maintained integration and has not yet been tested against a live NOCA installation.

## 1. Preferred: export from the NOCA SQLite state snapshot

The agent stores its task database at `STATE_DIR/tasks.sqlite3`. The adapter supports documented schema version 1 and reads the database in a read-only SQLite transaction:

```bash
noca-evidence create-noca-db \
  --state-dir ./agent-state \
  --task-id example \
  --output example-evidence.json \
  --private-key signing-key.pem
```

Here, `completeness_claimed=true` means all rows for that task visible inside the captured read transaction were included. It does not prove the database was authentic or that rows were not removed before export. Unknown schema versions are rejected.

## 2. Alternative: import CLI event pages

```bash
noca-agent --state-dir ./agent-state events \
  --task-id example --after 0 --limit 1000 > page-001.json
```

For additional pages, use the last returned seq as the next exclusive `--after` cursor. Preserve each complete response. NOCA's seq is a database-global autoincrement value, so gaps within one task's filtered sequence are normal.

Combine the actual response objects into a JSON array, then run:

```bash
noca-evidence create-noca \
  --input noca-pages.json \
  --output example-evidence.json \
  --private-key signing-key.pem
```

The adapter validates command name, success status, task identity, event shape and strictly increasing source sequence. It preserves seq, kind and data. It sets `completeness_claimed=false`.

## 3. Verify independently

```bash
noca-evidence verify \
  --input example-evidence.json \
  --public-key verify-key.pem
```

The verification key must be trusted independently, for example by comparing its SHA-256 fingerprint through a separate trusted channel.

## Important limitations

- The adapter does not authenticate the source JSON or database.
- CLI-page import cannot prove all pages were supplied.
- SQLite completeness is scoped only to matching task rows visible in one read transaction.
- This tool does not modify NOCA's schema, audit writer, event semantics or task lifecycle.
- Free-form task/chat content and screenshots may contain private data; protect exported evidence accordingly.
- A valid signature proves integrity relative to the signing key after export, not event truth or trustworthy capture.
