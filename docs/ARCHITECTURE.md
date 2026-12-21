# Architecture and trust boundaries

## Data flow

```text
NOCA task store / Lite session store / CLI event export
              |
              v
     Read-only import adapter
              |
              v
   Normalised event sequence
              |
              v
 SHA-256 chained evidence records
              |
              v
 Ed25519-signed evidence manifest
              |
              v
       Portable JSON package
              |
       +------+------+
       |             |
       v             v
  Public key     Trusted fingerprint
       |             |
       +------+------+
              |
              v
      Offline verification
              |
              v
  Integrity result + limitations
```

## Trust boundaries

| Boundary | Current behavior | Assurance limit |
|---|---|---|
| NOCA source to adapter | Native/Codex CLI JSON, tasks.sqlite3, or Lite lite.sqlite3 read-only import | Source authenticity is not established; SQLite adapters depend on internal schemas |
| Adapter to evidence builder | Normalises task events or Lite session requests | Bounded CLI snapshots may be incomplete; Lite captures only persisted request metadata and has no response bodies; no trusted collector attestation |
| Evidence builder to package | SHA-256 event chain and Ed25519 signature | A compromised signer can sign fabricated or omitted events |
| Public key to verifier | Caller supplies PEM key; optional expected fingerprint pin | Trust depends on independent fingerprint distribution |
| Verifier to reviewer | Checks structure, chain, manifest and signature | Does not prove event truth, real-world action, or trusted time |

## Security invariants

- Event order is bound into the hash chain.
- The manifest binds run ID, event count, genesis hash and final hash.
- The manifest is signed with Ed25519.
- Public-key fingerprint is SHA-256 over the raw 32-byte Ed25519 public key.
- A package-provided fingerprint is only a consistency check, not a trust anchor.
- The optional expected fingerprint must be obtained independently.
- NOCA source sequence numbers are preserved; gaps are valid because source sequence numbers are database-global.
- CLI event snapshots are not source-authenticated; omitting --limit is documented to return the whole task event log, while bounded exports are limited to the most recent N events.
- Lite completeness is scoped to the selected session's request rows visible in one lite.sqlite3 read transaction.
- Lite request bodies are redacted/truncated upstream; response bodies are not persisted in the Lite database; artifact references are not artifact bytes.
- SQLite completeness is limited to selected-task rows visible in one read transaction.

## Future assurance layers

A trusted collector boundary, authenticated source snapshot identity, export checkpoints and continuation proofs, task revision binding, key rotation and revocation, trusted timestamping, and independent implementations with shared conformance vectors are roadmap items—not current capabilities.
