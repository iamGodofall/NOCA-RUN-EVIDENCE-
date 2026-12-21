# Threat Model

## Assets

- Integrity of exported event bytes and ordering.
- Binding between a run identifier and its event sequence.
- Authenticity of the manifest relative to a trusted Ed25519 public key.

## In-scope threats

- Accidental or malicious modification of event payloads.
- Event insertion, deletion, reordering or duplication.
- Manifest field substitution.
- Verification with the wrong public key.
- Corrupt or malformed evidence packages.

## Out of scope / not solved

- A compromised agent or collector fabricating events before signing.
- A compromised signing host or stolen private key.
- A malicious trusted operator signing false evidence.
- Proof that an action happened in the physical world.
- Trusted wall-clock time, secure timestamping or rollback prevention.
- Confidentiality, access control, availability or durable retention.

## Key custody

The private key must be held by a trusted signing component outside the untrusted agent process and sandbox. Production deployments should use hardware-backed key storage or a dedicated signing service with narrowly scoped authorization. This v0.4.0 implementation uses an unencrypted PEM key for local development only; it is not a production key-management system.

## Verification rule

Trust the public key through an independent channel, such as an organisational key directory. The CLI supports `--expected-fingerprint` to pin the loaded key to a separately obtained SHA-256 fingerprint. Never trust a public key or fingerprint merely because it is bundled beside the evidence it verifies. Manual pinning does not provide rotation, expiry, revocation, or identity lifecycle management.

## NOCA import-specific limitations

The native/Codex adapter consumes operator-supplied CLI response JSON. A malicious operator can fabricate or modify events before signing. An unbounded noca task events response is documented to return the whole task event log; a bounded --limit response returns only the most recent N events. Neither response authenticates the source or provides an independently verifiable snapshot checkpoint. The Lite adapter reads the separate version-1 lite.sqlite3 store and scopes completeness to one selected session's request rows visible in a read transaction. It depends on an internal schema and does not recover response bodies, which NOCA does not persist there. Stronger provenance requires authenticated export at a trusted NOCA store boundary, verifiable snapshot/continuation semantics, and a trust anchor for the collector.

## Signed source metadata versus source authenticity

A successful verification may report NOCA native-task or Lite export-header fields as `signed_and_chain_verified`. This means only that those metadata bytes are covered by the validated event chain and manifest signature. The `source_authenticity` result remains `not_established`: the signature does not prove that the collector actually queried the claimed source, that the source was genuine, or that the metadata assertions are truthful. Consumers must not treat a signed completeness claim as independently proven completeness.

## Artifact digest observations and handoff checks

Artifact observations bind a SHA-256 digest and byte count to the signed event chain. A handoff check rehashes the named file and appends a signed status: `unchanged`, `changed`, `missing`, or `unknown`. This detects byte-level drift between the two reads when the collector and signing key are trusted. It does not prove that the agent originally observed those bytes, that the file path identifies the intended business artifact, or that the file was atomically snapshotted. The implementation checks file identity, size, and modification time before and after streaming; a hostile filesystem or privileged writer may defeat such checks. File contents are not copied into the evidence package. Lite screenshot/artifact references are metadata only and are not fetched or hashed by the Lite adapter. Lite request bodies are redacted by key name and truncated to 4,000 characters by NOCA; truncation can make the stored body invalid JSON. Upstream documents that configured secret values are not scrubbed from free-form request fields, so secrets may remain in those fields. Treat Lite evidence as potentially sensitive and protect it accordingly. The displayed basename and caller-provided artifact ID are labels, not authenticated filesystem identities.

## Malformed-input resource limits

The CLI JSON loader rejects duplicate object keys, non-standard numeric constants, invalid UTF-8, excessively nested JSON, and files larger than 64 MiB before parsing. The canonicaliser also converts excessive Python recursion during validation into a structured validation error. The byte cap bounds the raw input buffer, not total parser memory or CPU; callers handling hostile files should still impose operating-system process resource limits.
