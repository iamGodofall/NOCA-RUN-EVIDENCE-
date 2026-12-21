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

The private key must be held by a trusted signing component outside the untrusted agent process and sandbox. Production deployments should use hardware-backed key storage or a dedicated signing service with narrowly scoped authorization. This v0.2.8 implementation uses an unencrypted PEM key for local development only; it is not a production key-management system.

## Verification rule

Trust the public key through an independent channel, such as an organisational key directory. The CLI supports `--expected-fingerprint` to pin the loaded key to a separately obtained SHA-256 fingerprint. Never trust a public key or fingerprint merely because it is bundled beside the evidence it verifies. Manual pinning does not provide rotation, expiry, revocation, or identity lifecycle management.

## NOCA import-specific limitations

The adapter consumes operator-supplied CLI response JSON. A malicious operator can omit pages, fabricate records, or modify events before signing. The CLI mode therefore makes no completeness claim. Stronger provenance requires authenticated export at a trusted NOCA store boundary, verifiable snapshot/continuation semantics, and a trust anchor for the collector.

## Signed source metadata versus source authenticity

A successful verification may report NOCA export-header fields as `signed_and_chain_verified`. This means only that those metadata bytes are covered by the validated event chain and manifest signature. The `source_authenticity` result remains `not_established`: the signature does not prove that the collector actually queried the claimed source, that the source was genuine, or that the metadata assertions are truthful. Consumers must not treat a signed completeness claim as independently proven completeness.

## Malformed-input resource limits

The CLI JSON loader rejects duplicate object keys, non-standard numeric constants, invalid UTF-8, excessively nested JSON, and files larger than 64 MiB before parsing. The canonicaliser also converts excessive Python recursion during validation into a structured validation error. The byte cap bounds the raw input buffer, not total parser memory or CPU; callers handling hostile files should still impose operating-system process resource limits.
