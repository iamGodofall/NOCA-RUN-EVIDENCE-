# Evidence Format Specification v0.1

## Scope

This format binds an ordered list of JSON event objects to a run identifier, constructs a SHA-256 hash chain, and signs a manifest with Ed25519.

## Canonical JSON

Canonical bytes are UTF-8 JSON encoded with lexicographically sorted object keys, no insignificant whitespace, unescaped Unicode, and non-finite numeric values forbidden. Producers must reject values that are not valid JSON.

This is a deliberately narrow project-specific canonicalisation profile, not a claim of full RFC 8785/JCS compatibility. Cross-language implementations must reproduce this profile exactly or adopt a formally specified JCS profile in a future version.

The encoder accepts only JSON-native values: null, booleans, integers, finite floats, strings, arrays, and objects with string keys. It rejects tuples, custom Python objects, non-string object keys, circular containers, lone Unicode surrogates, NaN, and infinities rather than allowing implicit coercion. Object keys are sorted by Python string ordering.

### Published interoperability vectors

`vectors/canonical-json-v1.json` publishes representative input values, their exact canonical UTF-8 strings, and SHA-256 digests. `vectors/hash-chain-v0.1.json` publishes a complete two-event chain, including genesis/event preimages and expected digests. The test suite checks these fixtures against the current implementation. These vectors are conformance fixtures for this Python profile; passing them does not establish complete cross-language equivalence, especially for unlisted floating-point edge cases. Implementations should not claim interoperability based only on these examples.

## Hash construction

Let G be UTF-8 run_id and:

`H[-1] = SHA256("NOCA-EVIDENCE-GENESIS\\0v0.1\\0" || G)`

For event i, construct canonical JSON of `{format, run_id, sequence, previous_hash, event}`, where previous_hash = H[i-1], then:

`H[i] = SHA256("NOCA-EVIDENCE-EVENT\\0v0.1\\0" || canonical_json(record))`

Hex digests are lowercase.

## Manifest

The manifest contains exactly: format, run_id, hash_algorithm, signature_algorithm, event_count, genesis_hash, final_hash.

The Ed25519 signature is over the canonical JSON bytes of this manifest. The package duplicates these fields at top level for convenience; verifiers require exact equality between duplicated and signed values. For an empty run, final_hash equals genesis_hash.

## Trust model

The verifier must receive a trusted public key independently of the evidence package. A public key included in a package does not establish trust by itself. The fingerprint is SHA-256 over the raw 32-byte Ed25519 public key. Implementations should support an independently supplied expected fingerprint and reject a verification key whose computed fingerprint differs. The package's own fingerprint field is only a consistency check; it is not a trust anchor.

## Artifact evidence events

An optional `artifact_observed` event may bind a caller-provided `artifact_id` to a SHA-256 digest, byte count, basename, and a read-consistency indicator. An `artifact_handoff_check` event may append a later byte-level comparison result: `unchanged`, `changed`, `missing`, or `unknown`. These are ordinary signed chain events; the verifier validates their integrity but does not independently access the filesystem or establish that the observation was made by NOCA. Artifact IDs should be unique within a run. A handoff check requires exactly one matching observation; zero or multiple matches produce `unknown` rather than selecting an arbitrary baseline.

## Limitations

A valid package does not prove event truth, completeness, provenance, timing, or real-world occurrence. It does not prevent a compromised producer from signing fabricated events. It does not provide trusted timestamps, confidentiality, or anti-rollback storage.

## NOCA adapter mapping

The adapter maps each source event to one signed event, preserving the source repository identifier, task ID, original SQLite-global seq, kind, and data.

- CLI-page import accepts one or more `noca-agent events` JSON envelopes and sets `completeness_claimed=false`; omitted pages cannot be detected from the envelopes alone.
- SQLite import reads schema version 1 in a read-only transaction and claims completeness only for matching task rows visible in that snapshot. It also binds stored task status and revision. These values do not prove task success or database authenticity.
- Gaps in source seq values are allowed because NOCA uses a database-global autoincrement sequence filtered by task ID.

### NOCA Lite mapping

The optional Lite adapter maps one session from the version-1 lite.sqlite3 schema to a signed noca_lite_export_header followed by ordered noca_lite_request events. It preserves the session lifecycle fields and request metadata stored by NOCA: request sequence, timestamp, duration, service, method, path, parameters, redacted/truncated request body, status code, error and artifact reference. The header scopes completeness to rows for that session visible in one read transaction. The adapter does not recover response bodies (not stored in this database), copy referenced artifacts, or establish database authenticity.

## Canonicalisation interoperability note

Version 0.1 uses Python's deterministic JSON encoder profile. It is not RFC 8785/JCS. Other-language producers must not assume byte-for-byte compatibility for every floating-point edge case. A future revision should normatively adopt a cross-language canonical JSON standard and publish test vectors before interoperability is claimed.
