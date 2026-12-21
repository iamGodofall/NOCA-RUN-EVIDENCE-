# Changelog

## 0.6.1 (unreleased)

- Run the native Go verifier CLI on Windows and macOS against a Python-signed golden package, a wrong trusted-key fingerprint and a tampered package.

- Add an installed-wheel end-to-end CI smoke test proving the standalone Go verifier accepts Python-created evidence and rejects tampering.

- Make prebuilt-wheel installation and checksum verification instructions cross-platform, including Windows PowerShell and macOS-compatible Python hashing.

- Document a prebuilt-wheel installation path, package checksum verification and a separate editable development install path.

- Verify the published SLSA provenance and CycloneDX SBOM attestations in the main workflow using the GitHub CLI and the expected signer workflow identity.

- Document commands for consumers to verify SLSA build provenance and CycloneDX SBOM attestations using the GitHub CLI.

- Fix deterministic CycloneDX SBOM serialization so the emitted JSON has a real trailing newline and remains parseable before attestation.

- Unify file and Lite SQLite JSON parsing with shared finite-number, Unicode-surrogate, duplicate-key, byte-size and 1,000-container nesting checks. Add exact-depth, overflow and escaped-literal regression tests.

- Drop Python 3.10 from the supported runtime range after upstream end of life. Main-branch CI validates Python 3.11 through 3.15 on Linux and runs native Windows/macOS validation.
- Add main-branch Go vet/tests and govulncheck, Python dependency auditing, CodeQL for Python and Go, and clean wheel installation checks.
- Add deterministic CycloneDX SBOM serial numbers, checksummed multi-platform verifier binaries, and signed build-provenance/SBOM attestation on main and version-tag pushes.
- Complete the Apache-2.0 license text and publish security-reporting and contribution guidance.

- Add a streaming body-digest accumulator so host integrations can hash request/response chunks as they pass through without buffering or retaining complete payloads.
- Allow capture-journal exchanges to accept finished digest-and-length values while preserving strict schema validation.
- Add regression coverage for chunked digest equivalence, post-finalization update rejection, and digest-only journal export.

## 0.6.0

- Add a digest-only host capture journal for controller/model exchange observations, preserving exact request/response byte digests without storing raw payloads.
- Add a collector-local, domain-separated SHA-256 chain with sequence, framing, schema validation, bounded verification, and fail-closed handling after write errors.
- Add signed evidence export through `noca-evidence create-capture`, preserving the verified capture journal records inside the existing `noca-evidence/0.1` package.
- Allow an optional caller-supplied NOCA task/run ID to correlate the host capture package with a separate NOCA evidence export.
- Add tests for payload non-retention, request/response digests, transport errors, sequence integrity, tampering, malformed JSON, schema consistency, incomplete writes, and signed export.
- Explicitly state that collector authenticity, enforced proxy coverage, host approvals, live NOCA integration, and trusted timestamps remain unimplemented.

## 0.5.0

- Add a dependency-free Go verifier for evidence format `noca-evidence/0.1`, independently checking strict JSON, canonical bytes, the SHA-256 chain, Ed25519 manifest signature, and public-key fingerprint.
- Add a Python-signed golden cross-language fixture covering Unicode, large integers, nested values, negative zero, exponent thresholds, and float formatting.
- Add Go tests for canonical float vectors, duplicate keys, invalid Unicode surrogate pairs, successful cross-language verification, and tamper rejection.
- Add a 64 MiB bounded input read and strict UTF-8/duplicate-key handling to the Go verifier.
- Preserve NOCA Lite session request and error counts in signed source metadata.

## 0.4.0

- Add a read-only adapter for NOCA Lite session history in the separate version-1 `lite.sqlite3` store.
- Preserve session lifecycle metadata and ordered controller request records, including redacted/truncated request bodies and artifact references.
- Explicitly record that response bodies are not persisted by NOCA Lite and cannot be recovered by this adapter.
- Scope completeness to request rows for one selected session visible in a single SQLite read transaction; source authenticity remains unestablished.
- Add `create-noca-lite`, signed source metadata verification/inspection, and synthetic adapter plus CLI regression tests.

## 0.3.0

- Add signed artifact byte-digest observations and handoff rechecks, reporting unchanged, changed, missing, or unknown.
- Allow artifact observations to be appended to an already verified NOCA evidence package, preserving the original run ID and requiring the original signing key.
- Require the handoff signing key to match the verified package key; refuse to extend invalid evidence.
- Stream file hashing in bounded chunks and detect common file mutation/replacement races using file identity, size, and modification-time checks.
- Add API and CLI regression tests for artifact capture, drift detection, missing files, ambiguous observations, and wrong signing keys.


## 0.2.9

- Publish canonical JSON conformance vectors covering key ordering, nested values, Unicode/escaping, numeric representation, and empty containers.
- Publish end-to-end hash-chain vectors with exact genesis/event preimages, canonical records, and expected SHA-256 digests.
- Add regression tests that compare exact canonical UTF-8 bytes and SHA-256 digests against the published vectors.
- Clarify that the fixtures improve reproducibility but do not establish complete cross-language or RFC 8785/JCS compatibility.


## 0.2.8

- Verification results now expose NOCA source metadata only after the event chain and manifest signature validate.
- Explicitly distinguish signed metadata integrity from source authenticity; a valid signature does not authenticate the collector or underlying NOCA source.
- Add regression tests for valid and tampered source metadata reporting.


## 0.2.7

- Expand `inspect` to show signed NOCA capture-scope metadata while explicitly reporting that inspection does not verify integrity.
- Reject non-object input cleanly in `inspect` and add CLI regression coverage.


## 0.2.6

- Bound CLI JSON file reads to 64 MiB before parsing to reduce exposure to oversized untrusted evidence inputs.
- Reject invalid UTF-8 and convert excessive JSON parser nesting into a clear input-validation error.
- Add regression tests for oversized and deeply nested JSON files; document the remaining CPU and parser-memory limitations.


## 0.2.5

- Add optional independent Ed25519 public-key fingerprint pinning to the verification API and CLI (`--expected-fingerprint`), plus a `fingerprint` command to display the key's SHA-256 fingerprint.
- Reject malformed pins and verification keys that do not match the independently supplied fingerprint.
- Document the distinction between package fingerprint consistency and an external trust anchor.


## 0.2.4

- Harden the verifier against non-string keys in top-level packages, manifests, and event records; malformed in-memory structures now return validation errors rather than escaping through key sorting or shape checks.
- Add regression tests for malformed object-key types.


## 0.2.3

- Convert excessive JSON nesting during canonicalisation into a structured validation error instead of an unhandled recursion exception.
- Add regression tests for deeply nested hostile event structures.
- Clarify that this hardening does not replace file-size or process resource limits.


## 0.2.2

- Support importing multiple NOCA CLI page files directly with `create-noca --input page1.json page2.json`.
- Return structured verification errors for malformed, non-integer, boolean, or unhashable event sequence values rather than raising an unexpected exception.
- Add regression coverage for multi-file pagination and malformed sequence inputs.
- Correct the SQLite CLI examples to use the implemented `--state-dir` option.
- Clarify that tests use synthetic NOCA fixtures and do not establish live-installation compatibility.

## 0.2.1

- Initial public companion implementation with SHA-256 event chaining, Ed25519 manifest signatures, offline verification, and NOCA CLI/SQLite adapters.
