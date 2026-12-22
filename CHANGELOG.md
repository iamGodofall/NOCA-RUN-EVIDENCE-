# Changelog

## 0.6.1 - 2026-12-22

- Add versioned GitHub prereleases with validated Python distributions, five standalone Go verifier binaries, CycloneDX SBOM, checksums and signed build provenance.
- Automatically create version tags and publish verified GitHub prereleases after the full main-branch quality and attestation pipeline succeeds.
- Publish the Go verifier submodule with a directory-prefixed version tag aligned to the repository release.
- Add manually gated TestPyPI and PyPI publishing through GitHub Trusted Publishing after checksum and attestation verification.
- Require a clean TestPyPI installation, package-version check, CLI smoke test and dependency check before allowing PyPI publication.

- Run the native Go verifier CLI on Windows and macOS against a Python-signed golden package, a wrong trusted-key fingerprint and a tampered package.

- Add an installed-wheel end-to-end CI smoke test proving the standalone Go verifier accepts Python-created evidence and rejects tampering.

- Make prebuilt-wheel installation and checksum verification instructions cross-platform, including Windows PowerShell and macOS-compatible Python hashing.

- Document a prebuilt-wheel installation path, package checksum verification and a separate editable development install path.

- Verify the published SLSA provenance and CycloneDX SBOM attestations in the main workflow using the GitHub CLI and the expected signer workflow identity.

- Document commands for consumers to verify SLSA build provenance and CycloneDX SBOM attestations using the GitHub CLI.

- Fix deterministic CycloneDX SBOM serialization so the emitted JSON has a real trailing newline and remains parseable before attestation.

- Add a complete Apache-2.0 license, package SPDX metadata, software citation metadata, structured issue forms, and contribution templates. Add deterministic CycloneDX serial numbers and signed build/SBOM attestations to the default-branch supply-chain pipeline.

- Add Windows protected-DACL enforcement for signing private keys, proxy TLS keys and bearer credential files. Windows validation checks file ownership against TOKEN_OWNER, applies a protected owner-rights/SYSTEM DACL before private key writes, rejects inherited or inheritable ACEs, and includes native negative tests for Everyone grants and inherited/unprotected DACLs.

- Add CodeQL security-extended analysis for Python and Go, pinned Python and Go vulnerability audits, and weekly Dependabot updates for pip, Go modules and GitHub Actions. Distribution packaging is gated on the Python dependency audit.

- Add native Go CLI smoke testing on Linux, Windows and macOS. Each platform accepts a Python-signed golden evidence package and rejects both an incorrect trusted-key fingerprint and a package modified after signing.
- Raise the supported Python floor to 3.11, test Python 3.11 through 3.15, and run native Windows/macOS suites on Python 3.15. Move Go validation to Go 1.27.5.
- Independently validate the full distribution artifact, CycloneDX 1.6 SBOM, five cross-platform verifier binaries and eight SHA-256 manifest entries in CI.

- Normalize Python RFC 3339 calendar and timezone failures into consistent validation errors, preserve arbitrary fractional-second precision on Python 3.10+, and report collector-group limit violations consistently.
- Preserve the exact 1,000-container JSON parsing contract across supported Python versions by temporarily raising and restoring the interpreter recursion limit during bounded JSON decoding.
- Correct escaped literal backslash-u regression expectations so ordinary JSON string content is distinguished from Unicode surrogate escapes.

- Add cross-runtime JSON parser vectors proving escaped literal text such as `\\ud800` is preserved while actual unpaired surrogate escapes are rejected.

- Align the independent Go JSON parser with Python's exact 1,000-container nesting boundary. Both accept 1,000 nested containers and reject 1,001, with explicit cross-runtime boundary regression tests.

- Align Python and Go collector-group accounting for malformed headers and emit one bounded group-limit diagnostic even when hostile input contains many excess headers.

- Bound repeated embedded-capture resource-limit diagnostics so oversized hostile inputs do not generate one duplicate error per excess record or byte threshold crossing.

- Enforce the aggregate embedded-capture record ceiling for malformed observations in Go as well as Python, and preserve zero-based sequence validation for valid records.
- Bound host-capture byte counters and elapsed-time fields to the signed 64-bit integer range accepted by the independent Go verifier, including streaming digest accumulation.
- Align Python and Go embedded-capture observation counts when malformed observation payloads are rejected, while excluding malformed records from canonical-byte accounting.
- Accept the current flat Native task-events response as well as the earlier wrapped envelope, and preserve complete source event objects including optional workflow context.
- Expand Native/Codex SQLite exports to include the task snapshot, every step revision, all request records, and approval payloads and decisions within the same read-only transaction.
- Reject transport-error records containing response bytes and not-attempted records containing transmitted request or response bytes, during both journal creation and verification.
- Add an explicit response_incomplete capture outcome for size-limited or interrupted upstream responses. The gateway stops reading at the configured capture bound and records only the captured prefix digest.
- Add GitHub Actions quality checks for the supported Python matrix and independent Go verifier.
- Repair invalid string-escape literals in the independent Go canonical JSON verifier so the Go build, tests and vet run.
- Add runtime-independent JSON size and nesting limits across file imports and both Native/Codex and Lite SQLite adapters.
- Count repeated task/session identifiers in SQLite child-row byte preflights and include the selected task/session record in the 25,000-row source limit.
- Reject unpaired Unicode surrogates and floating-point overflow during strict JSON parsing.
- Keep per-request Lite records explicit about the absence of response bodies in the upstream store.
- Add independent Go validation of embedded host-capture chains, record ordering, digest/size pairs, timestamps and outcome semantics, with a Python-generated cross-language fixture.
- Revalidate embedded host-capture chains during Python and Go verification of signed evidence packages, rejecting nested tampering and rehashed semantic contradictions.
- Combine up to 32 independent host capture journals in one evidence package, preserving each collector identity and local chain. Multi-journal packages require an explicit task/run ID and distinct collector IDs.
- Add create-noca-evidence to combine a Native/Codex task snapshot with multiple independently captured host journals in one signed package.
- Add create-noca-lite-evidence to combine a Lite session snapshot with multiple independently captured host journals in one signed package.
- Extend reconciliation to Native/Codex task lifecycle, approval state, step revisions, model request accounting, Lite session request counts, artifact handoff semantics and explicit correlation identifiers. Define machine exit codes for correlated, inconsistent, incomplete and unknown outcomes.
- Add the bounded HTTP capture gateway with allowlisted routes, verified TLS, per-route bearer authentication, protected file credentials and mock-service integration tests.
- Strip caller-supplied API-key, cookie, access/session-token, client-IP, cloud-token and forwarded/authenticated/remote identity headers by default. Treat Connection-nominated headers as hop-by-hop and restrict forwarded response headers to a strict allowlist.
- Add deployment examples and a NOCA integration guide for Model Router, Computer, Browser and Terminal service routing. Live NOCA and OpenShell bypass rehearsals remain outstanding.
- Bound gateway diagnostic retention, expose local capacity/rejected-connection counters, and correct bodyless and informational HTTP response handling.
- Add Draft 2020-12 schemas for host capture records and reconciliation reports, with tests validating actual Python-generated outputs.
- Bound standalone input, source export, SQLite row, capture-journal, aggregate-byte, collector-group and outer-event counts in Python and Go.
- Enforce private-key file type, symlink, size and POSIX permission checks. Create keypairs exclusively with fsync and write evidence packages atomically with owner-only permissions.
- Keep gateway concurrency slots reserved until buffered evidence is committed and response delivery finishes, so the configured concurrency budget bounds retained payload memory.
- Reject duplicate Transfer-Encoding headers, non-decimal Content-Length values and malformed upstream response header names.
- Replace broad X-header forwarding with a strict response-header allowlist. Drop arbitrary X- headers and Set-Cookie to prevent provider/controller metadata and session-cookie leakage.
- Strip inbound API-key, cookie, access-token, session-token and forwarded-identity headers by default, alongside the existing Authorization isolation.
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
