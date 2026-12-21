# Compatibility and validation matrix

Last reviewed: 2026-12-21. This matrix separates source-level compatibility,
synthetic tests and live deployment validation. Passing unit tests are not
equivalent to a live NOCA installation test.

## Latest engineering-branch validation

Code commit `97da972f35a8ed0ec6fa9db2d7bd26044f9567b7` passed GitHub Actions run [50765777761](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/50765777761), including 305 pytest tests on each supported Python version (3.10, 3.11, 3.12 and 3.13), Go vet/tests/standalone build, distribution build, Twine metadata check, checksum generation, clean wheel installation and CLI/schema-resource smoke checks. The documentation-updated branch head `49ae9a5bdd79751285067ecdd281e38af895a902` also passed all six CI jobs in [run 50766436618](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/50766436618). Its retained validation artifact is `noca-run-evidence-distribution-validation`, SHA-256 digest `433e0dcef3c46ef9d82530d326205fb4a0ca3975d60791c573301a58b3da076f`.

This validates the repository's automated synthetic and mock-service suite and the built Python distributions. It does not complete the live deployment gates listed below. The branch is not certified for production use.

The distribution job also generates a reproducible CycloneDX 1.6 SBOM from the clean virtual environment containing the installed Python wheel and its runtime dependencies. The SBOM is validated for package identity and the declared cryptography dependency, and is included in the checksum manifest. A separate, least-privilege job is configured to generate signed SLSA provenance and an SBOM attestation on pushes to `main` and `v*` tags only. Pull-request runs intentionally publish unsigned validation artifacts and do not receive attestation permissions. The SBOM scope is the Python wheel runtime environment, not CI tooling or the Go verifier. The same validation artifact also contains standalone Go verifier binaries for Windows x64, Linux x64/ARM64 and macOS x64/ARM64. These are cross-compiled with CGO disabled and checked for readable Go build metadata. The Python SBOM does not describe the Go verifier or CI tooling.

## NVIDIA NOCA source snapshot

| Item | Observed source version | Companion status |
|---|---|---|
| Latest public release | v0.0.1, 2026-12-16 | Release assets inspected; live runtime not exercised |
| Main branch | ccf20b80fa8633a611d3690a40a612aca763dc09, 2026-12-19 | Source contracts inspected |
| Native task-events CLI | Flat task_id + events JSON, seq/kind/type/data/workflow_context | Adapter accepts current flat and earlier wrapped shape; fixtures pass |
| Native/Codex task database | tasks.sqlite3 schema version 1 | Read-only adapter tested with schema-compatible synthetic database |
| Lite session database | lite.sqlite3 schema version 1 | Read-only session adapter tested with schema-compatible synthetic database |
| Model Router | OpenAI translator appends incoming inference path to provider base_url and constructs translated headers | Gateway integration tested with mock provider; live NOCA routing not verified |
| Target controller auth | HTTPS services, bearer token-file admission; SHA256 credential format supported by current controller middleware | Gateway and credential-file behavior tested with mocks; live target VM not verified |
| Request correlation | Controller-generated service request IDs exist in some response headers; current agent clients do not guarantee a task-scoped shared ID across model and controller paths | Automatic cross-source causality is not claimed; reconciler returns unknown without explicit shared metadata |

The source snapshot above is not a permanent compatibility promise. Recheck
upstream before each supported NOCA release and update this matrix with the
exact tested commit.

## Companion test matrix

| Component | Automated validation | Live validation |
|---|---|---|
| Resource limits | 64 MiB standalone JSON/evidence input, 24 MiB source export aggregate, 25,000 source rows including the selected task/session row, 32 CLI event pages, 16 MiB per capture journal, 24 MiB combined journal bytes, 25,000 aggregate capture records, 32 collectors and 55,000 outer evidence events | Boundary and oversized fixtures in CI |
| Key and output files | 64 KiB key-file cap, no-follow private-key reads where supported, owner-only POSIX permissions, exclusive key creation and atomic owner-only evidence output | Windows ACL configuration and production key custody require deployment review |
| Python package | Full pytest suite on Python 3.10, 3.11, 3.12 and 3.13 on Ubuntu, plus Python 3.11 full suite on native Windows and macOS runners | Clean wheel install and CLI smoke test are required by the distribution job. Windows ACL semantics are not asserted through POSIX mode bits. |
| Evidence package v0.1 | Python creation and verification, malformed input and tamper tests | Independent machine rehearsal still required |
| Go verifier | Go 1.23 compiler, go vet and tests on Linux, native Windows and native macOS, plus standalone builds on each. Cross-platform release binaries are also built for Windows x64, Linux x64/ARM64 and macOS x64/ARM64. | Native ARM64 execution and deployment-specific compatibility rehearsal still required |
| Distribution | Source distribution, wheel, Twine metadata check, clean wheel installation, CycloneDX 1.6 SBOM for the installed Python distribution and SHA-256 checksums covering all release files | Main-branch and version-tag pushes generate GitHub Sigstore-backed SLSA provenance and SBOM attestations. This draft PR has not yet produced signed attestations. |
| Host journal v0.1 | Record semantics, sequence, tamper and nested-package verification | Collector-host trust and storage review outstanding |
| Model capture gateway | Deterministic mock HTTP provider, auth isolation, limits, redirect, timeout and failure tests | Live NOCA Model Router not verified |
| Controller capture gateway | Deterministic mock controller services, protected token files, TLS configuration validation and route tests | Live Computer, Browser and Terminal services not verified |
| Native/Codex full package | Synthetic SQLite task rows plus model/controller journals, one signed package and reconciliation | Real task, approval and teardown workflow not verified |
| Lite full package | Synthetic Lite session plus model/controller journals, one signed package and reconciliation | Real Lite session not verified |
| Artifact provenance | File-byte hashing, symlink refusal, identity/size/mtime checks, handoff drift tests | Real NOCA observation and transfer lifecycle not bound |
| Reconciliation | Synthetic positive, negative, incomplete and unknown cases | Real cross-source correlation not verified |
| No-bypass enforcement | Configuration checks and documented test plan | OpenShell/firewall namespace bypass tests outstanding |

## Gateway transport constraints

The current HTTP gateway is not a transparent replacement for all transports.

| Feature | Current behavior |
|---|---|
| Request body | Bounded buffering in process memory, SHA-256 digest and length |
| Complete response | Bounded buffering, digest commit and fsync before delivery |
| Oversized response | Reads only the permitted prefix plus a detection byte, records response_incomplete, refuses to release partial content |
| Truncated response | Detects Content-Length mismatch or early EOF, records response_incomplete |
| SSE | Framing preserved, but response is buffered until completion; time-to-first-token is not preserved |
| Chunked inbound request | Rejected |
| Expect: 100-continue | Rejected and recorded not_attempted |
| WebSocket / HTTP Upgrade | Rejected or blocked, not captured |
| Redirect | Upstream redirect response is recorded; Location is not forwarded to caller |
| Automatic retries | None |
| Bodyless/informational statuses | 204/205/304 are handled without injecting a Content-Length. Unsolicited 1xx responses are rejected. |
| Upstream TLS | Certificate verification required for HTTPS |
| Credentials | Separate inbound/upstream bearer material, protected credential-file support. API-key, cookie, access/session-token, client-IP, cloud-token and forwarded/authenticated/remote identity headers are stripped by default. |
| Response headers | Strict standard-header allowlist plus selected X-Request-ID and X-RateLimit headers. Arbitrary X- headers and Set-Cookie are stripped. |
| Diagnostics | Last 128 redacted route/error-class/source-location records retained; local health reports aggregate rejection count and diagnostic retention. |
| Active connections | Bounded worker connection count and configured in-flight request count. Excess TCP connections are closed before HTTP parsing and counted as rejected connections. |
| Network enforcement | Not performed by the gateway |

## Release gates

Do not mark the integration ready until the following have been completed
against exact pinned NOCA commits:

1. Run a Native task through the actual Model Router capture gateway.
2. Run Computer, Browser and Terminal operations through the target-VM gateway.
3. Record one real human approval and check the corresponding task database row.
4. Verify the gateway's upstream TLS and service-token configuration on the
   deployed operating systems.
5. Prove direct controller and model-provider routes are blocked from the
   actual sandbox network namespaces.
6. Exercise transport timeout, refusal, truncated body, size cap, auth failure,
   token rotation, certificate failure and collector-write failure.
7. Export before sandbox cleanup and verify on a separate host with both
   Python and Go plus an independently supplied public-key fingerprint.
8. Repeat for Codex and Lite.
9. Run tamper tests against source database copy, collector record, journal
   header, artifact digest, package event chain and signature.
10. Retain exact source commit, deployment config, test output, package,
    reconciliation report and verifier output as release artifacts.

Until these gates pass, the accurate description is experimental companion
infrastructure with source-level and mock-service compatibility tests.
