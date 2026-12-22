# Compatibility and validation matrix

Last reviewed: 2026-12-22. This matrix separates source-level compatibility,
synthetic tests and live deployment validation. Passing unit tests are not
equivalent to a live NOCA installation test.

## Mainline validation snapshot after PR #6 promotion

Main is at commit
`e5e5aa8cb165c6523b28628c69c091a164d12aba` (2026-12-22), including
signing-key read hardening, Windows disk-file handle checks, Windows key-read
handle-level ChangeTime checks, creator attribution, the PR/release workflow
split, and CodeQL action v4.39.7.

- [Main CI run 51009182480](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/51009182480),
  attempt 2: Python 3.11–3.15, native Windows, native Apple Silicon macOS 26,
  independent Go verification, dependency auditing, distribution packaging,
  clean installation and both release attestation verification steps passed.
- [Main CodeQL run 51009182670](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/51009182670):
  Python and Go analyses passed.
- [PR #6 Quality run 51008334719](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/51008334719):
  Python 3.11–3.15, native Windows, native macOS 15 Intel, Go verification,
  dependency auditing, creator metadata, clean wheel installation, five
  cross-platform Go verifier builds, Python-to-Go end-to-end verification,
  CycloneDX 1.6 SBOM validation, deterministic serial number and checksums
  passed.
- [PR #6 CodeQL run 51008334745](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/51008334745):
  Python and Go analyses passed.
- [PR #5 Quality run 51003001016](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/51003001016):
  Python 3.11–3.15, native Windows, native macOS 15 Intel, Go verification,
  dependency audit and distribution packaging/installation passed.
- [PR #5 CodeQL run 51003001090](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/51003001090):
  Python and Go analyses passed.
- [PR #2 Quality run 51004977085](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/51004977085):
  Python 3.11–3.15, native Windows, native macOS 15 Intel, Go verification,
  dependency audit and distribution packaging/installation passed.
- [PR #2 CodeQL run 51004977040](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/51004977040):
  Python and Go analyses passed.

Signed mainline attestations for commit
`e5e5aa8cb165c6523b28628c69c091a164d12aba`:

- [SLSA build provenance](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/attestations/85061257)
- [CycloneDX SBOM attestation](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/attestations/85061274)

Pull-request Quality uses the macOS 15 Intel runner for native macOS
compatibility. Main CI retains `macos-latest` on Apple Silicon macOS 26, so
release validation continues to exercise the ARM64 platform.

The project remains experimental. Live Native, Codex and Lite rehearsals,
real router/controller traffic capture, authenticated approval capture,
OpenShell/firewall bypass tests, separate-host verification and independent
security review remain open.

## Historical engineering-branch validation snapshot (2026-12-21)

Source and workflow commit `9762319515a123f97d824270328a878821417bbc`
passed [GitHub Actions Quality run 50858170423](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/50858170423)
and [CodeQL run 50858170407](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/runs/50858170407).

- Ubuntu Python 3.11, 3.12, 3.13, 3.14 and 3.15: 305 tests passed, 3 skips on each version.
- Native Windows with Python 3.15: 305 tests passed, 3 skips. Tests include protected-DACL handling for generated signing keys, gateway TLS keys and bearer files, and rejection of explicit Everyone grants.
- Native macOS with Python 3.15: 305 tests passed, 3 skips.
- Go 1.27.5: compiler, vet, unit tests, native builds and CLI checks passed on Linux, Windows and macOS.
- The Go CLI accepted the Python-signed golden package and rejected an incorrect trusted-key fingerprint and a modified package on all three operating systems.
- `govulncheck` 1.11.0 reported no reachable Go vulnerabilities.
- `pip-audit` 2.10.1 scanned 31 installed third-party distributions and reported no known vulnerabilities.
- CodeQL security-extended analysis completed and uploaded results for Python and Go.
- Distribution: source archive and wheel built, Twine metadata validation passed, wheel installed in a clean environment, five standalone Go binaries cross-compiled, CycloneDX 1.6 SBOM generated and validated, and all eight SHA-256 manifest entries independently checked.

The retained validation artifact is `noca-run-evidence-distribution-validation`,
artifact ID `17461708570`, size 17,560,610 bytes, with GitHub artifact digest
`sha256:a3c53541c6001de9f5d73abbd53de2e633cae90d14501f293bde6eebddd1c5f6`.
The downloaded ZIP digest was independently recalculated and matched GitHub.
All eight entries in `SHA256SUMS` passed. The SBOM is CycloneDX 1.6 and
identifies package version 0.6.0. The five binaries have Windows x64, Linux
x64/ARM64 and macOS x64/ARM64 executable formats. The artifact expires on
2027-03-21.

The PR attestation job was skipped because the run was triggered by a pull
request. Signed SLSA provenance and SBOM attestation are configured for
pushes to `main` and version tags, but no signed attestation is claimed from
this validation run.

The project support floor is Python 3.11. CI covers Python 3.11 through 3.15.
The independent Go verifier is built and tested with Go 1.27.5. Python 3.10
is outside the supported range because upstream support has ended.

This validates automated synthetic and mock-service coverage, native verifier
execution, Windows private-file ACL enforcement and the built distributions.
It does not complete live deployment gates. The branch is not certified for
production use.

The Python SBOM scope is the clean wheel runtime environment, not CI tooling or
the Go verifier. The five standalone binaries are Windows x64, Linux x64,
Linux ARM64, macOS Intel x64 and macOS Apple Silicon ARM64. ARM64 binaries are
cross-compiled and format-checked, not executed by the current native CI jobs.

## Continuous security analysis

- CodeQL security-extended analysis runs for Python and Go on pull requests,
  pushes to `main`, and weekly scheduled scans. The Go analysis uses
  an explicit instrumented `go build ./...` from the nested `go-verifier/` module with Go 1.27.5.
- `pip-audit` 2.10.1 audits the installed third-party Python dependencies.
  It excludes the local project distribution itself and requires a clean audit
  before distribution packaging.
- `govulncheck` 1.11.0 scans reachable vulnerabilities in the Go verifier
  and its standard-library dependencies.
- Dependabot checks pip, Go modules and GitHub Actions weekly. Non-major
  updates are grouped to keep routine maintenance reviewable.

A clean scan means only that the configured tools reported no applicable
known findings at scan time. It is not an absence-of-vulnerabilities claim.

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
| Key, capture and artifact files | 64 KiB key-file cap, non-blocking regular-file-only signing/verification key reads, final-component no-follow checks where supported, file identity/size/mode/mtime checks across key reads, POSIX inode change-time comparison, and Windows handle-level FILE_BASIC_INFO.ChangeTime comparison, owner-only POSIX permissions, protected Windows owner/SYSTEM DACLs for private keys and capture journals, exclusive key/journal creation, platform-aware capture-journal file flush (macOS F_FULLFSYNC where supported) plus POSIX parent-directory fsync at creation, atomic owner-only evidence output, and regular-file snapshot checks for capture journals and artifacts. Capture journal writers enforce original file identity and expected size before and after each fsynced append. Failed initialization leaves an empty journal for operator review instead of deleting by pathname. The independent Go verifier also requires regular input files and checks identity/size/mtime across bounded reads. | Windows key, capture and artifact readers open the final path component with `FILE_FLAG_OPEN_REPARSE_POINT`, require `GetFileType` to report a disk file, then inspect the opened handle and reject reparse points and directories. Capture journal creation uses a protected owner/SYSTEM DACL, append handles validate this DACL before and after writes, and Windows journal verification uses a protected-file open plus a post-read DACL recheck. Devices and pipe handles are rejected before reads. The Go verifier uses equivalent handle-level final-component checks. Parent path components and directory ownership remain deployment trust assumptions. Native Windows CI validates TOKEN_OWNER ownership, protected DACLs, inherited/unprotected DACL rejection, owner-rights/SYSTEM-only grants and explicit Everyone-grant rejection. Production key custody still requires deployment review |
| Python package | Full pytest suite on Python 3.11, 3.12, 3.13, 3.14 and 3.15 on Ubuntu, plus Python 3.15 full suite on native Windows and macOS runners | Clean wheel install. Windows ACL behavior is checked using native Windows security APIs, not POSIX mode-bit assumptions. |
| Evidence package v0.1 | Python creation and verification, malformed input and tamper tests | Independent machine rehearsal still required |
| Go verifier | Go 1.27.5 compiler, go vet, tests and native CLI smoke test on Linux, Windows and macOS. Cross-platform release binaries are also built for Windows x64, Linux x64/ARM64 and macOS x64/ARM64. | Native ARM64 execution and deployment-specific compatibility rehearsal still required |
| Distribution | Source distribution, wheel, Twine metadata check, clean wheel installation, CycloneDX 1.6 SBOM for the installed Python distribution and SHA-256 checksums covering all release files | Main-branch and version-tag pushes generate GitHub Sigstore-backed SLSA provenance and SBOM attestations. Pull-request validation does not publish signed release attestations. |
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
