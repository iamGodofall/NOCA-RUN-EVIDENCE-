# NOCA Run Evidence

[![Main CI](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/workflows/main-ci.yml/badge.svg?branch=main)](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/workflows/main-ci.yml)
[![CodeQL](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/workflows/codeql.yml)

## About

**Independent, offline-first evidence and provenance infrastructure for computer-use agents.**

Created by Themba Enock Mpehle.

NOCA Run Evidence correlates imported NOCA task and session records with independently captured host-side HTTP observations, approval records available from supported source stores, and artifact byte-digest checks. It produces portable, signed evidence packages for offline Python and Go verification, alongside semantic reconciliation across the evidence sources.

> **Project status:** experimental pre-1.0 independent companion project. The public main branch includes the evidence package, Native/Codex and Lite adapters, host-side capture journal, bounded HTTP capture gateway, semantic reconciliation, and independent Python and Go verification. Package version 0.6.1 is published as a GitHub prerelease. TestPyPI validation and production PyPI publication are separate gated steps. Automated validation covers Python 3.11–3.15, native Windows/macOS, Go verification, CodeQL, dependency audits and distribution packaging. Live NOCA Native, Codex and Lite rehearsals, real router/controller traffic capture, authenticated approval capture, OpenShell/firewall bypass tests, separate-host verification and independent security review remain open. The gateway buffers bounded responses until capture and journal commit complete. SSE framing is preserved, but time-to-first-token is not. Do not use the current gateway path for latency-sensitive streaming calls. This is not an official NVIDIA product, integration or endorsement.

## Why this exists

Agent activity logs are useful for debugging, but a log file alone does not make its contents tamper-evident. This project creates a portable evidence package that allows another party to verify:

- the integrity and ordering of the events included in the package;
- whether the package manifest was signed by the private key corresponding to a supplied Ed25519 public key;
- the declared collection scope and provenance metadata.

It does **not** prove that an event truly occurred, that screenshots or observations were truthful, that the source database was never altered before collection, or that the signing key was trustworthy. Cryptographic verification is not a substitute for trusted capture, identity, or operational controls.

## Features

- SHA-256 hash chain over ordered event records.
- Ed25519 signature over the evidence manifest.
- Offline verification; no hosted service required.
- Independent standard-library Go verifier for the v0.1 evidence format; no third-party Go modules. It also independently validates the embedded host-capture hash chain and event semantics.
- Import from operator-supplied `noca task events` JSON responses; multiple files can be combined when their source sequence numbers are strictly increasing (this is not a claim of upstream pagination support).
- Read-only SQLite import from NOCA Native/Codex `tasks.sqlite3` and Lite `lite.sqlite3` databases, with separate one-command package builders for each source mode.
- Native/Codex task snapshots covering task metadata, every step revision, request records, approval payloads and decisions, and ordered task events.
- Preservation of NOCA's original event sequence numbers, kinds, payloads, and complete CLI event objects.
- Explicitly scoped completeness claims for SQLite snapshots; CLI event imports do not claim authenticated completeness.
- Strict JSON validation, a 64 MiB standalone input cap, 1,000-level nesting limit, 24 MiB aggregate source-export cap, 25,000 source-row cap including the selected task/session record, 32-page CLI import cap, 16 MiB per-journal cap, 24 MiB combined journal cap, 25,000 aggregate capture records, 32 collectors and 55,000 outer evidence events.
- Signing and verification key reads enforce a 64 KiB cap, non-blocking regular-file-only access, final-component no-follow checks where supported, and file identity/size/metadata consistency checks across each read. Private keys additionally require owner-only POSIX permissions or protected Windows DACLs. Windows key creation applies an owner/SYSTEM-only DACL before key bytes are written. Windows private-file readers reject reparse points, inherited or inheritable ACEs, and grants beyond the owner-rights SID and LocalSystem. Evidence output is written atomically with owner-only permissions where supported.
- Source-scope inspection that clearly distinguishes metadata display from cryptographic verification.
- Verification reports signed source metadata separately from source authenticity.
- Published canonical JSON and complete hash-chain vectors with exact preimages and SHA-256 digests.
- Signed artifact byte-digest observations and signed handoff rechecks that report unchanged, changed, missing, or unknown.
- Digest-only host capture journal and bounded HTTP capture gateway for model/controller exchanges. Capture writers bind appends to the original regular-file identity and expected size, rejecting path replacement, symlinks and out-of-band size changes. Journal creation flushes the empty file, requests macOS F_FULLFSYNC where supported, and on POSIX also fsyncs the parent directory before startup returns. On Windows, journals are created with a protected owner/SYSTEM DACL and every append reopens and revalidates the DACL through the file handle. POSIX journals use owner-only permissions. Failed startup leaves an empty journal file for operator review rather than deleting a pathname that might have been replaced. Protected credential files support per-request token rotation. Inbound API-key, cookie, access/session-token and forwarded-identity headers are stripped by default. Multiple host journals retain separate collector chains inside one signed run package. Python and the independent Go verifier revalidate every nested chain after signing. Incomplete upstream responses are explicitly marked and are never reported as fully captured.
- Semantic reconciliation across Native/Codex records, Lite sessions, host capture groups and artifact handoff checks, with explicit `corroborated`, `inconsistent`, `incomplete` and `unknown` outcomes.
- Versioned JSON Schemas for host-capture records and reconciliation reports, validated against actual generated objects in CI.
- Documented threat model, compatibility matrix, gateway capacity limits and independent review checklist.
- Continuous CodeQL security-extended analysis for Python and Go, pip-audit and govulncheck vulnerability checks, and weekly Dependabot updates for Python, Go and GitHub Actions dependencies.

## Independent Go verification

The Go verifier uses only the standard library. It verifies the signed v0.1
evidence manifest, ordered outer hash chain, trusted public-key fingerprint,
and any embedded `noca-host-capture/0.1` journal. The embedded journal check
recomputes the collector-local hash chain and validates record ordering,
digest/size pairs, timestamps, and outcome invariants independently of the
Python implementation.

```bash
cd go-verifier
go test ./...
go vet ./...
go build -o noca-evidence-verify ./cmd/noca-evidence-verify

./noca-evidence-verify \
  --input ../host-capture-evidence.json \
  --public-key ../verify-key.pem \
  --expected-fingerprint YOUR_TRUSTED_FINGERPRINT
```

A successful nested-journal check establishes internal consistency of the
records. It does not establish collector identity, collector-host integrity,
network-path coverage, or source authenticity.

## Installation

Python 3.11 through 3.15 is supported. Python 3.10 reached end of life on 2026-10-01 and no longer receives security updates.

### Versioned releases

[GitHub Releases](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/releases) is the persistent download channel for versioned NOCA distributions. The release pipeline accepts only tags matching `pyproject.toml` and pointing to commits reachable from `main`. Publication waits for the validated build and artifact attestations. Each release contains the Python wheel, source archive, standalone Go verifier binaries, CycloneDX SBOM and SHA-256 checksums. A matching Go submodule version tag supports version-pinned `go install`. Production PyPI publishing is gated on a clean TestPyPI install and CLI smoke test.

Download the current [v0.6.1 GitHub prerelease](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/releases/tag/v0.6.1). The Python wheel and source archive are attached alongside the standalone Go verifier binaries, SBOM, checksums and signed attestations. TestPyPI and production PyPI publication are separate gated steps. See [Release and Package Distribution](docs/RELEASING.md) for download verification and package-index publishing.

### Install the prebuilt distribution

Download the `noca-run-evidence-main-distribution` artifact from a successful [Main CI run](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/workflows/main-ci.yml), then extract the ZIP archive.

Verify every packaged file with this cross-platform Python check:

```bash
python - <<'PY'
from hashlib import sha256
from pathlib import Path

for row in Path("SHA256SUMS").read_text(encoding="utf-8").splitlines():
    expected, name = row.split(maxsplit=1)
    name = name.lstrip("*")
    actual = sha256(Path(name).read_bytes()).hexdigest()
    if actual != expected:
        raise SystemExit(f"SHA-256 mismatch: {name}")
print("All distribution checksums verified.")
PY
```

Create a virtual environment and install the wheel.

Linux and macOS:

```bash
python -m venv .venv
.venv/bin/python -m pip install ./noca_run_evidence-0.6.1-py3-none-any.whl
.venv/bin/noca-evidence --help
```

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .\noca_run_evidence-0.6.1-py3-none-any.whl
.\.venv\Scripts\noca-evidence.exe --help
```

The distribution includes a CycloneDX SBOM, SHA-256 manifest and standalone Go verifier binaries. Main-branch builds publish signed SLSA provenance and SBOM attestations. See [Verify build provenance and SBOM attestations](#verify-build-provenance-and-sbom-attestations).

### Development install

For source changes, tests and documentation work:

Linux and macOS:

```bash
python -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
```

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Quick start

Generate a signing keypair:

```bash
noca-evidence keygen --private-key signing-key.pem --public-key verify-key.pem
```

Create and verify a generic evidence package:

```bash
noca-evidence create \
  --input examples/sample-run.json \
  --output run-evidence.json \
  --private-key signing-key.pem

noca-evidence verify \
  --input run-evidence.json \
  --public-key verify-key.pem

noca-evidence inspect --input run-evidence.json  # summary only; does not verify integrity
```

**Protect the private key.** Keep it outside the agent runtime and out of exported evidence. The tool creates a local key file; it is not an HSM, KMS, or production key-management system.

## Artifact integrity at handoff

After creating a NOCA evidence package, attach the deliverable's byte digest to that same signed run:

```bash
noca-evidence artifact-capture --input noca-run-evidence.json --public-key verify-key.pem \
  --path ./final-report.pdf --artifact-id report-1 \
  --output before.json --private-key signing-key.pem
```

Recheck the same bytes at handoff and append the result to the signed chain:

```bash
noca-evidence artifact-handoff-check --input before.json --path ./final-report.pdf \
  --artifact-id report-1 --public-key verify-key.pem --private-key signing-key.pem \
  --output handoff-evidence.json
noca-evidence verify --input handoff-evidence.json --public-key verify-key.pem
```

The capture command verifies the existing package and requires the same signing key before extending its chain. The handoff event reports `unchanged`, `changed`, `missing`, or `unknown`. It compares file bytes, not parsed document meaning. The path is not embedded; only the basename, caller-supplied artifact ID, digest, size, and read-consistency indicator are recorded. The local file read checks file identity, size, and modification time before and after hashing, but cannot provide an atomic filesystem snapshot or prove that the bytes were the ones an agent actually observed. The signing key must be protected and controlled separately from the agent.

## Host-side digest capture

The host capture subsystem records HTTP request and response digests, byte
counts, route identity, outcome and timing metadata without retaining raw
payloads. The bounded HTTP gateway is available through the CLI:

~~~bash
noca-evidence proxy \
  --config examples/capture-proxy-model.json \
  --journal model-router.jsonl \
  --collector-id model-router-host
~~~

The gateway supports explicit route allowlists, verified upstream TLS,
separate inbound and upstream bearer credentials, protected credential files,
bounded request and response sizes, aggregate memory budgets, active
worker connections and in-flight upstream requests, and a fsynced journal
commit before releasing a complete response. In-flight slots remain reserved
until buffered responses are delivered or discarded. Inbound Authorization is
not forwarded by default, and common API-key, cookie, access-token,
session-token and forwarded-identity headers are stripped. Only selected
standard response headers and X-Request-ID/X-RateLimit headers pass through.
Arbitrary X- headers and Set-Cookie are stripped. The gateway does not retry
state-changing calls. A loopback-only health endpoint reports rejected
connection counts and a bounded, redacted diagnostic history.
Responses exceeding the capture limit or interrupted upstream responses are
recorded as response_incomplete. They are not delivered as complete
responses. Streaming responses are buffered until capture completes, so
time-to-first-token is not preserved. Do not use this gateway for
latency-sensitive streaming tasks yet.

For NOCA, run one gateway beside the host Model Router and another beside the
target VM controllers. Each host has its own collector ID and hash chain.
The evidence package retains these as separate groups rather than inferring
global order from unsynchronised host clocks.

Create one signed package from the Native/Codex task database plus the model
and controller capture journals:

~~~bash
noca-evidence create-noca-evidence \
  --state-dir /path/to/noca/state \
  --task-id YOUR_NOCA_TASK_ID \
  --capture-journal model-router.jsonl target-vm.jsonl \
  --output task-evidence.json \
  --private-key signing-key.pem
~~~

Verify the result locally and with the independent Go verifier. The Python
and Go verifiers validate each embedded collector chain after packaging.
The task database snapshot includes task metadata, step revisions, request
records and persisted approval decisions. The complete export is sensitive
operational data and must be protected accordingly.

The gateway and multi-source packaging are covered by deterministic mock
service tests. A live NOCA installation, target VM, TLS deployment, OpenShell
network policy and no-bypass rehearsal are still required before production
claims. The gateway does not itself enforce the host firewall or prove
exclusive network-path coverage. See
[NOCA_PROXY_INTEGRATION.md](docs/NOCA_PROXY_INTEGRATION.md) and
[HOST_CAPTURE_JOURNAL.md](docs/HOST_CAPTURE_JOURNAL.md) for deployment details,
trade-offs and assurance limits.

## Full evidence assembly and reconciliation

Native/Codex task snapshots and host journals are combined with one command:

~~~bash
noca-evidence create-noca-evidence \
  --state-dir /path/to/noca/state \
  --task-id YOUR_NOCA_TASK_ID \
  --capture-journal model-router.jsonl target-vm.jsonl \
  --output task-evidence.json \
  --private-key signing-key.pem
~~~

Lite sessions use their separate Lite store and a parallel command:

~~~bash
noca-evidence create-noca-lite-evidence \
  --state-dir /path/to/noca/state \
  --session-id YOUR_NOCA_LITE_SESSION_ID \
  --capture-journal model-router.jsonl target-vm.jsonl \
  --output lite-session-evidence.json \
  --private-key signing-key.pem
~~~

Reconcile a signed package after verifying its signature and independently
trusted public-key fingerprint:

~~~bash
noca-evidence reconcile \
  --input task-evidence.json \
  --public-key evidence-public-key.pem \
  --expected-fingerprint TRUSTED_PUBLIC_KEY_SHA256 \
  --output reconciliation.json
~~~

Exit codes are machine-readable: 0 correlated, 2 signature/chain failure,
3 semantic inconsistency, 4 incomplete host response, 5 unknown linkage.
“Correlated” means an explicit shared identifier agrees. It is not proof of
causality, source authenticity or complete network-path coverage.

The reconciler cross-checks request lifecycle events, approval decisions,
step revisions, reserved model-request accounting, multiple host collector
chains and artifact observation-to-handoff digests. Lite mode is checked
against its own session/request schema and explicitly reports missing
response bodies. See
[RECONCILIATION.md](docs/RECONCILIATION.md) for precise status meanings,
checks and assurance limits.

## NOCA adapters

### Import a task-event snapshot

Export the task-event JSON response through NOCA's `noca task events` command while the sandbox still exists, then pass the saved response to `create-noca`:

```bash
noca task events cua-1 --task-id example > events.json

noca-evidence create-noca \
  --input events.json \
  --output noca-run-evidence.json \
  --private-key signing-key.pem
```

The current Native implementation emits a flat JSON object with top-level `task_id` and `events`. Some older or alternate builds use the wrapped `command`, `ok`, and `data.events` response. The adapter accepts both shapes and preserves the full source event, including `type` and `workflow_context` when present. Omitting `--limit` returns the whole task event log, while `--limit N` returns only the most recent N events. The current Native implementation paginates internally, but the external response is still a point-in-time export without an authenticated checkpoint. The adapter checks task identity and strictly increasing source sequence numbers. Gaps are allowed because NOCA event sequence numbers are global to the database and other tasks can occupy intervening values. Even an unbounded CLI response records `completeness_claimed=false`. Multiple input files are accepted as separately captured responses, not as proof of pagination completeness.

### Experimental fallback: import directly from the SQLite task store

```bash
noca-evidence create-noca-db \
  --state-dir /path/to/NOCA/state \
  --task-id TASK_ID \
  --output noca-run-evidence.json \
  --private-key signing-key.pem
```

The adapter opens SQLite read-only, enables query-only mode, and reads the task row, every step revision, every request (including approval payloads and responses), and matching events within one read transaction. The exported package includes task query/plan/final fields and step/request content, so treat the evidence package as sensitive. Its completeness statement is limited to matching rows visible in that database snapshot. It does not prove the database was authentic or unmodified before collection.

See [NOCA_INTEGRATION.md](NOCA_INTEGRATION.md) for details and limitations. The current upstream task-event export and its compatibility gaps are tracked in [docs/NOCA_WATCH.md](docs/NOCA_WATCH.md).

### Import a NOCA Lite session

Lite request history is stored separately from autonomous task history. Export one session from the Lite state directory:

```bash
noca-evidence create-noca-lite --state-dir ./copied-agent-state --session-id SESSION_ID --output lite-session-evidence.json --private-key signing-key.pem
```

This adapter reads the versioned `lite.sqlite3` schema in a read-only transaction and includes session metadata plus request rows. NOCA redacts request bodies by key name and truncates the stored text at 4,000 characters; a truncated body may no longer be valid JSON. Its documentation warns that configured secret values are not scrubbed from free-form request fields, so do not put secrets in terminal commands or other free-form fields. Response bodies are not persisted in this database and cannot be reconstructed. Screenshot/artifact references are recorded as references, not copied or independently hashed. Completeness is scoped to the selected session's rows visible in one database snapshot, and source authenticity remains unestablished.

## Verification model

A verifier needs the evidence package and a trusted public key:

```bash
noca-evidence verify --input noca-run-evidence.json --public-key verify-key.pem

# Display the fingerprint, then distribute/compare it through a trusted channel
noca-evidence fingerprint --public-key verify-key.pem

# Stronger: pin the key to that independently trusted fingerprint
noca-evidence verify --input noca-run-evidence.json --public-key verify-key.pem \
  --expected-fingerprint YOUR_64_CHARACTER_LOWERCASE_SHA256_FINGERPRINT
```

A successful result establishes cryptographic integrity relative to the supplied key and the package's defined canonicalisation rules. The `fingerprint` command displays the SHA-256 fingerprint of a public key. Distribute or compare that value through a trusted channel. The optional `--expected-fingerprint` check requires the loaded key to match that independently trusted value (for example, an organisation's published key directory). The fingerprint embedded in the package is not an independent trust anchor. Key ownership, identity binding, revocation, trusted timestamps, and trusted capture remain separate system responsibilities.

## Independent Go verifier

The repository includes a second verifier implementation in Go. It independently parses the evidence package, reconstructs the project-defined canonical JSON bytes, recomputes every SHA-256 chain link, verifies the Ed25519 manifest signature, and checks the supplied public-key fingerprint. It uses only the Go standard library and does not call the Python package.

Run its tests:

```bash
cd go-verifier
go test ./...
go vet ./...
```

Verify a package with the Go implementation:

```bash
go run ./cmd/noca-evidence-verify \
  --input ../noca-run-evidence.json \
  --public-key ../verify-key.pem \
  --expected-fingerprint YOUR_64_CHARACTER_LOWERCASE_SHA256_FINGERPRINT
```

The checked-in golden fixture was generated and signed in Python using the documented v0.1 rules, then verified by Go tests. It covers Unicode, large integers, nested JSON, and Python float formatting boundaries. Additional cross-checking during development verified a Python-signed package containing 5,000 finite binary64 values. The Go verifier currently targets evidence format `noca-evidence/0.1`; it does not establish source authenticity, trusted capture, key identity, or timestamp provenance.

## Security and limitations

Read [THREAT_MODEL.md](THREAT_MODEL.md) before relying on this for security-sensitive workflows.

Current limitations include:

- no live NOCA installation validation yet;
- no trusted capture agent or hardware-backed signing;
- no trusted timestamp or external transparency log;
- no key rotation/revocation protocol; fingerprint pinning is a manual trust check, not lifecycle management;
- no proof that the source agent's events are truthful;
- no claim that this is an official NVIDIA-supported integration;
- the current canonicalisation profile is project-defined and is not RFC 8785/JCS; the Go verifier independently implements this profile for format v0.1.

Do not treat this experimental tool as a production compliance, forensic, or non-repudiation system without independent review and stronger trust infrastructure.

## Verify build provenance and SBOM attestations

Successful pushes to `main` and version-tag builds publish signed GitHub artifact attestations. Build provenance covers the wheel, source archive, checksum manifest, CycloneDX SBOM and standalone verifier binaries. The CycloneDX SBOM attestation describes the Python wheel and source archive. Pull-request runs do not produce release attestations.

After downloading the distribution artifact and extracting it, verify the wheel's SLSA provenance:

```bash
gh attestation verify dist/noca_run_evidence-0.6.1-py3-none-any.whl \
  --repo iamGodofall/NOCA-RUN-EVIDENCE- \
  --signer-workflow iamGodofall/NOCA-RUN-EVIDENCE-/.github/workflows/main-ci.yml
```

Verify the CycloneDX SBOM attestation for the same wheel:

```bash
gh attestation verify dist/noca_run_evidence-0.6.1-py3-none-any.whl \
  --repo iamGodofall/NOCA-RUN-EVIDENCE- \
  --signer-workflow iamGodofall/NOCA-RUN-EVIDENCE-/.github/workflows/main-ci.yml \
  --predicate-type https://cyclonedx.org/bom
```

These commands require the GitHub CLI and an online connection to GitHub. See the [GitHub CLI attestation verification manual](https://cli.github.com/manual/gh_attestation_verify). Build attestations establish the published workflow identity and artifact provenance. They do not prove the truth or authenticity of NOCA events contained in a signed evidence package.

## Development and tests

```bash
python -m pip install -e '.[dev]'
pytest -q
python -m compileall -q src tests
```

The test suite covers cryptographic tampering, malformed inputs, CLI workflows, and synthetic NOCA adapter fixtures. Run the commands above to verify the current checkout; do not treat synthetic fixtures as live-system validation. Adapter tests use synthetic fixtures matching the documented NOCA CLI and SQLite shapes; they are not live-system integration tests.

## See the value in five minutes

After installing the project, run the end-to-end tamper-detection demonstration:

```bash
bash examples/demo.sh
```

It creates a temporary keypair, signs the synthetic NOCA event fixture, verifies the package with an independently pinned fingerprint, modifies an event, and confirms verification rejects the changed package. Temporary files and keys are removed when the script exits. This demonstrates integrity checking after export—not event truth or trusted collection.

See [WHY_EVIDENCE.md](docs/WHY_EVIDENCE.md) for practical use cases and assurance boundaries, [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the trust-boundary diagram, and [REVIEW_CHECKLIST.md](docs/REVIEW_CHECKLIST.md) for a reviewer workflow.

## Project documents

- [Changelog](CHANGELOG.md)
- [Specification](SPECIFICATION.md)
- [Independent Go verifier](docs/GO_VERIFIER.md)
- [Threat model](THREAT_MODEL.md)
- [NOCA integration notes](NOCA_INTEGRATION.md)
- [NOCA upstream watch](docs/NOCA_WATCH.md)
- [External capture research and implementation status](docs/EXTERNAL_CAPTURE_RESEARCH.md)
- [Controlled live NOCA rehearsal runbook](docs/LIVE_REHEARSAL_RUNBOOK.md)
- [NOCA Model Router and controller gateway integration](docs/NOCA_PROXY_INTEGRATION.md)
- [Host-side capture journal: API, CLI and assurance limits](docs/HOST_CAPTURE_JOURNAL.md)
- [Semantic evidence reconciliation](docs/RECONCILIATION.md)
- [NOCA compatibility and release validation matrix](docs/COMPATIBILITY.md)
- [Release and package distribution](docs/RELEASING.md)
- [Upstream research proposal](UPSTREAM_PROPOSAL.md)
- [JSON Schema](schemas/evidence-v0.1.schema.json)
- [Contribution guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Citation metadata](CITATION.cff)

## Relationship to NVIDIA NOCA

This repository is an independent companion project. It is not affiliated with, endorsed by, or maintained by NVIDIA. Consult the upstream [NOCA repository](https://github.com/NVIDIA/NOCA) and its current contribution policy before proposing any upstream changes.

## License

Apache-2.0. See [LICENSE](LICENSE).
