# NOCA Run Evidence

[![Main CI](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/workflows/main-ci.yml/badge.svg?branch=main)](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/workflows/main-ci.yml)
[![CodeQL](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/iamGodofall/NOCA-RUN-EVIDENCE-/actions/workflows/codeql.yml)

**Independent, offline-verifiable evidence envelopes for NOCA computer-agent runs.**

NOCA Run Evidence packages exported agent events into a tamper-evident record using a SHA-256 hash chain and an Ed25519 signature. It includes adapters for NOCA's documented event CLI output and SQLite task store.

> **Project status:** experimental companion tooling, version 0.6.0. This is an independent community project—not an official NVIDIA product, integration, or endorsement. Synthetic fixtures and regression tests target the documented interfaces; live-installation compatibility has not yet been verified.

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
- Independent standard-library Go verifier for the v0.1 evidence format; no third-party Go modules.
- Import from operator-supplied `noca task events` JSON responses; multiple files can be combined when their source sequence numbers are strictly increasing (this is not a claim of upstream pagination support).
- Read-only SQLite import from NOCA native/Codex `tasks.sqlite3` and Lite `lite.sqlite3` databases.
- Preservation of NOCA's original event sequence numbers, kinds, and payloads.
- Explicitly scoped completeness claims for SQLite snapshots; CLI event imports do not claim authenticated completeness.
- Strict JSON validation, a 64 MiB input-file cap, and safer private-key file creation.
- Source-scope inspection that clearly distinguishes metadata display from cryptographic verification.
- Verification reports signed source metadata separately from source authenticity.
- Published canonical JSON and complete hash-chain vectors with exact preimages and SHA-256 digests.
- Signed artifact byte-digest observations and signed handoff rechecks that report unchanged, changed, missing, or unknown.
- Digest-only host capture journal for controller/model exchange observations, with its own hash chain and signed evidence export. StreamingBodyDigest supports chunk-by-chunk hashing without retaining request/response bodies.
- JSON Schema and documented threat model.

## Installation

Python 3.11 through 3.15 is supported. Python 3.10 reached end of life on 2026-10-01 and no longer receives security updates.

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
.venv/bin/python -m pip install ./noca_run_evidence-0.6.0-py3-none-any.whl
.venv/bin/noca-evidence --help
```

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .\noca_run_evidence-0.6.0-py3-none-any.whl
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

Version 0.6.0 adds a digest-only host capture journal. It records request and
response byte lengths and SHA-256 digests at a boundary controlled by the
collector, without retaining the raw payloads. The journal has its own
sequence and hash chain; it can then be packaged into the existing signed
evidence format:

```bash
noca-evidence create-capture \
  --input capture.jsonl \
  --run-id noca-task-123 \
  --output host-capture-evidence.json \
  --private-key signing-key.pem

noca-evidence verify \
  --input host-capture-evidence.json \
  --public-key verify-key.pem \
  --expected-fingerprint YOUR_TRUSTED_FINGERPRINT
```

This is a capture primitive, not yet a running reverse proxy. It does not
force controller/model traffic through the collector, capture human approval
decisions, or reconcile host observations with NOCA's task history. The
journal chain detects accidental or partial modification, but a person who
can rewrite the entire journal can recompute it. The signed package protects
the exported record after signing; neither mechanism establishes collector
identity or proves the truth of an observation. See
[HOST_CAPTURE_JOURNAL.md](docs/HOST_CAPTURE_JOURNAL.md) for the API and
assurance boundaries.

## NOCA adapters

### Import a task-event snapshot

Export the current task-event JSON response through NOCA's public `noca task events` command while the sandbox still exists, then pass the saved response to `create-noca`:

```bash
noca task events cua-1 --task-id example > events.json

noca-evidence create-noca \
  --input events.json \
  --output noca-run-evidence.json \
  --private-key signing-key.pem
```

The current NOCA CLI documentation says omitting `--limit` returns the whole task event log; `--limit N` returns only the most recent N events. There is no documented continuation cursor, so do not treat repeated bounded requests as pages. The adapter checks task identity and strictly increasing source sequence numbers. Gaps are allowed because NOCA event sequence numbers are global to the database and other tasks can occupy intervening values. Even an unbounded CLI response is not an authenticated export checkpoint, so this mode records `completeness_claimed=false`. Multiple input files are accepted for independently captured response records, not as an assertion that NOCA supports pagination.

### Experimental fallback: import directly from the SQLite task store

```bash
noca-evidence create-noca-db \
  --state-dir /path/to/NOCA/state \
  --task-id TASK_ID \
  --output noca-run-evidence.json \
  --private-key signing-key.pem
```

The adapter opens SQLite read-only, enables query-only mode, and reads task metadata and matching events within one read transaction. Its completeness statement is limited to all matching task rows visible in that database snapshot. It does not prove the database was authentic or unmodified before collection.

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
gh attestation verify dist/noca_run_evidence-0.6.0-py3-none-any.whl \
  --repo iamGodofall/NOCA-RUN-EVIDENCE- \
  --signer-workflow iamGodofall/NOCA-RUN-EVIDENCE-/.github/workflows/main-ci.yml
```

Verify the CycloneDX SBOM attestation for the same wheel:

```bash
gh attestation verify dist/noca_run_evidence-0.6.0-py3-none-any.whl \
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
- [External capture research and implementation direction](docs/EXTERNAL_CAPTURE_RESEARCH.md)
- [Host-side capture journal: API, CLI and assurance limits](docs/HOST_CAPTURE_JOURNAL.md)
- [Upstream research proposal](UPSTREAM_PROPOSAL.md)
- [JSON Schema](schemas/evidence-v0.1.schema.json)
- [Contribution guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Citation metadata](CITATION.cff)

## Relationship to NVIDIA NOCA

This repository is an independent companion project. It is not affiliated with, endorsed by, or maintained by NVIDIA. Consult the upstream [NOCA repository](https://github.com/NVIDIA/NOCA) and its current contribution policy before proposing any upstream changes.

## License

Apache-2.0. See [LICENSE](LICENSE).
