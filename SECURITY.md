# Security Policy

## Project status

NOCA Run Evidence is pre-1.0 experimental software. No release is currently
recommended for production compliance, forensic, safety-critical, or
non-repudiation use. Cryptographic verification establishes package integrity
relative to a supplied key. It does not establish source authenticity, collector
identity, event truth, trusted time, or evidence completeness beyond the
collection scope declared by an adapter.

## Reporting a vulnerability

Please do not publish exploit details, credentials, customer evidence, private
keys, or unredacted agent transcripts in a public issue.

Use GitHub's private vulnerability reporting flow for this repository when
available. If private reporting is unavailable, contact the maintainer
privately through GitHub before disclosing technical details publicly.

Reports are most useful when they include the affected version or commit, the
relevant command or API, a minimal reproduction using synthetic data, and the
security impact. Never send real customer payloads or signing keys.

## Security-sensitive areas

The project treats the following areas as security-sensitive:

- Canonical JSON, hash-chain construction, and signature verification.
- Private-key creation, storage, loading, and fingerprint checks.
- Capture-journal framing, parsing, semantic validation, and export.
- Artifact hashing and handoff rechecks.
- SQLite adapters and imported untrusted JSON.
- The independent Go verifier and cross-language conformance fixtures.

A successful signature check is not a security review. Review the threat model
before relying on generated evidence.

## Automated security checks

Pull requests and main-branch updates run CodeQL analysis for Python and Go.
The quality workflow audits the installed Python environment against the
Python Packaging Advisory Database using pinned pip-audit 2.10.1, and scans
reachable Go vulnerabilities using govulncheck 1.11.0. Distribution packaging
is gated on a clean Python dependency audit. Dependabot checks Python,
Go-module and GitHub Actions dependencies weekly.

These checks cover known advisories and statically detectable code patterns.
They do not replace threat modelling, manual review, fuzzing, penetration
testing, key-custody review or live NOCA deployment validation.

## Windows private-file controls

Signing keys and gateway credential files use protected Windows DACLs. The
file owner is checked against the process token's TOKEN_OWNER default owner
SID. Allow ACEs are limited to the owner-rights SID and LocalSystem. Inherited,
inheritable and unsupported access entries are rejected. Private key files
are created with the protected security descriptor before key bytes are
written, and readers open files without following reparse points.

These controls reduce accidental access by other local principals. They do
not protect against SYSTEM, administrators, malicious code running as the
same user, or a compromised process. Independent key custody remains a
separate release and deployment requirement.
