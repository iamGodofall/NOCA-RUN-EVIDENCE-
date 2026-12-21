# Security Policy

## Project status

NOCA Run Evidence is experimental pre-1.0 software. Do not use the current
main-branch version as a production compliance, forensic, safety-critical,
or non-repudiation system. Cryptographic verification establishes package
integrity relative to a supplied key. It does not establish source
authenticity, collector identity, event truth, trusted time, or evidence
completeness beyond the collection scope declared by an adapter.

## Reporting a vulnerability

Do not publish exploit details, credentials, customer evidence, private keys,
or unredacted agent transcripts in a public issue.

Use GitHub's private vulnerability reporting flow when available. If private
reporting is unavailable, contact the maintainer privately through GitHub
before disclosing technical details publicly.

Reports are most useful when they include the affected version or commit, the
relevant command or API, a minimal reproduction using synthetic data, and the
security impact. Never send real customer payloads or signing keys.

## Security-sensitive areas

The project treats canonical JSON, hash-chain construction, signature
verification, private-key creation and storage, capture-journal parsing,
artifact hashing, SQLite adapters, imported JSON and the independent Go
verifier as security-sensitive.

A successful signature check is not a security review. Review
[THREAT_MODEL.md](THREAT_MODEL.md) before relying on generated evidence.

## Automated checks

Main-branch pushes and pull requests run the Python test matrix, native
Windows and macOS tests, Go vet and tests, distribution build checks,
Python dependency auditing and CodeQL analysis for Python and Go.

These checks cover known dependency advisories and statically detectable
code patterns. They do not replace threat modelling, manual review, fuzzing,
penetration testing, key-custody review or live NOCA deployment validation.
