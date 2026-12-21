# Contributing

## Supported development toolchains

Use a supported Python release from 3.11 through 3.15. Python 3.10 reached
upstream end of life on 2026-10-01 and is not part of the supported runtime
range. The independent Go verifier is built and tested with Go 1.27.5.


Thank you for helping improve NOCA Run Evidence.

## Before changing code

Read the README, SPECIFICATION, THREAT_MODEL, and relevant adapter notes.
Keep the assurance boundary explicit. A valid evidence signature does not
prove event truth, source authenticity, collector identity, or trusted time.

## Compatibility rules

- Treat published evidence formats as immutable. Introduce a new format
  version for incompatible canonicalisation or schema changes.
- Preserve source records rather than silently dropping fields from upstream
  event objects.
- Keep adapter completeness claims scoped to the exact records read.
- Fail closed on unknown SQLite schema versions and malformed source data.
- Do not describe internal SQLite access as a stable upstream API.
- Keep the Python and Go verifiers independent. Shared test vectors are
  welcome, shared verification code is not.

## Tests

Install the development dependencies and run:

    python -m pip install -e ".[dev]"
    python -m compileall -q src tests
    pytest -q
    cd go-verifier
    go test ./...
    go vet ./...

Use synthetic fixtures. Do not add customer transcripts, access tokens,
private keys, screenshots, credentials, or other sensitive payloads.

## Pull requests

Describe the threat or correctness issue, the behavioral change, compatibility
impact, and test coverage. Include negative tests for malformed inputs and
tampering. Keep unrelated formatting or refactors out of security-sensitive
changes.

## Evidence claims

Documentation and release notes must distinguish:

- Integrity: bytes and records match the signed package.
- Provenance: declared source and collection method.
- Authenticity: independent trust in the source or collector identity.
- Completeness: coverage within a declared snapshot or export scope.
- Attestation: a trusted authority's assertion about an observed fact.

Do not use these terms interchangeably.
