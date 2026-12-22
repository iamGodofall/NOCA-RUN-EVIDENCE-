# Release and Package Distribution

## Release outputs

A versioned GitHub release is built from a version tag on `main`. The release workflow reuses the existing Main CI distribution build and its signed attestations. It does not rebuild a separate, unverified copy of the files.

Each release contains:

- Python wheel and source distribution.
- Standalone Go verifier binaries for Windows amd64, Linux amd64, Linux arm64, macOS amd64 and macOS arm64.
- CycloneDX 1.6 SBOM.
- SHA-256 checksum manifest.

The Python distribution identifies Themba Enock Mpehle as the project creator in its built package metadata.

## Release gate

The package version in `pyproject.toml` is authoritative. A release tag must match it exactly with a leading `v`. For the current package version, the matching tag is `v0.6.0`.

A tag push through `main-ci.yml` runs the existing validation pipeline. Release publication waits for the package build and attestation jobs to pass. The pipeline then:

1. Checks that the tag matches the package version.
2. Downloads the already validated distribution artifact.
3. Verifies the SHA-256 manifest.
4. Verifies signed build provenance for every release asset.
5. Verifies CycloneDX SBOM attestations for the Python wheel and source archive.
6. Creates a GitHub prerelease and attaches the validated assets.

Every GitHub release stays marked as a prerelease while NOCA Run Evidence remains pre-1.0. The release workflow requires an existing pushed tag and does not create a tag from the latest default-branch commit.

Do not tag a branch, pull request head, or unvalidated commit. Tag only a reviewed commit on `main` after its required validation has passed.

## Download and verify

Download a versioned release:

```bash
gh release download v0.6.0 \
  --repo iamGodofall/NOCA-RUN-EVIDENCE- \
  --dir release-v0.6.0
```

Verify every asset against the published checksum manifest:

```bash
cd release-v0.6.0
sha256sum --check SHA256SUMS
```

Verify SLSA provenance for the wheel:

```bash
gh attestation verify noca_run_evidence-0.6.0-py3-none-any.whl \
  --repo iamGodofall/NOCA-RUN-EVIDENCE- \
  --signer-workflow iamGodofall/NOCA-RUN-EVIDENCE-/.github/workflows/main-ci.yml
```

Verify the SBOM attestation for the same wheel:

```bash
gh attestation verify noca_run_evidence-0.6.0-py3-none-any.whl \
  --repo iamGodofall/NOCA-RUN-EVIDENCE- \
  --signer-workflow iamGodofall/NOCA-RUN-EVIDENCE-/.github/workflows/main-ci.yml \
  --predicate-type https://cyclonedx.org/bom
```

These checks verify file digests and the workflow provenance attached to the artifacts. They do not prove the truth of events recorded by NOCA, the authenticity of an upstream source database, or the trustworthiness of a capture host.

## Install

Install the Python wheel from a downloaded release:

```bash
python -m venv .venv
.venv/bin/python -m pip install ./noca_run_evidence-0.6.0-py3-none-any.whl
.venv/bin/noca-evidence --help
```

On Windows PowerShell:

```powershell
python -m venv .venv
.\\.venv\\Scripts\\python.exe -m pip install .\\noca_run_evidence-0.6.0-py3-none-any.whl
.\\.venv\\Scripts\\noca-evidence.exe --help
```

The standalone Go verifier is available as a separate release asset. Choose the binary matching the operating system and CPU architecture, then run its `--help` command before verifying an evidence package.

## PyPI and TestPyPI

PyPI publishing is disabled by default. The workflow uses PyPI Trusted Publishing with GitHub OIDC and does not require a long-lived PyPI API token.

Before enabling a registry job:

1. Confirm that the `noca-run-evidence` project name is available and under the project's control on the target index.
2. Configure a Trusted Publisher on that index with owner `iamGodofall`, repository `NOCA-RUN-EVIDENCE-`, workflow filename `main-ci.yml`, and the matching GitHub environment.
3. Create the GitHub environment named `testpypi` or `pypi`, matching the publisher configuration.
4. Set the repository Actions variable `NOCA_TESTPYPI_PUBLISH` to `true` for a TestPyPI publication, or `NOCA_PYPI_PUBLISH` to `true` for production PyPI publication.

TestPyPI publishing takes precedence when both variables are enabled. Disable the TestPyPI variable after the test publication. Do not enable production PyPI publishing before confirming the project name and completing the TestPyPI check.

Both jobs run only for a matching version tag and only after package validation, provenance verification and GitHub release publication have succeeded. The Python registry upload contains only the wheel and source distribution. Go binaries, SBOM and checksum files remain available on the GitHub Release.

## Versioning policy

The package version in `pyproject.toml`, the matching Git tag and the release assets must identify the same source revision. Update the package version and matching SBOM validation expectation together in a reviewed change before preparing the next release.

NOCA Run Evidence is experimental pre-1.0 software. A successful release pipeline demonstrates that the published artifacts passed the documented automated build and verification gates. It is not production certification, independent security review, live NOCA integration validation, or proof of complete and truthful event capture.
