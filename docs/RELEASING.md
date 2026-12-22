# Release and Package Distribution

## Release outputs

A versioned GitHub release is built from a tag pointing to a commit reachable from `main`. The tag must match the version in `pyproject.toml`. The release workflow reuses the existing Main CI distribution build and signed attestations. It does not rebuild a separate copy of the files.

Each release contains:

- Python wheel and source distribution.
- Standalone Go verifier binaries for Windows amd64, Linux amd64, Linux arm64, macOS amd64 and macOS arm64.
- A matching `go-verifier/v0.6.1` module version tag pointing to the same source commit.
- CycloneDX 1.6 SBOM.
- SHA-256 checksum manifest.

The Python distribution identifies Themba Enock Mpehle as the project creator in its built package metadata.

## Release gate

The package version in `pyproject.toml` is authoritative. A release tag must match the package version exactly with a leading `v`. For the current release candidate, the matching tag is `v0.6.1`.

Before tagging, finalize the matching top-level `CHANGELOG.md` section by removing its `(unreleased)` marker. The tag workflow rejects a tag when the top changelog version does not match the package version or the matching section remains marked unreleased.

A push to `main` runs the complete Main CI validation pipeline. When every required quality, packaging and attestation job succeeds, the release job reads the package version from `pyproject.toml` and checks the top `CHANGELOG.md` section. An `(unreleased)` section is not eligible for publication. A matching finalized section makes the validated main commit eligible for an automatic version tag and GitHub prerelease.

The release job creates the root tag only after all distribution checks and attestations pass, then creates the Go submodule tag and publishes the GitHub prerelease in the same workflow run. This same-run publication is intentional because tags created with the repository's `GITHUB_TOKEN` do not start a second Actions run. The job therefore does not depend on a tag-push event to finish publication.

The pipeline then:

1. Downloads the already validated distribution artifact.
2. Verifies the SHA-256 manifest and complete asset inventory.
3. Verifies signed build provenance for every release asset.
4. Verifies CycloneDX SBOM attestations for the Python wheel and source archive.
5. Creates the matching root and Go module tags.
6. Creates a GitHub prerelease and attaches the validated assets.

A routine push with a version whose GitHub release already exists does not create or overwrite a release. If a matching version is still marked unreleased, publication is skipped. If a tag exists without its release and points to another commit, the workflow stops rather than moving the tag.

Every GitHub release stays marked as a prerelease while NOCA Run Evidence remains pre-1.0. Manual pushes of a matching version tag remain supported and pass through the same validation and asset-verification gates.

## Download and verify

Download a versioned release:

```bash
gh release download v0.6.1 \
  --repo iamGodofall/NOCA-RUN-EVIDENCE- \
  --dir release-v0.6.1
```

Verify every asset against the published checksum manifest:

```bash
cd release-v0.6.1
sha256sum --check SHA256SUMS
```

Verify SLSA provenance for the wheel:

```bash
gh attestation verify noca_run_evidence-0.6.1-py3-none-any.whl \
  --repo iamGodofall/NOCA-RUN-EVIDENCE- \
  --signer-workflow iamGodofall/NOCA-RUN-EVIDENCE-/.github/workflows/main-ci.yml
```

Verify the CycloneDX SBOM attestation for the same wheel:

```bash
gh attestation verify noca_run_evidence-0.6.1-py3-none-any.whl \
  --repo iamGodofall/NOCA-RUN-EVIDENCE- \
  --signer-workflow iamGodofall/NOCA-RUN-EVIDENCE-/.github/workflows/main-ci.yml \
  --predicate-type https://cyclonedx.org/bom
```

These checks verify file digests and workflow provenance attached to the artifacts. They do not prove the truth of events recorded by NOCA, the authenticity of an upstream source database, or the trustworthiness of a capture host.

## Install

Install the Python wheel from a downloaded release:

```bash
python -m venv .venv
.venv/bin/python -m pip install ./noca_run_evidence-0.6.1-py3-none-any.whl
.venv/bin/noca-evidence --help
```

On Windows PowerShell:

```powershell
python -m venv .venv
.\\.venv\\Scripts\\python.exe -m pip install .\\noca_run_evidence-0.6.1-py3-none-any.whl
.\\.venv\\Scripts\\noca-evidence.exe --help
```

The standalone Go verifier is a separate release asset. Choose the binary matching the operating system and CPU architecture, then run its `--help` command before verifying an evidence package.

The verifier is also published as a Go module. From a Go-enabled environment, install the command from the matching versioned module tag:

```bash
go install github.com/iamGodofall/NOCA-RUN-EVIDENCE-/go-verifier/cmd/noca-evidence-verify@v0.6.1
```

Because the module lives under `go-verifier/`, the release workflow creates the prefixed repository tag `go-verifier/v0.6.1` at the same commit as the root `v0.6.1` release. This follows Go's module version-tag rule for modules in repository subdirectories.

## Publish to TestPyPI and PyPI

Python index publishing is a separate, manual operation. The workflow downloads an existing GitHub prerelease, checks every SHA-256 digest, verifies signed provenance for all release assets, verifies the SBOM attestations for the Python distributions, and uploads only the wheel and source archive. It uses PyPI Trusted Publishing with GitHub OIDC. No long-lived PyPI API token is stored in GitHub.

Before publishing, configure a GitHub Actions environment and a Trusted Publisher on the chosen index.

For TestPyPI:

- GitHub environment: `testpypi`
- Trusted Publisher owner: `iamGodofall`
- Repository: `NOCA-RUN-EVIDENCE-`
- Workflow filename: `publish-python-index.yml`
- Environment name: `testpypi`
- Index: `https://test.pypi.org`

For production PyPI, configure a separate Trusted Publisher:

- GitHub environment: `pypi`
- Trusted Publisher owner: `iamGodofall`
- Repository: `NOCA-RUN-EVIDENCE-`
- Workflow filename: `publish-python-index.yml`
- Environment name: `pypi`
- Index: `https://pypi.org`

Confirm that the `noca-run-evidence` project name is available and controlled by the project on each index before the first upload. The repository and workflow changes do not reserve or claim a package name.

After the GitHub prerelease exists, open Actions and run `Publish Python package to an index` from the `main` branch. Supply the existing tag, such as `v0.6.1`, and select `testpypi`.

After the TestPyPI upload succeeds, dispatch the same tag again and select `pypi`. The production gate runs on a separate clean runner. Before installation, it downloads the TestPyPI wheel and source archive and compares both file digests against the verified GitHub release assets. The test then installs the byte-identical wheel, confirms the installed distribution version, runs `noca-evidence --help`, and passes `python -m pip check`. A missing, altered, or incorrectly versioned TestPyPI distribution blocks production publication. Configure the GitHub `pypi` environment with required reviewer approval before enabling production publishing.

The two destinations are separate indexes, so the same validated version is tested on TestPyPI before publication to PyPI. A single workflow dispatch selects only one destination. The workflow does not publish to either index automatically when a tag is pushed.

The GitHub Release remains the canonical source for the Go verifier binaries, SBOM and checksum manifest. Python package indexes receive only the wheel and source distribution.

## Versioning policy

The package version in `pyproject.toml`, the matching Git tag and the release assets must identify the same source revision. Update the package version and matching SBOM validation expectation together in a reviewed change before preparing the next release.

NOCA Run Evidence is experimental pre-1.0 software. A successful release pipeline demonstrates that the published artifacts passed the documented automated build and verification gates. It is not production certification, independent security review, live NOCA integration validation, or proof of complete and truthful event capture.
