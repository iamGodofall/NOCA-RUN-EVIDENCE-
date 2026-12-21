# Independent Go verifier

The Go implementation in `go-verifier/` is a second implementation of the existing `noca-evidence/0.1` verification rules. It uses only the Go standard library.

## Verify an evidence package

From the repository root:

```bash
cd go-verifier
go test ./...
go vet ./...

go run ./cmd/noca-evidence-verify \
  --input ../noca-run-evidence.json \
  --public-key ../verify-key.pem \
  --expected-fingerprint YOUR_64_CHARACTER_LOWERCASE_SHA256_FINGERPRINT
```

The verifier returns JSON. Exit status is 0 for a valid package, 1 for invalid evidence, and 2 for missing required command-line arguments.

## What it independently checks

1. Strict UTF-8 JSON parsing, duplicate object-key rejection, invalid surrogate rejection while preserving literal backslash-u sequences, a 64 MiB input cap, and a cap of exactly 1,000 nested containers, with 1,001 rejected.
2. The exact v0.1 top-level and manifest field sets.
3. The domain-separated SHA-256 genesis hash and each ordered event-chain link.
4. The final chain digest and event count.
5. The Ed25519 signature over the canonical manifest bytes.
6. The SHA-256 fingerprint of the raw Ed25519 public key and, optionally, a separately supplied fingerprint pin.

The Go canonicalizer implements the project's current Python JSON profile: sorted object keys, compact separators, UTF-8 strings without ASCII escaping, finite IEEE-754 binary64 numbers rendered with Python-compatible shortest-round-trip formatting, and arbitrary-precision integer tokens. It is not RFC 8785/JCS.

## Cross-language validation

`cmd/noca-evidence-verify/testdata/python-signed-float-package.json` is a golden package generated and signed in Python using the documented v0.1 rules. Its matching public key is checked into the same test directory; no private key is included. The fixture covers Unicode, a large integer, nested structures, negative zero, fixed/scientific notation boundaries, and representative binary64 values.

The Go unit tests also pin Python-compatible float edge behavior around the smallest subnormal values and underflow-to-signed-zero (for example, `1e-324` becomes `0.0` and `-1e-324` becomes `-0.0`). They reject overflow and non-finite values. These boundary tests protect a subtle part of cross-language canonicalisation: a parser must match Python's binary64 result before formatting, not merely print a numerically similar decimal.

Development-time differential testing also generated a Python-signed package containing 5,000 random finite binary64 values. The Go verifier successfully validated the complete chain and Ed25519 signature for that package. The 5,000-value stress fixture was not added to the repository; the compact golden fixture is the reproducible checked-in test.

## Embedded host-capture validation

The independent verifier also validates collector-local host-capture chains embedded in the signed package. Python journal creation and Python/Go verification share the same RFC 3339 timestamp grammar, including timezone offsets bounded to 00:00 through 23:59, fractional seconds of arbitrary positive precision, and the RFC 3339 year-zero date form (validated in Python using equivalent Gregorian leap-year rules). The Go verifier applies an explicit grammar check before parsing because Go's standard RFC3339 parser accepts out-of-range offsets. Both runtimes also enforce digest/byte-count pairing, outcome rules, collector identity continuity, sequence order, genesis hash, previous-hash links, record hashes, final hash and bounded journal limits. Cross-language regression vectors cover long fractional seconds, invalid offsets, year-zero leap days and impossible calendar dates. Python journal-reader regressions also cover blank records, duplicate keys, invalid UTF-8, CRLF framing, incomplete final lines and malformed JSON.

Malformed observation envelopes count toward the declared observation and aggregate record totals in both implementations, but do not consume canonical journal-byte budgets unless a record object is present and canonicalizable. This keeps failure accounting aligned without treating malformed payload bytes as verified journal content.

Capture byte counts and elapsed-time nanoseconds are restricted to non-negative signed 64-bit integers in both runtimes. Python rejects values above 9,223,372,036,854,775,807 rather than accepting integers the Go verifier cannot represent. Streaming digest accumulation enforces the same ceiling before accepting another chunk.

Malformed embedded observations count toward the aggregate 25,000-record ceiling in both implementations, including observations whose payload is not an object. Valid observations are still checked against their zero-based sequence before the count advances. This prevents malformed records from bypassing the resource limit without shifting valid sequence validation.
Python now emits each aggregate record, aggregate byte, and per-journal byte limit diagnostic once, matching the Go verifier's bounded reporting and avoiding error-list growth proportional to every excess record or byte.
Python and Go also count every embedded journal header toward the same 32-group ceiling, including malformed header payloads, and report the excess-group limit once even when many excess headers are supplied.

## Assurance boundaries

A successful result proves that the package is internally consistent and that its manifest signature verifies under the supplied public key. It does not prove that the key belongs to a named person or organisation, that the source agent told the truth, that collection was complete, that a source database was authentic before capture, or that a timestamp is trusted.

The verifier currently supports only `noca-evidence/0.1`. A future evidence-format version must be implemented and tested explicitly; do not silently reinterpret v0.1 bytes under new canonicalisation rules.

## Packaged cross-platform binaries

The distribution validation artifact includes statically linked Go verifier builds
with CGO disabled:

| Platform | Artifact filename |
|---|---|
| Windows x64 | `noca-evidence-verify-windows-amd64.exe` |
| Linux x64 | `noca-evidence-verify-linux-amd64` |
| Linux ARM64 | `noca-evidence-verify-linux-arm64` |
| macOS Intel | `noca-evidence-verify-darwin-amd64` |
| macOS Apple Silicon | `noca-evidence-verify-darwin-arm64` |

Each binary is cross-compiled in CI and checked for embedded Go build metadata.
The Linux, Windows and macOS CI jobs also execute the locally built native
verifier against a checked-in Python-signed golden package. The smoke test
confirms that a correct independently supplied fingerprint is accepted, that
a wrong fingerprint is rejected with a failing exit status, and that a
modified package is rejected. This exercises the actual CLI process and JSON
result contract on all three operating systems, rather than only calling
internal Go functions.

The other cross-compiled architecture combinations are format/build checked,
not executed on every target architecture. ARM64 execution and platform-
specific filesystem/ACL behavior still require dedicated target hardware or
virtual-machine rehearsals.

On Windows PowerShell:

```powershell
.\noca-evidence-verify-windows-amd64.exe `
  --input .\task-evidence.json `
  --public-key .\verify-key.pem `
  --expected-fingerprint YOUR_64_CHARACTER_LOWERCASE_SHA256_FINGERPRINT
```

On Linux x64:

```bash
chmod +x ./noca-evidence-verify-linux-amd64
./noca-evidence-verify-linux-amd64 \
  --input ./task-evidence.json \
  --public-key ./verify-key.pem \
  --expected-fingerprint YOUR_64_CHARACTER_LOWERCASE_SHA256_FINGERPRINT
```

Use the matching binary for the target architecture. Verify the downloaded
artifact against its SHA-256 manifest before execution. Obtain the expected
public-key fingerprint through an independent authenticated channel.
