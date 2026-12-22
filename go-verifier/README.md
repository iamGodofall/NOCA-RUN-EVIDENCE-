# Independent Go verifier

The verifier is a standard-library-only implementation of
`noca-evidence/0.1`. It does not import or call the Python package.

## Build and test

Requires Go 1.27 or newer. CI currently builds and tests with Go 1.27.5.

```bash
go test ./...
go vet ./...
go build -o noca-evidence-verify ./cmd/noca-evidence-verify
```

## Verify a package

```bash
./noca-evidence-verify \
  --input evidence.json \
  --public-key public.pem \
  --expected-fingerprint TRUSTED_PUBLIC_KEY_SHA256
```

The expected fingerprint is optional but recommended when a trusted key has
been distributed independently of the evidence package.

## Checks performed

- Strict JSON input, duplicate-key rejection, UTF-8 validation and nesting cap.
- Exact v0.1 package and manifest field sets.
- Event sequence, previous hashes, event hashes and final hash.
- Ed25519 manifest signature and public-key fingerprint.
- Optional independently pinned public-key fingerprint.
- Embedded `noca-host-capture/0.1` journal header, collector-local sequence,
  genesis, previous hashes, record hashes and final hash.
- Embedded capture-event schema, digest/size pairing, timestamps, and
  response/transport-error/not-attempted semantic invariants.

The host-capture checks establish internal consistency only. They do not prove
collector identity, host integrity, network-path coverage, event truth, trusted
time, or source authenticity. The signature proves integrity relative to the
supplied public key, not the identity of the key owner.

A Python-generated capture record fixture is included under `testdata` to
check cross-language compatibility.


## Input file boundary

The verifier accepts evidence and public-key inputs only as regular files.
On Linux and macOS, it opens the final path component with no-follow and
non-blocking flags. On Windows, it opens the final component with
`FILE_FLAG_OPEN_REPARSE_POINT` and rejects reparse points. Directories,
FIFOs and other non-regular inputs are rejected before their contents are
read. The verifier also checks file identity, size and modification time
across the read to detect replacement or mutation.

These controls cover the final path component. Parent directories remain an
operator trust assumption and should be protected from untrusted modification.

## Native CLI smoke test

After building the executable from the repository root, run the shared
cross-platform smoke test:

```bash
python scripts/verify_cli_smoke.py --binary go-verifier/noca-evidence-verify
```

The test accepts a Python-signed golden package, then verifies rejection of
an incorrect trusted-key fingerprint and a package modified after signing.
