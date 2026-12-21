# Host-side capture journal

The companion now includes a small digest-only journal core in
`noca_evidence.collector.CaptureJournal`. It is a library component, not yet
an HTTP proxy or a NOCA controller integration.

## Record an observed exchange

```python
from noca_evidence.collector import CaptureJournal, StreamingBodyDigest

request_digest = StreamingBodyDigest()
response_digest = StreamingBodyDigest()
for chunk in request_chunks:
    request_digest.update(chunk)
for chunk in response_chunks:
    response_digest.update(chunk)

journal = CaptureJournal("capture.jsonl")
journal.append_exchange(
    capture_type="controller_exchange",
    boundary="terminal-controller",
    method="POST",
    path="/execute",
    request_body=request_digest.finish(),
    response_body=response_digest.finish(),
    outcome="response_received",
    status_code=200,
    correlation_id="opaque-task-reference",
    target_label="isolated-test-vm",
    elapsed_ns=elapsed_nanoseconds,
)
```

For a transport failure, set `outcome="transport_error"`, `response_body=None`,
and omit `status_code`. For a response with an empty body, pass `b""`.
The journal records SHA-256 and byte length, never the request or response
payload. StreamingBodyDigest hashes chunks as they pass through a stream
without buffering or retaining the complete body. Attach only a finished
digest, and call finish() only after EOF; a partial stream must not be
represented as a complete body. The digest is still a collector-supplied
claim about the bytes the caller passed to update(); it is not an attestation
that a network request actually traversed this code. The journal strips query
strings and fragments from paths; callers should still use route templates
and must not place secrets in path segments, labels, or correlation IDs.

Each record has a collector-local sequence and a domain-separated SHA-256
chain. The journal uses strict LF-only JSONL framing; CR and CRLF separators
are rejected to avoid ambiguous record boundaries. Appends are serialized
among threads using one journal object, flushed, and fsynced. Use one writer process per journal file. Existing non-empty files
are deliberately refused: automatic append/recovery is not implemented, so a
possibly truncated or attacker-modified journal cannot silently become a
trusted continuation.

## Verify and package

```python
from noca_evidence.collector import verify_capture_journal
from noca_evidence.collector import normalize_capture_journal
from noca_evidence.core import create_evidence
from noca_evidence.signing import generate_keypair

status = verify_capture_journal("capture.jsonl")
if not status["valid"]:
    raise RuntimeError(status["errors"])

run_id, events, source_summary = normalize_capture_journal("capture.jsonl", run_id="noca-task-123")
package = create_evidence(events, run_id, "private.pem")
```

The CLI equivalent is:

```bash
noca-evidence create-capture \
  --input capture.jsonl \
  --run-id noca-task-123 \
  --output host-capture-evidence.json \
  --private-key private.pem

noca-evidence verify \
  --input host-capture-evidence.json \
  --public-key public.pem \
  --expected-fingerprint YOUR_TRUSTED_FINGERPRINT
```

The resulting evidence uses the existing `noca-evidence/0.1` format. The
independent Go verifier checks both the outer signed package and the embedded
`noca-host-capture/0.1` chain, including sequence, digest/size pairing,
timestamps and outcome semantics. The capture journal's own chain is
preserved inside the signed evidence events.

## Security and assurance limits

- A valid journal proves only that its records are internally consistent with
  the journal hash chain. Anyone able to rewrite the entire file can recompute
  that chain.
- Packaging signs the journal with the configured Ed25519 key. This protects
  the exported package after signing, but does not prove that the collector
  observed the claimed traffic or that the key belongs to a named operator.
- `provenance="observed"` means the collector process says it observed bytes
  at the named boundary. It is not an independent attestation of the process,
  host, network path, or upstream service.
- The current library records controller/model exchange metadata only. It does
  not create a proxy, enforce that traffic traverses the collector, capture
  human approval decisions, or reconcile NOCA's task log.
- Raw payloads are intentionally not retained. This reduces secret exposure
  but means a reviewer cannot reconstruct the request or response from the
  digest alone.
- This is not yet a stable public integration protocol. The journal format is
  versioned as `noca-host-capture/0.1`; future changes require explicit
  compatibility and cross-language tests.

Do not describe this component as a tamper-proof audit system or as NVIDIA
integration. It is the first testable capture primitive in that direction.
