# Evidence reconciliation

The reconciliation command performs a semantic cross-check after cryptographic
verification. It does not replace signature verification, source
authentication, collector trust or network-policy testing.

~~~bash
noca-evidence reconcile \
  --input task-evidence.json \
  --public-key evidence-public-key.pem \
  --expected-fingerprint TRUSTED_PUBLIC_KEY_SHA256 \
  --output reconciliation.json
~~~

The command verifies the package signature and outer evidence chain first.
It then checks the NOCA source records, embedded host collector groups,
request lifecycle, model-request accounting, artifact observations and
handoff checks.

The Python verifier includes a package_sha256 receipt field, calculated from
the canonical package bytes only after successful verification. The
reconciler recomputes this digest and rejects a missing or mismatched receipt
with VERIFICATION_PACKAGE_MISMATCH. The Python API also exposes verify_and_reconcile_evidence(package,
public_key_path, expected_fingerprint=None), which performs both operations
in one call and returns the verification result and report. Prefer this entry
point over passing a separately managed verification dictionary to
reconcile_evidence. The digest binding guards against accidental
package/result mix-ups. The result dictionary is an in-process API value, not
a separately signed verifier attestation.

## Exit codes

| Exit code | Meaning |
|---|---|
| 0 | Correlated evidence. At least one explicit identifier is shared and no known contradiction or incomplete response was found. |
| 2 | Cryptographic verification failed. The report is still printed, but no semantic reconciliation is trusted. |
| 3 | A deterministic semantic contradiction was detected. |
| 4 | At least one host response was recorded as incomplete. |
| 5 | The package is internally verifiable, but cross-source linkage is unknown or insufficient. |

A status of corroborated means identifier agreement only. It does not prove
that the two records describe the same physical action, that traffic passed
exclusively through the collector, or that the source process was trustworthy.
The tool deliberately returns unknown when no explicit shared correlation
identifier is available.

## Native and Codex checks

For a Native/Codex task export, the report checks:

- The package run ID matches the exported task ID.
- Step IDs and revisions are valid and unique.
- Every step referenced by a progress event has a matching persisted step
  revision at the same task revision.
- Every persisted request has exactly one request_queued event with the same
  request kind.
- Persisted responses agree with response_recorded events and request state.
- Approval requests are correctly classified from their stored approvals
  payload and have valid approve or deny decisions when answered.
- Applied, consumed and superseded request states have corresponding
  transition events.
- The task's reserved model-request count matches the number of
  model_request_started events. Duplicate step/substep pairs are flagged.
- All records belong to the same task and source event sequence values are
  strictly increasing. Gaps are permitted because the NOCA database sequence
  is global across tasks.

This catches many export inconsistencies, but a self-consistent SQLite
snapshot is not proof that the database itself is genuine or complete outside
the scope declared by the adapter.

## Lite checks

For a Lite session export, the report verifies:

- The package run ID matches the Lite session ID.
- Every request record belongs to the declared session.
- Request sequence values are strictly increasing.
- The declared request count and error count match the embedded rows.
- Every request explicitly states response-body unavailability, matching the
  Lite source store's documented limitation.

Lite has a separate SQLite schema and no Native task event stream. The
reconciler therefore does not invent Native-style steps, approval events or
model-request counters for Lite. Host and Lite records remain unlinked unless
an explicit shared correlation identifier is present.

## Host capture checks

Every embedded collector group has already passed nested journal verification
in both the Python and independent Go verifier. Reconciliation summarises
collector counts, request/response digest byte counts, route names, outcomes
and explicit partial responses.

A response_incomplete observation makes the overall result incomplete.
It is never silently promoted to a successful response.

## Artifact provenance checks

When present, artifact_observed and artifact_handoff_check events are
compared by artifact ID. The report checks bounded ASCII artifact
identifiers, observation-before-handoff order, baseline digest agreement,
non-negative byte counts, unchanged digest and byte-count equality, changed
claims which contradict both baseline digest and size, missing-file claims,
duplicate observations and duplicate
handoff checks. Missing or unknown results are rejected if they claim observed
bytes.

A changed artifact is a drift result, not automatically a malformed evidence
package. A false unchanged claim is a contradiction. The file digest does not
prove the identity of the process which created or supplied the file.

## Correlation semantics

Only fields explicitly named correlation_id or request_id_ref are used as
cross-source correlation candidates. Ordinary NOCA approval/request IDs are
not silently treated as host correlation IDs. Host gateways record an
incoming X-Request-ID value only when the caller supplies one.

The report hashes shared identifiers before display. A matching value is a
link hint, not proof of causality or exact request/response pairing. Current
NOCA service clients do not guarantee a common task-scoped request ID across
the model router and target controllers, so unknown is an expected result
until an explicit correlation mechanism is deployed and validated.

## What the report does not prove

- Collector process or host identity.
- Trusted timestamps or synchronised cross-host event ordering.
- Exclusive network-path coverage or absence of direct bypass.
- The authenticity of the NOCA SQLite database.
- Human operator identity for persisted approval decisions.
- The origin or authenticity of an artifact.
- Completion of an action merely because a controller returned a successful
  HTTP status.

The live NOCA rehearsal, host firewall/OpenShell bypass tests, signing-key
trust distribution and independent-machine verification remain release gates.
