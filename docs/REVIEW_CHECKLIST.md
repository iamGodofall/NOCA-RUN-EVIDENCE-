# Evidence review checklist

Use this checklist when receiving a NOCA Run Evidence package. This is an
operational review aid, not a certification procedure.

## Before verification

- [ ] Preserve the received evidence package unchanged. Work from a copy.
- [ ] Obtain the verification public key through an authenticated channel.
- [ ] Obtain the expected SHA-256 fingerprint independently of the package
      and public-key file.
- [ ] Check verification-key provenance and file permissions. Private keys
      must be protected separately and must not be included with evidence.
      Require owner-only POSIX permissions on POSIX and a protected
      owner-rights/SYSTEM DACL on Windows. Confirm Windows ownership matches
      the process token's TOKEN_OWNER default owner SID, reads reject
      reparse points, unprotected and inherited DACLs are rejected, and no broad
      allow ACE is present.
- [ ] Preserve the evidence package in a directory with suitable access
      controls. Atomic output creation does not encrypt or control later access.
- [ ] Record who supplied the package, when it was received and the transfer
      channel. These are reviewer records, not trusted timestamps inside the
      evidence file.
- [ ] Confirm handling and retention permissions. Task exports, requests,
      approvals and host metadata may contain sensitive information.
- [ ] Identify the exact NOCA mode and version/commit: Native, Codex or Lite.
- [ ] Check the declared collector count, source scope and capture boundaries.

## Verify the package

First pin the public key, then run both implementations:

~~~bash
noca-evidence fingerprint --public-key verify-key.pem

noca-evidence verify \
  --input task-evidence.json \
  --public-key verify-key.pem \
  --expected-fingerprint TRUSTED_PUBLIC_KEY_SHA256

cd go-verifier
go build -o noca-evidence-verify ./cmd/noca-evidence-verify
./noca-evidence-verify \
  --input ../task-evidence.json \
  --public-key ../verify-key.pem \
  --expected-fingerprint TRUSTED_PUBLIC_KEY_SHA256
~~~

Record verifier versions, commands, outputs and all errors. Python and Go
must agree on package and nested collector verification. For a release review,
also install the built wheel in a clean virtual environment and verify the
installed console entry points, then compare its SHA-256 checksum with the
published release manifest. A valid result means
the package is internally consistent and signed by the key corresponding to
the supplied public key. Trust still depends on independent key distribution.

## Reconcile source and host evidence

~~~bash
noca-evidence reconcile \
  --input task-evidence.json \
  --public-key verify-key.pem \
  --expected-fingerprint TRUSTED_PUBLIC_KEY_SHA256 \
  --output reconciliation.json
~~~

Interpret the exit code and report status:

| Code | Status | Review action |
|---|---|---|
| 0 | corroborated | Confirm the exact shared identifier and its source. This is identifier agreement, not causality. |
| 2 | inconsistent | Cryptographic verification failed. Do not trust semantic reconciliation. |
| 3 | inconsistent | Review each semantic contradiction and compare original source records. |
| 4 | incomplete | Identify the partial response and establish which bytes were captured and delivered. |
| 5 | unknown | Treat cross-source linkage as unestablished. Do not infer success from proximity or timing. |

## Review Native/Codex task records

- [ ] Confirm the task ID and package run ID match.
- [ ] Review task metadata status and revision at export.
- [ ] Confirm the completeness claim is limited to the task, step, request and
      event rows visible in one read-only SQLite transaction.
- [ ] Review all step revisions and progress-event references.
- [ ] Review every request, approval payload, stored response and request
      transition.
- [ ] Compare used_requests with model_request_started events.
- [ ] Remember that NOCA event sequence values are global across tasks. Gaps
      in one selected task's filtered event sequence are valid.

## Review Lite session records

- [ ] Confirm the Lite session ID and package run ID match.
- [ ] Review session status and lifecycle timestamps.
- [ ] Confirm request count and error count match the embedded records.
- [ ] Confirm the report states response bodies are unavailable in the Lite
      source database.
- [ ] Do not treat redacted/truncated request bodies or artifact path
      references as complete source content or file bytes.

## Review host capture

- [ ] Confirm each collector group has a distinct collector ID and passes
      nested-chain verification.
- [ ] Confirm model-router and controller routes expected for the task are
      present.
- [ ] Review transport errors, not_attempted and response_incomplete outcomes.
- [ ] Review configured request/response limits and whether any response
      prefix was rejected as incomplete.
- [ ] Confirm the collector ran on the intended host and that the exact
      deployment configuration is retained.
- [ ] Verify the sandbox could not reach the provider or controller directly.
      A signed collector journal does not prove this.
- [ ] Confirm no traffic class escaped the configured gateways, including
      redirects, protocol upgrades, WebSockets or alternate network routes.

## Review approvals and identity

- [ ] Distinguish a persisted NOCA approval response from an independently
      authenticated human decision.
- [ ] Confirm the approval wrapper or external identity system used, if any.
- [ ] Do not describe an approval as attributable to a named operator unless
      the identity binding is independently verified.

## Review artifacts

- [ ] Compare pre-handoff and handoff SHA-256 digests and byte counts.
- [ ] Treat changed, missing and unknown as separate states.
- [ ] Confirm the artifact path and handoff environment are the intended ones.
- [ ] Remember that a digest binds bytes, not the identity of the process that
      created or delivered them.

## Evidence interpretation

A successful verification does not prove that events are true, observations
are truthful, traffic coverage is complete, or actions happened in the
physical environment. It does not authenticate the source SQLite database,
collector host, operator identity, wall clock or signing-key owner.

Do not use a successful cryptographic result alone as proof of task success,
policy compliance, non-repudiation or forensic chain of custody. Those claims
require separately validated collection, identity, retention, timing and
network-enforcement controls.
