# Live NOCA rehearsal runbook

Status: planned operational validation. This document is a procedure, not evidence that a live rehearsal has occurred.

Use this runbook only with an isolated, disposable NOCA installation and a test target. Pin the exact NOCA release or commit, record the environment, and keep the test network separate from production systems.

## Objectives

Demonstrate, with reproducible evidence, which portions of a NOCA run are observed by the companion collectors and which portions remain outside the evidence boundary.

A successful rehearsal must not be described as proof of event truth, complete network coverage, trusted operator identity, non-repudiation, or production readiness.

## Safety and preparation

Before starting:

1. Use a disposable NOCA environment and a disposable target VM. Do not use production credentials, customer data, personal accounts, or production networks.
2. Record the NOCA version, immutable commit SHA, installation method, OS and architecture, Python version, Go verifier version, and companion repository commit.
3. Confirm the NOCA build's documented Native, Codex, and Lite interfaces. Do not assume moving upstream main matches a published release.
4. Create a dedicated test signing key. Keep the private key outside the agent runtime and outside the evidence output directory. Record its public-key fingerprint through a separately trusted channel.
5. Create separate, least-privilege credentials for the inbound gateway and each upstream service. Store credentials in protected files. Never place tokens in command history, test fixtures, logs, screenshots, or evidence packages.
6. Synchronize host clocks for operational convenience, while treating timestamps as untrusted metadata unless a separate trusted-time service is configured.
7. Set explicit request, response, concurrency, and memory limits. Confirm the test workload fits within those limits.
8. Record a baseline network policy and ensure direct egress paths are observable during the rehearsal.

Do not proceed if credentials, route allowlists, TLS verification, target isolation, or rollback procedures are uncertain.

## Stage 1: offline package and verifier baseline

Use the synthetic fixtures shipped with the pinned companion commit.

- Run the complete Python test suite.
- Run the Go verifier tests and vet checks.
- Build and install the wheel in a clean environment.
- Verify the same signed golden package with Python and Go.
- Confirm both implementations reject a modified package and a wrong trusted-key fingerprint.
- Verify the published checksum manifest and SBOM for the exact build under test.

Record exact commands, tool versions, exit codes, commit IDs, and artifact digests. A green synthetic test suite is a prerequisite, not a substitute for live integration.

## Stage 2: Native and Codex source export

For each mode, create a disposable task with a deterministic, non-sensitive workload.

1. Export task events using the command documented by the pinned NOCA build.
2. Preserve the unmodified export as a test input. Do not manually repair its structure.
3. Export the task database before sandbox teardown when the pinned build supports this workflow.
4. Import the CLI export and database snapshot independently.
5. Compare task identity, event ordering, task metadata, step revisions, request records, and persisted approval decisions.
6. Record expected differences and source-scope limits. Do not treat CLI output as an authenticated completeness checkpoint.
7. Verify each generated package with both Python and Go.

Pass criteria: documented input shapes are accepted, malformed or contradictory inputs fail closed, and both verifiers agree on package validity. Database completeness is limited to rows visible in the read transaction.

## Stage 3: Lite source export

Create a separate disposable Lite session.

1. Export the session database before cleanup.
2. Import the session using the documented Lite adapter.
3. Check session metadata and request-row preservation.
4. Confirm response bodies are not represented as captured when the source database does not store them.
5. Confirm redacted or truncated request text is not described as a complete original request.
6. Verify the resulting package with both implementations.

Pass criteria: source limitations are preserved explicitly and no missing response content is fabricated.

## Stage 4: Model Router gateway

Use a deterministic local test provider with synthetic prompts and responses.

1. Inspect the pinned NOCA Model Router configuration and routing behavior.
2. Configure the gateway with explicit route and method allowlists, verified upstream TLS, separate inbound and upstream credentials, and bounded body and concurrency limits.
3. Route only the disposable test workload through the gateway.
4. Confirm the expected request and response digests, byte counts, status, route metadata, and completion outcome are journaled.
5. Confirm query strings, authorization values, cookies, payloads, and secret-bearing diagnostics are not retained.
6. Exercise upstream timeout, connection refusal, truncated response, oversized response, malformed response framing, and client disconnect cases.
7. Confirm incomplete responses are never released or labeled as complete.
8. Confirm state-changing requests are not automatically replayed.
9. Verify the journal and packaged evidence with Python and Go.

Pass criteria: complete exchanges are recorded before release, failure cases are explicitly incomplete or failed, and no raw payload or credential is written to the journal.

Important: the current gateway buffers complete responses. Do not use it for latency-sensitive streaming acceptance testing or claim time-to-first-token preservation.

## Stage 5: Computer, Browser, and Terminal controller boundaries

Test each controller independently. Do not extrapolate Computer request-ID behavior to Browser or Terminal.

For each service:

1. Inspect the pinned service's actual authentication and request-routing contract.
2. Configure a dedicated route and least-privilege upstream credential.
3. Run a deterministic, non-destructive test action against the disposable target.
4. Confirm the gateway records the exchange and preserves only the explicitly supported response metadata.
5. Exercise authentication failure, TLS failure, timeout, oversized body, interrupted response, and unsupported route cases.
6. Compare available request identifiers with task and request records. Treat a match as correlation metadata, not proof of causality.
7. Verify each journal and the combined package with both verifiers.

Pass criteria: each service's observed behavior matches its own pinned contract. Unsupported transport modes and uncorrelated records are reported as gaps.

## Stage 6: bypass and path-coverage tests

Perform only inside the isolated test network with an operator-controlled rollback path.

1. Enumerate every agent network namespace and every configured provider/controller destination.
2. Attempt direct connections from the agent namespace to destinations which should be reachable only through the gateway.
3. Test IPv4 and IPv6, DNS-resolved and direct-address routes, alternate ports, and any configured secondary provider endpoints.
4. Confirm the firewall or OpenShell policy blocks unauthorized direct routes.
5. Confirm the policy does not silently block the approved gateway route.
6. Capture policy configuration, test commands, exit codes, and network observations separately from the application journal.
7. Repeat after restarting the relevant services and recreating the agent namespace.

Pass criteria: every declared protected route is blocked directly and the approved route works. Any untested namespace, route, address family, or alternate endpoint is an explicit coverage gap.

The companion gateway does not configure or enforce firewall and OpenShell policy. A gateway-only success is not a bypass-resistance result.

## Stage 7: approval identity

Use a dedicated test operator account from an independently authenticated identity provider.

1. Trigger a test action requiring approval.
2. Capture the approval decision at the host boundary using a mechanism whose identity source is independent of the agent.
3. Record the identity-provider reference and the decision evidence without exporting credentials or unnecessary personal data.
4. Compare the external approval record with the persisted NOCA request and event records.
5. Test denied, expired, repeated, and missing approval cases.

Pass criteria: the report distinguishes a persisted NOCA approval response from an independently authenticated human decision. If independent identity evidence is unavailable, operator identity is unknown.

## Stage 8: artifact handoff

Use synthetic files only.

1. Record an artifact digest and byte count at the observation boundary.
2. Exercise unchanged, modified, missing, and unreadable handoff cases.
3. Exercise duplicate observations and duplicate handoff checks.
4. Confirm contradictory digest and size claims are rejected.
5. Verify the final signed package independently.

Pass criteria: every handoff outcome matches the bytes observed by the test procedure. A digest does not establish who created the artifact or which process supplied it.

## Stage 9: failure, recovery, and resource limits

Run deterministic fault injection against the disposable environment:

- gateway process termination during an exchange;
- journal disk-full and permission-denied conditions;
- abrupt host restart during journal append;
- upstream reset before headers and during body transfer;
- client disconnect during upload and download;
- request and response size-limit boundaries;
- concurrency saturation and worker exhaustion;
- credential rotation between requests;
- invalid, replaced, or symlinked credential files;
- TLS certificate mismatch and expired certificate;
- malformed journal framing and partial final records.

For every case, record expected and actual outcomes. A recovery path must never silently convert an incomplete observation into a complete one. Do not append to a journal whose integrity or final framing is uncertain.

## Evidence bundle and report

Keep the rehearsal record separate from the evidence package under test. Include:

- pinned NOCA and companion commit identifiers;
- environment and tool-version manifest;
- sanitized configuration with all secrets removed;
- exact commands and exit codes;
- test case IDs, expected outcomes, actual outcomes, and failures;
- firewall/OpenShell policy and bypass-test results;
- journal and package SHA-256 digests;
- Python and Go verifier outputs;
- unresolved coverage gaps and deviations;
- operator identity evidence reference, where applicable;
- independent reviewer findings.

Do not publish raw task databases, prompts, request bodies, credentials, private keys, or personal data. Restrict access to test artifacts and define a retention period before the rehearsal.

## Release decision

A rehearsal is complete only when every applicable stage has a recorded result and an independent reviewer has examined the evidence.

Report the outcome using these separate dimensions:

- Source adapter compatibility: pass, fail, or not tested.
- Gateway behavior: pass, fail, or not tested.
- Controller coverage: pass, partial, fail, or not tested.
- Bypass enforcement: pass, fail, or not tested.
- Approval identity: established by external evidence, unknown, or not tested.
- Artifact handoff: pass, fail, or not tested.
- Cross-language verification: pass, fail, or not tested.
- Independent security review: complete, findings open, or not performed.

Any bypass, silent truncation, credential exposure, verifier disagreement, unexplained journal discontinuity, or false completeness claim blocks a positive release decision.

A successful rehearsal establishes compatibility only for the exact tested NOCA build, configuration, network topology, operating systems, and test cases. It does not certify other deployments or establish event truth.
