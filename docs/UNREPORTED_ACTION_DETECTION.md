# Unreported Action Detection (UAD)

Status: initial reconciliation core added; live independent runtime collection is not yet implemented.

## Requirement

NRE must identify an action independently observed at a host-controlled execution boundary when no corresponding agent-reported action exists. It must preserve source provenance, expose collector health and event loss, and avoid claiming complete execution coverage outside the observed boundary.

## What is implemented in this change

`noca_evidence.action_reconciliation.reconcile_actions` compares normalized agent-reported actions with independently observed actions. It emits:

- `OBSERVED_ACTION_UNREPORTED` when an observer record has no matching agent report;
- `REPORTED_ACTION_NOT_OBSERVED` when a report has no matching observation;
- `ACTION_KIND_CONTRADICTION` when the same action identity has conflicting kinds;
- explicit findings for inactive observers, unknown event loss, dropped events, missing intervals and undeclared boundaries.

Action identity is an opaque `action_id` minted at a host-controlled mediation boundary and propagated into the agent-facing request. Matching by timestamps, descriptions or approximate ordering is prohibited because those are not reliable causal identifiers.

## Host capture identity foundation

The existing host capture journal now supports a distinct optional `action_id`
on each new observation. A mediation boundary must mint this identifier before
forwarding an operation and propagate the same value to the agent-facing
request. The journal validates and records the value; it does not mint or infer
it. `correlation_id` remains a separate task/request linkage hint and must not
be treated as an action identity. Earlier journal records without `action_id`
remain verifiable.

This is a capture-format/API foundation only. The HTTP gateway has not yet
been changed to mint and propagate action IDs, and the new field does not by
itself create independent OS, filesystem, process or network observation.
The reconciliation core is not yet wired to compare these action IDs with a
normalized agent-reported-action stream.

## Coverage semantics

`no_unreported_actions_observed` is returned only when the supplied observer declares itself active, reports zero dropped events, supplies a non-empty start/end interval and names its observation boundary. This is a declared coverage assertion, not authenticated proof. If any condition is absent, the result is `indeterminate`.

The module does not capture events itself. It is a reconciliation core and must not be described as an OS-level observer.

## Required next integration work

1. Add a host-side event collector outside the agent process, initially for Linux process execution and filesystem mutations, with platform-specific capability declarations.
2. Add mediation hooks to the existing HTTP/MCP/controller gateways so they mint and record action IDs before forwarding operations.
3. Extend the capture journal schema with typed runtime-action records, collector health, monotonic sequence, loss counters and coverage intervals.
4. Embed runtime-action records in the signed evidence package and independently validate their chain in Python and Go.
5. Integrate this reconciliation report into the existing `noca-evidence reconcile` command and version its JSON schema.
6. Add end-to-end negative tests where the agent report is deliberately suppressed while the independent observer remains active.
7. Test observer shutdown, event loss, bypass attempts, ambiguous attribution and privileged-host compromise assumptions.

## Acceptance test

Given an action with a host-minted ID, if the host observer records the action and the agent report is deliberately omitted, the report must contain `OBSERVED_ACTION_UNREPORTED`, preserve the observer source and action kind, and must not claim global completeness.

## Security boundary

A collector running on the same compromised host can be disabled or deceived by a sufficiently privileged attacker. A gateway only observes operations that traverse it. NRE must report these limitations and require separately enforced routing/privilege controls before making stronger coverage claims.
