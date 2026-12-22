# NOCA upstream watch

Last checked: 2026-12-22. This is a manually maintained research snapshot,
not an automatic feed. Recheck upstream before making compatibility or
contribution decisions.

## Current upstream snapshot

- Repository: https://github.com/NVIDIA/NOCA
- Latest public release observed: v0.0.1, published 2026-12-16.
- Latest main-branch commit observed: 72b437056c411ef82189919955a30ce6ed541798, dated 2026-12-22 04:56:28 UTC.
- The latest commit changes Linux sandbox linking and controller-token delivery. The CLI selects the managed Docker container by its OpenShell identity and delivers the controller token through Docker exec stdin into private in-memory storage. Treat this path as a compatibility-sensitive boundary during the next live rehearsal.
- Current Native task-events command: noca task events <target> --task-id <id> [--limit N].
- Current main Native output is a flat JSON object with top-level task_id and events. Event rows contain seq, kind, type, data and workflow_context. The command writes the payload directly, without a command/ok/data envelope. The companion adapter accepts this current shape and the earlier wrapped envelope.
- The task-events reference says omitting --limit returns the whole task event log. --limit N returns only the most recent N events. This is still an operator-requested snapshot without an authenticated checkpoint, continuation cursor or external event sink.
- Native/Codex task state is stored in tasks.sqlite3 inside the sandbox. The source is removed with sandbox teardown, so export must occur before cleanup.
- NOCA has three execution modes: Native, Codex and Lite. Lite uses a separate lite.sqlite3 session/request store. Its response bodies are not persisted; request bodies are redacted/truncated, and artifact references are not the artifact bytes themselves.

## Relevant upstream implementation contracts

The companion compared its integration assumptions against the upstream main branch source files on this date:

- internal/router/translator_openai.go
- internal/router/proxy.go
- agent/src/noca_agent/config.py
- agent/src/noca_agent/clients.py
- agent/src/noca_agent/store.py
- controllers/http_auth/middleware.py
- controllers/computer_controller/api/auth.py
- controllers/service_transport.py
- controllers/browser_controller/launcher.py
- controllers/terminal_controller/launcher.py

Important observations:

- The OpenAI-compatible Model Router translator rewrites the model field, resolves provider credentials, sets an Authorization header for the provider and appends the incoming inference path to the provider base_url.
- The agent service client builds common service headers from configured auth_token, then sends computer/browser/terminal requests to the configured service URLs. The current client code does not add a guaranteed task-scoped correlation ID to every request.
- The Computer controller authentication middleware creates an X-Request-Id for the target service request and returns it in the response header. This is a service-local request ID. It is not a guaranteed NOCA task ID or cross-service correlation key.
- The Browser and Terminal service middleware/transport contracts must be checked independently. Do not assume the Computer middleware's request ID semantics apply to all controllers.
- The controller auth middleware supports token-file entries prefixed with sha256: and the NOCA_SERVICE_CREDENTIAL_FORMAT=sha256-v1 setting.
- Native/Codex store events include request_queued, response_recorded, request transition events, progress and model_request_started. The approval decision is stored in requests.response. The response_recorded event itself contains only the request ID.
- model_request_started records include step_id and substep. The task used_requests value records reserved model request counts.

These are source observations at the pinned commit, not stable API guarantees.

## Main-branch and release boundary

The public v0.0.1 release and moving main branch must not be treated as
interchangeable. Before a live deployment, pin an exact NOCA release or
commit, inspect its own CLI/agent/controller docs and run compatibility tests
against that exact build. Re-check the source paths above after upstream
changes.

## High-priority upstream discussions

### Issue #73: stable event export or hook

https://github.com/NVIDIA/NOCA/issues/73

Opened 2026-12-20. The issue remains open, is assigned to `abhipi`, and has four comments as of 2026-12-22. A maintainer said work on a stable export is planned after cross-platform keychain fixes. The discussion proposes a neutral JSONL interface with a schema version, monotonic sequence, UTC timestamp, task/step/request identifiers, event type, approval decisions bound to the exact request payload, observation IDs, and artifact or screenshot digests. These are discussion requirements, not a published upstream contract.

Companion position: retain the current event envelope and read-only SQLite adapter as compatibility-sensitive paths until a stable export ships in a pinned NOCA release. Re-evaluate the adapter against the published contract before implementing a replacement. NRE does not claim source authenticity. Host capture still depends on local gateway deployment and does not prove source completeness or no-bypass network coverage.
### Issue #80: artifact digest at verification and handoff

https://github.com/NVIDIA/NOCA/issues/80

Opened 2026-12-20. The issue remains open, has two comments, and has no assignee as of 2026-12-22. A maintainer acknowledged the proposal and said the next step will be discussed. No upstream contract or implementation was confirmed during this review.

Companion position: signed artifact observations and handoff rechecks are available as a generic workflow. They are not yet bound automatically to a native NOCA observation ID or transfer event.
## Contribution policy

Current upstream CONTRIBUTING.md says the project is not accepting external
contributions and asks contributors not to open pull requests. External PRs
are expected to close without review. Issues for reproducible bugs or feature
requests are allowed. Recheck this policy before any upstream submission.
Do not submit a PR while this policy remains unchanged.

## Companion implementation status

The NOCA Run Evidence development branch now includes:

- Native/Codex CLI and SQLite adapters, with task, step revisions, requests,
  approvals and task events preserved within declared source scope.
- A separate Lite session adapter for the version-1 lite.sqlite3 schema.
- noca-evidence/0.1 signed package format and a separate standard-library Go
  verifier.
- noca-host-capture/0.1 digest-only host journal with independent collector
  chains and nested verification in Python and Go.
- Bounded HTTP gateways for Model Router and target controller routes, with
  TLS verification, credential isolation, protected credential files,
  request/response caps and explicit incomplete-response semantics.
- Multi-host package builders for Native/Codex and Lite.
- Semantic reconciliation of source records, collector groups and artifact
  handoff results.
- Mock-service tests and a Python 3.10-3.13 plus Go CI matrix.

The development branch has not been validated against a live NOCA install.
Firewall/OpenShell bypass enforcement, reliable task-scoped correlation,
human operator identity and latency-preserving streaming capture remain
release-blocking gaps.

## Watch checklist for each future update

1. Read the latest NOCA release and main-branch commit.
2. Recheck CONTRIBUTING.md before planning an upstream PR.
3. Recheck issues #73 and #80, including comments, assignees, labels and state.
4. Review the task CLI protocol and event envelope before changing adapters.
5. Review Model Router header forwarding and provider path behavior.
6. Review current agent service-client headers, controller auth and request-ID
   behavior for all three target services.
7. Check for public event export, continuation/snapshot semantics,
   approval records, artifact handoff hooks and explicit correlation fields.
8. Update this document's checked date and distinguish upstream facts from
   companion implementation and deployment assumptions.
