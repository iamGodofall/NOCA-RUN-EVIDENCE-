# NOCA upstream watch

Last checked: 2026-12-21. This is a manually maintained research snapshot,
not an automatic feed. Recheck upstream before making compatibility or
contribution decisions.

## Current upstream snapshot

- Repository: https://github.com/NVIDIA/NOCA
- Latest public release observed: v0.0.1, published 2026-12-16.
- Latest main-branch commit observed: ccf20b80fa8633a611d3690a40a612aca763dc09, dated 2026-12-19.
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

Opened 2026-12-20. The issue identifies the risk of external tools reading
internal task SQLite before sandbox teardown. It asks for a stable external
event/export contract covering task events, exact-call approvals and
completion evidence. At the time checked: open, no assignee, no milestone,
no comments.

Companion position: preserve the current event envelope and support
read-only SQLite export as a compatibility-sensitive fallback. The adapter
does not claim source authenticity. The new host capture package adds
independent HTTP observations but still depends on local gateway deployment
and does not prove source completeness or no-bypass network coverage.

### Issue #80: artifact digest at verification and handoff

https://github.com/NVIDIA/NOCA/issues/80

Opened 2026-12-20. The proposal records an artifact SHA-256 at observation
and rechecks the same file at handoff, reporting unchanged, changed, missing
or unknown. At the time checked: open, no assignee, no milestone, no comments.

Companion position: signed artifact observations and handoff rechecks are
available as a generic workflow. They are not yet bound automatically to a
native NOCA observation ID or transfer event.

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
