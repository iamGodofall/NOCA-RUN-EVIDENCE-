# NOCA capture gateway integration

This guide describes the intended integration points for current NVIDIA NOCA
Native/Codex deployments. The source contracts listed below were checked
against the NVIDIA/NOCA main branch on 2026-12-21. Upstream interfaces change.
Re-check the source and run the live compatibility suite for every supported
NOCA version before deployment.

The included gateway and examples have deterministic local mock-service tests.
They have not yet been certified against a live NOCA installation.

## Topology

NOCA's model traffic and target-controller traffic have different network
boundaries. Run two capture gateways and keep their journals separate:

- Model gateway on the NOCA host, adjacent to the host Model Router.
- Controller gateway on the target VM, adjacent to the Computer, Browser and
  Terminal services.

The operator combines both journals with the NOCA task database. Each host
retains its own collector identity and hash chain. The combined package does
not pretend clocks from separate machines form one globally ordered timeline.

## 1. Model Router on the NOCA host

The current OpenAI-compatible Router translator creates the upstream URL by
concatenating the configured provider base_url with the original request
path. Requests arrive with paths such as /v1/chat/completions. Therefore,
configure the provider base URL as http://127.0.0.1:8091, without appending
/v1. The gateway route itself listens on /v1 and forwards the path unchanged.

Copy examples/capture-proxy-model.json to a protected deployment directory.
Review the upstream hostname, limits and timeouts. Supply these credentials
through the host's service manager or secret mechanism, not through shell
arguments or committed configuration:

- NOCA_EVIDENCE_PROXY_TOKEN: a dedicated token used only between NOCA's
  Model Router and the capture gateway.
- OPENAI_API_KEY: the actual provider credential injected by the gateway.

Validate the route file:

~~~bash
noca-evidence proxy \
  --config /etc/noca-evidence/model-proxy.json \
  --journal /var/lib/noca-evidence/model-router.jsonl \
  --check-config
~~~

Start the gateway under a supervised service account:

~~~bash
noca-evidence proxy \
  --config /etc/noca-evidence/model-proxy.json \
  --journal /var/lib/noca-evidence/model-router.jsonl \
  --collector-id noca-model-router-host
~~~

Merge the relevant entries from examples/noca-router-capture.fragment.yaml
into the existing NOCA Model Router YAML. Do not replace unrelated providers,
routes, guardrails or listener settings. Set the selected task route to the
provider alias used in the fragment.

The gateway removes the incoming proxy Authorization header and injects the
real provider key from OPENAI_API_KEY. Inbound Cookie, API-key, access-token,
session-token, common cloud credential, and forwarded/authenticated/remote
identity headers are stripped. X-Envoy-* and client-IP assertion headers are
also removed. Connection-nominated headers are treated as hop-by-hop and
never forwarded. The proxy token and provider key are not written to the
evidence journal.

## 2. Target VM controller gateway

Current NOCA controller services use HTTPS and bearer authentication. The
Computer, Browser and Terminal services default to ports 8000, 8001 and 8002.
The example gateway listens on port 8443 and routes:

- /computer/... to the local Computer service on port 8000.
- /browser/... to the local Browser service on port 8001.
- /terminal/... to the local Terminal service on port 8002.

Copy examples/capture-proxy-controllers.json to the target VM and replace
the example hostname, certificate paths and CA paths with the deployed values.
The listener private key must be a regular non-symlink file and, on POSIX,
must not grant group or other access. On Windows, the gateway requires a
protected DACL owned by the process token's default owner SID, with access
grants limited to the owner-rights SID and LocalSystem. Inherited and
inheritable grants are rejected. Key reads reject reparse points. Keep the
parent directory protected against untrusted writers as well. The gateway
checks these conditions and loads the certificate/key pair during config
validation.
The upstream certificate must contain the configured tls_server_name. The
connect_host option directs the TCP connection to loopback while retaining
normal certificate hostname verification.

Create one dedicated random capture token. Store the raw token in a protected
credential file readable by the gateway process only. On POSIX systems, the
file must be regular, must not be a symlink, and must not grant group or other
access. On Windows, a protected DACL is required, with owner/SYSTEM-only
grants and no inherited or inheritable ACEs. The gateway opens the file
without following reparse points and checks its security descriptor on each
request, so token rotation takes effect without a gateway restart.

Configure the target controller services to accept the SHA-256 digest of this
token rather than storing the raw token in their bearer-token file. The current
NOCA service authentication contract supports NOCA_SERVICE_CREDENTIAL_FORMAT
set to sha256-v1 and token-file entries prefixed with sha256:. Derive the
digest from the exact token bytes, with no newline:

~~~bash
printf '%s' "$CAPTURE_TOKEN" | sha256sum
~~~

Store the line sha256:YOUR_LOWERCASE_SHA256_DIGEST in the controller
NOCA_SERVICE_AUTH_TOKEN_FILE. Set NOCA_SERVICE_CREDENTIAL_FORMAT=sha256-v1
for the three service processes. Protect the token file and certificate key
using the host's credential manager or service account permissions.

The same raw token file is configured as both require_bearer_file and
upstream_bearer_file in the gateway. The gateway validates incoming agent
requests, removes the inbound Authorization header, then injects this
dedicated token to the local controller service. The token value never enters
the proxy JSON or capture journal.

Before starting the gateway, ensure its TLS listener certificate is trusted
by the NOCA agent. Copy the CA certificate to the agent host and merge the
relevant entries from examples/noca-services-capture.fragment.toml into the
existing [services] section of the NOCA agent TOML. Use a managed
auth_token_ref or the protected auth_token_file setting supported by the
installed NOCA version. Do not paste the raw token into the TOML file.

Validate the gateway configuration and then start the service:

~~~bash
noca-evidence proxy \
  --config /etc/noca-evidence/controller-proxy.json \
  --journal /var/lib/noca-evidence/target-vm.jsonl \
  --check-config

noca-evidence proxy \
  --config /etc/noca-evidence/controller-proxy.json \
  --journal /var/lib/noca-evidence/target-vm.jsonl \
  --collector-id noca-target-vm
~~~

## Upstream destination policy

The gateway resolves each configured upstream hostname once per request and
pins the connection to the selected address. HTTPS upstreams must resolve
exclusively to globally routable addresses. Private, loopback, link-local,
reserved and mixed public/private DNS answers are rejected before connection.
Plain HTTP upstreams are restricted to loopback addresses. This prevents a
hostname change between validation and connection from redirecting the proxy
to a different address class.

The explicit connect_host option is a controlled exception for HTTPS services
bound to loopback. It accepts only a loopback IP and requires an explicit
tls_server_name, preserving certificate hostname verification. Protect route
configuration and deployment credentials as privileged operator-controlled
inputs. These checks do not replace host firewall policy or network egress
controls.

## 3. Prevent gateway bypass

A capture gateway is not complete if the agent or sandbox retains a direct
route to the underlying controller ports or model provider.

The deployment must enforce all of the following:

- Allow the NOCA agent or sandbox to reach the target VM capture listener on
  TCP 8443.
- Deny the agent or sandbox direct access to target VM controller ports 8000,
  8001 and 8002. The target gateway itself must retain loopback access.
- Route NOCA Model Router provider traffic through the local model gateway.
  Do not retain a parallel direct provider route for the same task profile.
- Apply the host firewall and OpenShell network policy at the correct
  namespaces and interfaces. A policy on the wrong network boundary is not
  evidence of enforcement.
- Test direct-port and direct-provider bypass attempts from the actual
  sandbox network namespace. The attempts must fail and produce an explicit
  coverage result.

The current CLI and gateway do not inspect or modify OpenShell policy. They
also do not prove network-path exclusivity. Until the firewall and sandbox
policy tests exist, the collector's coverage claim is unknown, not complete.

## 4. Streaming and size limits

The gateway currently buffers a complete response in memory, hashes it, fsyncs
the journal record, then releases the response to the caller. The in-flight
request slot remains reserved until buffered response delivery or discard,
keeping retained payload memory within the configured concurrency budget.
Only a strict set of standard response headers and selected X-Request-ID and
X-RateLimit headers are forwarded. Arbitrary X- headers and Set-Cookie are
stripped. This preserves response bytes and SSE framing, but does not preserve
time-to-first-token.
Streaming responses are therefore not suitable for latency-sensitive model
routes yet. Keep NOCA's streaming mode disabled for the capture route until a
streaming capture design is implemented and tested.

If a response exceeds the configured capture limit or the upstream terminates
mid-response, the gateway records response_incomplete with the digest and
length of the captured prefix. It returns an error to the caller rather than
releasing a response whose evidence is incomplete. A network failure before
response headers is recorded as transport_error. No retries are performed
for state-changing controller calls.

Incoming chunked transfer-encoding and Expect: 100-continue are not supported
by this gateway. The caller receives an explicit rejection. Validate the
actual NOCA client HTTP behavior before adopting this gateway for a live task.

Active worker connections are capped independently of in-flight upstream
requests. Excess TCP connections are closed before HTTP parsing and counted
by the local health endpoint. Because such a connection has not yet supplied
a parsed HTTP request, the rejection cannot be attributed to a task-specific
journal record.

The loopback-only health endpoint reports route names, rejected connection
count, and the bounded diagnostic-retention limit. It does not expose
credentials or request content. Only the latest 128 redacted diagnostic
entries are retained in memory.

## 5. Build one signed task package

Export the Native/Codex task database and both host journals before sandbox or
host cleanup removes the source records. The database adapter reads the task,
all visible step revisions, requests and approval responses in one read-only
SQLite transaction. It does not authenticate the database file itself.

Combine the sources with the new command:

~~~bash
noca-evidence create-noca-evidence \
  --state-dir /path/to/noca/state \
  --task-id YOUR_NOCA_TASK_ID \
  --capture-journal /var/lib/noca-evidence/model-router.jsonl \
                  /var/lib/noca-evidence/target-vm.jsonl \
  --output task-evidence.json \
  --private-key evidence-signing-key.pem
~~~

Verify with the Python verifier and the independent Go verifier:

~~~bash
noca-evidence verify \
  --input task-evidence.json \
  --public-key evidence-public-key.pem \
  --expected-fingerprint YOUR_INDEPENDENTLY_TRUSTED_KEY_FINGERPRINT

cd go-verifier
go build -o noca-evidence-verify ./cmd/noca-evidence-verify
./noca-evidence-verify \
  --input ../task-evidence.json \
  --public-key ../evidence-public-key.pem \
  --expected-fingerprint YOUR_INDEPENDENTLY_TRUSTED_KEY_FINGERPRINT
~~~

The Python and Go verifiers independently validate every embedded collector
chain, including its sequence, genesis, per-record hashes, final hash,
digest/length pairing and response-outcome semantics. The signed package
contains request and response digests, not raw model prompts or controller
payloads.

## 6. Release-blocking live rehearsal

The example files are templates, not a claim of live deployment compatibility.
Before declaring the integration ready, complete a recorded rehearsal using
the exact NOCA version in the compatibility matrix:

1. Start a real NOCA Native task with a deterministic test model endpoint.
2. Capture the Model Router exchange at the host boundary.
3. Capture Computer, Browser and Terminal calls through the target gateway.
4. Exercise at least one explicit human approval and confirm its decision is
   present in the task database export.
5. Attempt direct controller and model-provider bypasses from the sandbox.
   Confirm policy blocks them.
6. Exercise upstream refusal, timeout, partial response, size-limit,
   token-rotation, certificate failure and collector-write failure.
7. Export the task database and both journals before teardown.
8. Verify the resulting package with Python and Go on a separate machine.
9. Tamper with one database row, one collector record, one journal header,
   one artifact digest and one package signature. Every altered package must
   fail at the appropriate verification layer.
10. Repeat the same workflow for Codex mode. Test Lite mode separately because
    it uses a different session store and currently does not share the
    Native/Codex task export path.

Do not mark the NOCA integration release-ready until this rehearsal is
repeatable from a clean environment and its logs, evidence packages, coverage
results and verifier outputs are retained as release artifacts.

## Upstream contracts checked

The integration design was compared with these upstream source files on
2026-12-21:

- internal/router/config.go
- internal/router/translator_openai.go
- internal/router/proxy.go
- agent/src/noca_agent/config.py
- controllers/http_auth/middleware.py
- controllers/computer_controller/api/auth.py
- controllers/service_transport.py
- controllers/browser_controller/launcher.py
- controllers/terminal_controller/launcher.py
- controllers/terminal_controller/core/config.py

These are source observations, not stable API guarantees. Re-check them
against the exact NOCA commit under test.
