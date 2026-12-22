import hashlib
import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from noca_evidence.collector import CaptureJournal, verify_capture_journal
from noca_evidence.gateway import CaptureProxyConfig, create_capture_proxy_server, serve_capture_proxy


def _secure_windows_private_file(path):
    if os.name == "nt":
        from noca_evidence.windows_acl import restrict_private_file
        restrict_private_file(path)


def start_upstream(responder):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            return

        def do_GET(self):
            self._respond()

        def do_HEAD(self):
            self._respond()

        def do_POST(self):
            self._respond()

        def do_PUT(self):
            self._respond()

        def _respond(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else b""
            self.server.observed.append({
                "method": self.command,
                "path": self.path,
                "headers": dict(self.headers.items()),
                "body": body,
            })
            status, headers, response_body = responder(self)
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            if not any(key.lower() == "content-length" for key in headers):
                self.send_header("Content-Length", str(len(response_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(response_body)
            self.close_connection = True

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.observed = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def start_proxy(config, journal, monkeypatch=None):
    server = create_capture_proxy_server(config, journal)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, thread, f"http://{host}:{port}"


def stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def proxy_config(upstream_url, **route_overrides):
    route = {
        "name": "model-provider",
        "prefix": "/v1",
        "upstream_url": upstream_url,
        "capture_type": "model_exchange",
        "strip_prefix": False,
    }
    route.update(route_overrides)
    return CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": 0,
        "max_request_bytes": 1024 * 1024,
        "max_response_bytes": 1024 * 1024,
        "timeout_seconds": 2,
        "max_concurrent_requests": 2,
        "routes": [route],
    })


def test_proxy_forwards_and_records_digests_without_payloads_or_credentials(tmp_path, monkeypatch):
    upstream_state = {}

    def responder(_request):
        return 201, {"Content-Type": "application/json", "X-Request-ID": "upstream-id"}, b'{"answer":"private response"}'

    upstream, upstream_thread = start_upstream(responder)
    monkeypatch.setenv("NOCA_PROXY_TOKEN", "proxy-secret-value")
    monkeypatch.setenv("ACTUAL_PROVIDER_TOKEN", "actual-provider-secret")
    config = proxy_config(
        f"http://127.0.0.1:{upstream.server_port}",
        require_bearer_env="NOCA_PROXY_TOKEN",
        upstream_bearer_env="ACTUAL_PROVIDER_TOKEN",
        forward_authorization=False,
        target_label="test-model-provider",
    )
    journal_path = tmp_path / "proxy.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-model-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request_body = b'{"prompt":"sensitive user prompt"}'
    request = Request(
        base + "/v1/chat/completions?api_key=never-store-this",
        data=request_body,
        headers={
            "Authorization": "Bearer proxy-secret-value",
            "Content-Type": "application/json",
            "X-Request-ID": "task-correlation-17",
        },
        method="POST",
    )
    try:
        try:
            with urlopen(request, timeout=3) as response:
                assert response.status == 201
                assert response.read() == b'{"answer":"private response"}'
        except HTTPError as exc:
            pytest.fail(
                f"proxy returned {exc.code}; redacted diagnostics={proxy.diagnostics}; "
                f"response={exc.read()!r}"
            )
        assert len(proxy.diagnostics) == 0
        observed = upstream.observed[0]
        assert observed["path"] == "/v1/chat/completions?api_key=never-store-this"
        assert observed["body"] == request_body
        assert observed["headers"]["Authorization"] == "Bearer actual-provider-secret"

        raw = journal_path.read_bytes()
        assert verify_capture_journal(journal_path)["valid"] is True
        assert request_body not in raw
        assert b"private response" not in raw
        assert b"api_key" not in raw
        assert b"proxy-secret-value" not in raw
        assert b"actual-provider-secret" not in raw

        record = json.loads(raw.splitlines()[0])
        event = record["event"]
        assert event["capture_type"] == "model_exchange"
        assert event["outcome"] == "response_received"
        assert event["http_status"] == 201
        assert event["request_sha256"] == hashlib.sha256(request_body).hexdigest()
        assert event["response_sha256"] == hashlib.sha256(b'{"answer":"private response"}').hexdigest()
        assert event["correlation_id"] == "task-correlation-17"
        assert event["path"] == "/v1/chat/completions"
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_controller_prefix_routes_to_local_service_and_preserves_service_auth(tmp_path, monkeypatch):
    def responder(_request):
        return 200, {"Content-Type": "application/json"}, b'{"ok":true}'

    upstream, upstream_thread = start_upstream(responder)
    monkeypatch.setenv("NOCA_SERVICE_TOKEN", "controller-auth-token")
    config = CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": 0,
        "routes": [{
            "name": "computer-controller",
            "prefix": "/computer",
            "upstream_url": f"http://127.0.0.1:{upstream.server_port}",
            "capture_type": "controller_exchange",
            "strip_prefix": True,
            "require_bearer_env": "NOCA_SERVICE_TOKEN",
            "forward_authorization": True,
            "target_label": "test-vm",
        }],
    })
    journal_path = tmp_path / "controller.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-controller-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(
        base + "/computer/actions/click?secret=query-value",
        data=b'{"target":"button-1"}',
        headers={"Authorization": "Bearer controller-auth-token", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=3) as response:
            assert response.status == 200
            assert json.loads(response.read()) == {"ok": True}
        observed = upstream.observed[0]
        assert observed["path"] == "/actions/click?secret=query-value"
        assert observed["headers"]["Authorization"] == "Bearer controller-auth-token"
        raw = journal_path.read_bytes()
        record = json.loads(raw.splitlines()[0])
        assert record["event"]["capture_type"] == "controller_exchange"
        assert record["event"]["boundary"] == "computer-controller"
        assert record["event"]["target_label"] == "test-vm"
        assert record["event"]["path"] == "/computer/actions/click"
        assert b"secret=query-value" not in raw
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_auth_failure_is_not_forwarded_and_is_recorded_as_not_attempted(tmp_path, monkeypatch):
    def responder(_request):
        return 200, {}, b"should not be reached"

    upstream, upstream_thread = start_upstream(responder)
    monkeypatch.setenv("NOCA_PROXY_TOKEN", "right-token")
    config = proxy_config(
        f"http://127.0.0.1:{upstream.server_port}",
        require_bearer_env="NOCA_PROXY_TOKEN",
    )
    journal_path = tmp_path / "denied.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-denied-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(base + "/v1/chat/completions", data=b"secret", method="POST")
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(request, timeout=3)
        assert error.value.code == 401
        assert upstream.observed == []
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "not_attempted"
        assert record["event"]["request_sha256"] is None
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_upstream_transport_failure_is_recorded_without_retry(tmp_path):
    config = CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": 0,
        "timeout_seconds": 0.2,
        "routes": [{
            "name": "model-provider",
            "prefix": "/v1",
            "upstream_url": "http://127.0.0.1:1",
            "capture_type": "model_exchange",
            "strip_prefix": False,
        }],
    })
    journal_path = tmp_path / "failed.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-transport-error-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request_body = b'{"command":"no-retry"}'
    request = Request(base + "/v1/chat/completions", data=request_body, method="POST")
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(request, timeout=3)
        assert error.value.code == 502
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "transport_error"
        assert record["event"]["request_sha256"] == hashlib.sha256(request_body).hexdigest()
        assert record["event"]["response_sha256"] is None
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)


def test_oversized_upstream_response_is_digest_captured_then_rejected(tmp_path):
    def responder(_request):
        return 200, {"Content-Type": "application/octet-stream"}, b"0123456789"

    upstream, upstream_thread = start_upstream(responder)
    config = CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": 0,
        "max_response_bytes": 4,
        "routes": [{
            "name": "bounded-provider",
            "prefix": "/v1",
            "upstream_url": f"http://127.0.0.1:{upstream.server_port}",
            "capture_type": "model_exchange",
            "strip_prefix": False,
        }],
    })
    journal_path = tmp_path / "large-response.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-oversize-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(base + "/v1/chat/completions", data=b"{}", method="POST")
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(request, timeout=3)
        assert error.value.code == 502
        response = json.loads(error.value.read())
        assert response["error"] == "upstream_response_exceeds_capture_limit"
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "response_incomplete"
        assert record["event"]["response_bytes"] == 4
        assert record["event"]["response_sha256"] == hashlib.sha256(b"0123").hexdigest()
        assert b"0123456789" not in journal_path.read_bytes()
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_sse_response_framing_is_preserved_after_capture_commit(tmp_path):
    sse = b"event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: done\ndata: [DONE]\n\n"

    def responder(_request):
        return 200, {"Content-Type": "text/event-stream"}, sse

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "stream.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-sse-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(base + "/v1/chat/completions", data=b'{"stream":true}', method="POST")
    try:
        with urlopen(request, timeout=3) as response:
            assert response.headers["Content-Type"] == "text/event-stream"
            assert response.read() == sse
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["response_sha256"] == hashlib.sha256(sse).hexdigest()
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_non_loopback_listener_requires_tls_and_route_authentication():
    with pytest.raises(ValueError, match="non-loopback listeners require TLS"):
        CaptureProxyConfig.from_dict({
            "listen_host": "0.0.0.0",
            "listen_port": 8000,
            "routes": [{
                "name": "computer",
                "prefix": "/computer",
                "upstream_url": "https://127.0.0.1:8100",
                "capture_type": "controller_exchange",
            }],
        })


def test_plain_http_upstream_must_be_loopback():
    with pytest.raises(ValueError, match="plain HTTP upstreams are restricted"):
        proxy_config("http://example.com/api")


def test_unknown_proxy_configuration_fields_fail_closed():
    with pytest.raises(ValueError, match="unknown proxy configuration fields"):
        CaptureProxyConfig.from_dict({
            "listen_host": "127.0.0.1",
            "listen_port": 8091,
            "allow_any_upstream": True,
            "routes": [{
                "name": "test",
                "prefix": "/v1",
                "upstream_url": "http://127.0.0.1:9000",
                "capture_type": "model_exchange",
            }],
        })


def test_protected_bearer_file_authenticates_and_injects_without_persisting_secret(tmp_path):
    import os

    def responder(_request):
        return 200, {"Content-Type": "application/json"}, b'{"accepted":true}'

    upstream, upstream_thread = start_upstream(responder)
    secret_path = tmp_path / "capture-token"
    secret_path.write_text("dedicated-controller-capture-token\n", encoding="utf-8")
    os.chmod(secret_path, 0o600)
    _secure_windows_private_file(secret_path)
    config = CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": 0,
        "routes": [{
            "name": "computer-controller",
            "prefix": "/computer",
            "upstream_url": f"http://127.0.0.1:{upstream.server_port}",
            "capture_type": "controller_exchange",
            "strip_prefix": True,
            "require_bearer_file": str(secret_path),
            "upstream_bearer_file": str(secret_path),
            "forward_authorization": False,
        }],
    })
    journal_path = tmp_path / "credential-file.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-file-secret-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(
        base + "/computer/health",
        headers={"Authorization": "Bearer dedicated-controller-capture-token"},
    )
    try:
        with urlopen(request, timeout=3) as response:
            assert json.loads(response.read()) == {"accepted": True}
        assert upstream.observed[0]["headers"]["Authorization"] == "Bearer dedicated-controller-capture-token"
        assert b"dedicated-controller-capture-token" not in journal_path.read_bytes()
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_protected_bearer_file_rotation_takes_effect_without_restart(tmp_path):
    import os
    from urllib.error import HTTPError

    def responder(_request):
        return 200, {"Content-Type": "application/json"}, b'{"accepted":true}'

    upstream, upstream_thread = start_upstream(responder)
    secret_path = tmp_path / "rotating-token"
    secret_path.write_text("first-token\n", encoding="utf-8")
    os.chmod(secret_path, 0o600)
    _secure_windows_private_file(secret_path)
    config = CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": 0,
        "routes": [{
            "name": "computer-controller",
            "prefix": "/computer",
            "upstream_url": f"http://127.0.0.1:{upstream.server_port}",
            "capture_type": "controller_exchange",
            "require_bearer_file": str(secret_path),
            "upstream_bearer_file": str(secret_path),
            "forward_authorization": False,
        }],
    })
    journal_path = tmp_path / "rotation.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-rotation-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    try:
        wrong = Request(base + "/computer/health", headers={"Authorization": "Bearer stale-token"})
        with pytest.raises(HTTPError) as denied:
            urlopen(wrong, timeout=3)
        assert denied.value.code == 401

        secret_path.write_text("rotated-token\n", encoding="utf-8")
        os.chmod(secret_path, 0o600)
        _secure_windows_private_file(secret_path)
        request = Request(base + "/computer/health", headers={"Authorization": "Bearer rotated-token"})
        with urlopen(request, timeout=3) as response:
            assert response.status == 200
        assert upstream.observed[0]["headers"]["Authorization"] == "Bearer rotated-token"
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


@pytest.mark.skipif(os.name == "nt", reason="Windows uses explicit DACL validation")
def test_bearer_file_with_group_or_other_permissions_is_rejected(tmp_path):
    import os

    secret_path = tmp_path / "insecure-token"
    secret_path.write_text("unsafe-token\n", encoding="utf-8")
    os.chmod(secret_path, 0o644)
    with pytest.raises(ValueError, match="permissions must not grant group or other access"):
        proxy_config(
            "http://127.0.0.1:9000",
            require_bearer_file=str(secret_path),
        )





@pytest.mark.skipif(os.name != "nt", reason="Windows ACL test")
def test_bearer_file_rejects_explicit_everyone_acl(tmp_path):
    secret_path = tmp_path / "everyone-token"
    secret_path.write_text("unsafe-token\n", encoding="utf-8")
    _secure_windows_private_file(secret_path)
    subprocess.run(
        ["icacls", str(secret_path), "/grant", "*S-1-1-0:(F)"],
        check=True,
        capture_output=True,
        text=True,
    )
    with pytest.raises(ValueError, match="owner and SYSTEM"):
        proxy_config("http://127.0.0.1:9000", require_bearer_file=str(secret_path))


@pytest.mark.skipif(os.name != "nt", reason="Windows ACL test")
def test_listener_private_key_rejects_explicit_everyone_acl(tmp_path):
    certificate = tmp_path / "listener-cert.pem"
    private_key = tmp_path / "listener-key.pem"
    certificate.write_text("not-parsed-during-config-load", encoding="utf-8")
    private_key.write_text("not-parsed-during-config-load", encoding="utf-8")
    _secure_windows_private_file(private_key)
    subprocess.run(
        ["icacls", str(private_key), "/grant", "*S-1-1-0:(F)"],
        check=True,
        capture_output=True,
        text=True,
    )
    with pytest.raises(ValueError, match="owner and SYSTEM"):
        CaptureProxyConfig.from_dict({
            "listen_host": "0.0.0.0",
            "listen_port": 8443,
            "tls_certificate": str(certificate),
            "tls_private_key": str(private_key),
            "routes": [{
                "name": "computer",
                "prefix": "/computer",
                "upstream_url": "https://127.0.0.1:8000",
                "capture_type": "controller_exchange",
                "require_bearer_env": "CAPTURE_TOKEN",
            }],
        })


@pytest.mark.skipif(os.name != "nt", reason="Windows ACL test")
@pytest.mark.parametrize("private_path_kind", ["bearer", "listener_tls"])
def test_windows_private_gateway_files_reject_unprotected_inherited_dacl(tmp_path, private_path_kind):
    private_file = tmp_path / f"{private_path_kind}-inherited-private.pem"
    private_file.write_text("synthetic private material", encoding="utf-8")

    with pytest.raises(ValueError, match="ACL must grant access only to its owner and SYSTEM"):
        if private_path_kind == "bearer":
            proxy_config(
                "http://127.0.0.1:9000",
                require_bearer_file=str(private_file),
            )
        else:
            certificate = tmp_path / "listener-cert.pem"
            certificate.write_text("synthetic certificate material", encoding="utf-8")
            CaptureProxyConfig.from_dict({
                "listen_host": "0.0.0.0",
                "listen_port": 8443,
                "tls_certificate": str(certificate),
                "tls_private_key": str(private_file),
                "routes": [{
                    "name": "computer",
                    "prefix": "/computer",
                    "upstream_url": "https://127.0.0.1:8000",
                    "capture_type": "controller_exchange",
                    "require_bearer_env": "NOCA_CAPTURE_TOKEN",
                }],
            })


def test_symlink_bearer_file_is_rejected(tmp_path):
    import os

    secret_path = tmp_path / "real-token"
    secret_path.write_text("secret\n", encoding="utf-8")
    os.chmod(secret_path, 0o600)
    _secure_windows_private_file(secret_path)
    link_path = tmp_path / "token-link"
    link_path.symlink_to(secret_path)
    with pytest.raises(ValueError, match="non-symlink"):
        proxy_config(
            "http://127.0.0.1:9000",
            require_bearer_file=str(link_path),
        )


def test_capture_journal_accepts_and_verifies_explicit_incomplete_response(tmp_path):
    path = tmp_path / "incomplete.jsonl"
    journal = CaptureJournal(path, collector_id="collector-incomplete-response-test")
    journal.append_exchange(
        capture_type="model_exchange",
        boundary="model-router",
        method="POST",
        path="/v1/chat/completions",
        request_body=b"request",
        response_body=b"partial",
        outcome="response_incomplete",
        status_code=200,
    )
    result = verify_capture_journal(path)
    assert result["valid"] is True
    record = json.loads(path.read_text().splitlines()[0])
    assert record["event"]["outcome"] == "response_incomplete"
    assert record["event"]["response_bytes"] == len(b"partial")


def test_inbound_authorization_is_not_forwarded_by_default(tmp_path):
    def responder(_request):
        return 200, {"Content-Type": "application/json"}, b'{"ok":true}'

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "auth-isolation.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-auth-isolation-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(
        base + "/v1/chat/completions",
        data=b"{}",
        headers={"Authorization": "Bearer caller-only-token"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=3) as response:
            assert response.status == 200
        assert "Authorization" not in upstream.observed[0]["headers"]
        assert b"caller-only-token" not in journal_path.read_bytes()
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_expect_continue_is_rejected_and_recorded_as_not_attempted(tmp_path):
    from http.client import HTTPConnection

    def responder(_request):
        return 200, {}, b"should not reach upstream"

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "expect-continue.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-expect-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    host_port = base.rsplit(":", 1)
    conn = HTTPConnection(host_port[0].removeprefix("http://"), int(host_port[1]), timeout=3)
    try:
        conn.putrequest("POST", "/v1/chat/completions")
        conn.putheader("Content-Length", "100")
        conn.putheader("Expect", "100-continue")
        conn.endheaders()
        response = conn.getresponse()
        assert response.status == 417
        assert upstream.observed == []
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "not_attempted"
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        conn.close()
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_committed_model_gateway_example_validates():
    from pathlib import Path

    example = Path(__file__).resolve().parents[1] / "examples" / "capture-proxy-model.json"
    config = CaptureProxyConfig.load(example)
    assert config.listen_host == "127.0.0.1"
    assert config.listen_port == 8091
    assert config.max_active_connections == 8
    assert config.max_concurrent_requests == 2
    assert config.max_total_buffer_bytes == 1024 * 1024 * 1024
    assert len(config.routes) == 1
    route = config.routes[0]
    assert route.prefix == "/v1"
    assert route.capture_type == "model_exchange"
    assert route.forward_authorization is False
    assert route.require_bearer_env == "NOCA_EVIDENCE_PROXY_TOKEN"
    assert route.upstream_bearer_env == "OPENAI_API_KEY"


def test_committed_controller_gateway_example_validates_with_fixture_credentials(tmp_path):
    import json
    import os
    from pathlib import Path

    example = Path(__file__).resolve().parents[1] / "examples" / "capture-proxy-controllers.json"
    raw = json.loads(example.read_text(encoding="utf-8"))
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    certificate = tmp_path / "listener-cert.pem"
    private_key = tmp_path / "listener-key.pem"
    ca_bundle = tmp_path / "controller-ca.pem"
    token_file = tmp_path / "capture-token"

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "target-vm.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("target-vm.test")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    certificate_bytes = cert.public_bytes(serialization.Encoding.PEM)
    key_bytes = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    certificate.write_bytes(certificate_bytes)
    ca_bundle.write_bytes(certificate_bytes)
    private_key.write_bytes(key_bytes)
    os.chmod(private_key, 0o600)
    _secure_windows_private_file(private_key)
    token_file.write_text("test-token\n", encoding="utf-8")
    os.chmod(token_file, 0o400)
    _secure_windows_private_file(token_file)
    raw["tls_certificate"] = str(certificate)
    raw["tls_private_key"] = str(private_key)
    for route in raw["routes"]:
        route["upstream_url"] = route["upstream_url"].replace(
            "target-vm.example.internal", "target-vm.test"
        )
        route["tls_server_name"] = "target-vm.test"
        route["tls_ca_file"] = str(ca_bundle)
        route["require_bearer_file"] = str(token_file)
        route["upstream_bearer_file"] = str(token_file)
    config = CaptureProxyConfig.from_dict(raw)
    assert config.listen_host == "0.0.0.0"
    assert config.listen_port == 8443
    assert config.max_active_connections == 16
    assert config.max_concurrent_requests == 4
    assert config.max_total_buffer_bytes == 1024 * 1024 * 1024
    assert config.tls_certificate == certificate
    assert {route.prefix for route in config.routes} == {
        "/computer", "/browser", "/terminal"
    }
    assert all(route.capture_type == "controller_exchange" for route in config.routes)
    assert all(route.forward_authorization is False for route in config.routes)
    assert all(route.require_bearer_file == token_file.resolve() for route in config.routes)
    assert all(route.upstream_bearer_file == token_file.resolve() for route in config.routes)
    config.validate_runtime()


def test_truncated_upstream_response_is_recorded_incomplete_and_never_released(tmp_path):
    class TruncatedHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", "10")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"part")
            self.wfile.flush()
            self.close_connection = True

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), TruncatedHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "truncated-response.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-truncated-response-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(
        base + "/v1/chat/completions",
        data=b'{"command":"test"}',
        method="POST",
    )
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(request, timeout=3)
        assert error.value.code == 502
        body = json.loads(error.value.read())
        assert body["error"] == "upstream_response_incomplete"
        assert body["outcome"] == "response_incomplete"
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "response_incomplete"
        assert record["event"]["http_status"] == 200
        assert record["event"]["response_bytes"] == 4
        assert record["event"]["response_sha256"] == hashlib.sha256(b"part").hexdigest()
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_gateway_rejects_nested_percent_encoded_traversal():
    from noca_evidence.gateway import _safe_request_path

    for path in (
        "/v1/%2e%2e/secrets",
        "/v1/%252e%252e/secrets",
        "/v1/%25252e%25252e/secrets",
        "/v1/%255c%255cserver/share",
        "/v1/%252f%252fexternal",
        "/v1/%25253fadmin",
        "/v1/%252523fragment",
        "/v1/%252f%252fexternal%252fpath",
    ):
        with pytest.raises(ValueError):
            _safe_request_path(path)


def test_gateway_enforces_aggregate_buffer_budget():
    with pytest.raises(ValueError, match="exceed max_total_buffer_bytes"):
        CaptureProxyConfig.from_dict({
            "listen_host": "127.0.0.1",
            "listen_port": 0,
            "max_request_bytes": 64 * 1024 * 1024,
            "max_response_bytes": 128 * 1024 * 1024,
            "max_concurrent_requests": 8,
            "max_total_buffer_bytes": 512 * 1024 * 1024,
            "routes": [{
                "name": "model-provider",
                "prefix": "/v1",
                "upstream_url": "http://127.0.0.1:9000",
                "capture_type": "model_exchange",
            }],
        })


def test_gateway_blocks_upstream_redirect_and_does_not_forward_location(tmp_path):
    def responder(_request):
        return 302, {
            "Content-Type": "text/plain",
            "Location": "https://direct-provider.example/private",
        }, b"redirect"

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "redirect.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-redirect-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(base + "/v1/chat/completions", data=b"{}", method="POST")
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(request, timeout=3)
        assert error.value.code == 502
        body = json.loads(error.value.read())
        assert body["error"] == "upstream_redirect_blocked"
        assert "Location" not in error.value.headers
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "response_received"
        assert record["event"]["http_status"] == 302
        assert record["event"]["response_sha256"] == hashlib.sha256(b"redirect").hexdigest()
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_gateway_preserves_head_content_length_without_body(tmp_path):
    def responder(_request):
        return 200, {"Content-Type": "application/json"}, b"representation-body"

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "head.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-head-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(base + "/v1/resource", method="HEAD")
    try:
        with urlopen(request, timeout=3) as response:
            assert response.status == 200
            assert response.headers["Content-Length"] == str(len(b"representation-body"))
            assert response.read() == b""
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "response_received"
        assert record["event"]["response_bytes"] == 0
        assert record["event"]["response_sha256"] == hashlib.sha256(b"").hexdigest()
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_duplicate_authorization_headers_are_rejected_before_forwarding(tmp_path, monkeypatch):
    from http.client import HTTPConnection
    from urllib.error import HTTPError

    def responder(_request):
        return 200, {}, b"not reached"

    upstream, upstream_thread = start_upstream(responder)
    monkeypatch.setenv("NOCA_PROXY_TOKEN", "expected-token")
    config = proxy_config(
        f"http://127.0.0.1:{upstream.server_port}",
        require_bearer_env="NOCA_PROXY_TOKEN",
    )
    journal_path = tmp_path / "duplicate-auth.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-duplicate-auth-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    host, port = base.removeprefix("http://").rsplit(":", 1)
    conn = HTTPConnection(host, int(port), timeout=3)
    try:
        conn.putrequest("POST", "/v1/chat/completions")
        conn.putheader("Content-Length", "2")
        conn.putheader("Authorization", "Bearer expected-token")
        conn.putheader("Authorization", "Bearer attacker-token")
        conn.endheaders()
        conn.send(b"{}")
        response = conn.getresponse()
        assert response.status == 401
        assert upstream.observed == []
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "not_attempted"
    finally:
        conn.close()
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_gateway_rejects_connection_limit_below_request_limit():
    with pytest.raises(ValueError, match="max_active_connections must be at least"):
        CaptureProxyConfig.from_dict({
            "listen_host": "127.0.0.1",
            "listen_port": 0,
            "max_concurrent_requests": 4,
            "max_active_connections": 2,
            "routes": [{
                "name": "model-provider",
                "prefix": "/v1",
                "upstream_url": "http://127.0.0.1:9000",
                "capture_type": "model_exchange",
            }],
        })


def test_gateway_bounds_active_connection_threads(tmp_path):
    from http.client import RemoteDisconnected

    release_upstream = threading.Event()
    upstream_entered = threading.Event()

    def responder(_request):
        upstream_entered.set()
        release_upstream.wait(timeout=3)
        return 200, {}, b"ok"

    upstream, upstream_thread = start_upstream(responder)
    config = CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": 0,
        "max_concurrent_requests": 1,
        "max_active_connections": 1,
        "timeout_seconds": 2,
        "routes": [{
            "name": "model-provider",
            "prefix": "/v1",
            "upstream_url": f"http://127.0.0.1:{upstream.server_port}",
            "capture_type": "model_exchange",
        }],
    })
    journal_path = tmp_path / "connection-bound.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-connection-bound-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    assert proxy.diagnostics.maxlen == 128
    first_result = {}

    def first_request():
        try:
            with urlopen(base + "/v1/first", timeout=4) as response:
                first_result["status"] = response.status
                first_result["body"] = response.read()
        except Exception as exc:
            first_result["error"] = type(exc).__name__

    first = threading.Thread(target=first_request, daemon=True)
    first.start()
    try:
        assert upstream_entered.wait(timeout=2)
        with pytest.raises((OSError, RemoteDisconnected)):
            urlopen(base + "/v1/second", timeout=1)
        assert len(upstream.observed) == 1
        assert proxy.rejected_connections == 1
    finally:
        release_upstream.set()
        first.join(timeout=4)
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)

    assert first_result == {"status": 200, "body": b"ok"}
    records = journal_path.read_text().splitlines()
    assert len(records) == 1
    assert verify_capture_journal(journal_path)["valid"] is True


@pytest.mark.parametrize("status_code", [204, 205, 304])
def test_gateway_does_not_forward_content_length_for_bodyless_statuses(tmp_path, status_code):
    def responder(_request):
        return status_code, {"Content-Type": "text/plain"}, b""

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / f"bodyless-{status_code}.jsonl"
    journal = CaptureJournal(journal_path, collector_id=f"proxy-bodyless-{status_code}")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(base + "/v1/resource", method="GET")
    try:
        if status_code == 304:
            with pytest.raises(HTTPError) as error:
                urlopen(request, timeout=3)
            response = error.value
        else:
            response = urlopen(request, timeout=3)
        with response:
            assert response.code == status_code
            assert "Content-Length" not in response.headers
            assert response.read() == b""
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "response_received"
        assert record["event"]["response_bytes"] == 0
        assert record["event"]["response_sha256"] == hashlib.sha256(b"").hexdigest()
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_gateway_blocks_unsolicited_informational_upstream_response(tmp_path):
    def responder(_request):
        return 103, {"Link": "</style.css>; rel=preload"}, b""

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "informational.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-informational-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(base + "/v1/resource", data=b"{}", method="POST")
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(request, timeout=3)
        assert error.value.code == 502
        body = json.loads(error.value.read())
        assert body["error"] == "upstream_informational_response_blocked"
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["http_status"] == 103
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_loopback_health_reports_bounded_capacity_without_journaling(tmp_path):
    upstream, upstream_thread = start_upstream(lambda _request: (200, {}, b"ok"))
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "health.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-health-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    try:
        with urlopen(base + "/health", timeout=3) as response:
            payload = json.loads(response.read())
        assert payload["status"] == "ok"
        assert payload["rejected_connections"] == 0
        assert payload["diagnostic_records_retained"] == 0
        assert payload["diagnostic_retention_limit"] == 128
        assert "token" not in json.dumps(payload).lower()
        assert not journal_path.read_bytes()
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


@pytest.mark.skipif(os.name == "nt", reason="Windows uses explicit DACL validation")
def test_listener_private_key_rejects_group_or_other_permissions(tmp_path):
    import os

    certificate = tmp_path / "listener-cert.pem"
    private_key = tmp_path / "listener-key.pem"
    certificate.write_text("not-parsed-during-config-load", encoding="utf-8")
    private_key.write_text("not-parsed-during-config-load", encoding="utf-8")
    os.chmod(private_key, 0o644)
    with pytest.raises(ValueError, match="tls_private_key permissions"):
        CaptureProxyConfig.from_dict({
            "listen_host": "0.0.0.0",
            "listen_port": 8443,
            "tls_certificate": str(certificate),
            "tls_private_key": str(private_key),
            "routes": [{
                "name": "computer",
                "prefix": "/computer",
                "upstream_url": "https://127.0.0.1:8000",
                "capture_type": "controller_exchange",
                "require_bearer_env": "CAPTURE_TOKEN",
            }],
        })


def test_listener_tls_files_reject_symlinks(tmp_path):
    certificate = tmp_path / "certificate.pem"
    key = tmp_path / "key.pem"
    certificate.write_text("certificate", encoding="utf-8")
    key.write_text("private key", encoding="utf-8")
    import os
    os.chmod(key, 0o600)
    _secure_windows_private_file(key)
    cert_link = tmp_path / "certificate-link.pem"
    cert_link.symlink_to(certificate)
    with pytest.raises(ValueError, match="tls_certificate must be a regular non-symlink"):
        CaptureProxyConfig.from_dict({
            "listen_host": "127.0.0.1",
            "listen_port": 8443,
            "tls_certificate": str(cert_link),
            "tls_private_key": str(key),
            "routes": [{
                "name": "computer",
                "prefix": "/computer",
                "upstream_url": "https://127.0.0.1:8000",
                "capture_type": "controller_exchange",
            }],
        })


def test_check_config_rejects_invalid_listener_certificate_material(tmp_path):
    import os

    certificate = tmp_path / "bad-cert.pem"
    private_key = tmp_path / "bad-key.pem"
    certificate.write_text("not a PEM certificate", encoding="utf-8")
    private_key.write_text("not a PEM private key", encoding="utf-8")
    os.chmod(private_key, 0o600)
    _secure_windows_private_file(private_key)
    config = CaptureProxyConfig.from_dict({
        "listen_host": "0.0.0.0",
        "listen_port": 8443,
        "tls_certificate": str(certificate),
        "tls_private_key": str(private_key),
        "routes": [{
            "name": "computer",
            "prefix": "/computer",
            "upstream_url": "https://127.0.0.1:8000",
            "capture_type": "controller_exchange",
            "require_bearer_env": "CAPTURE_TOKEN",
        }],
    })
    with pytest.raises(ValueError, match="listener certificate and private key could not be loaded"):
        config.validate_runtime()


def test_check_config_rejects_invalid_upstream_ca_bundle(tmp_path):
    ca_file = tmp_path / "invalid-ca.pem"
    ca_file.write_text("not a certificate bundle", encoding="utf-8")
    config = CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": 0,
        "routes": [{
            "name": "model-provider",
            "prefix": "/v1",
            "upstream_url": "https://provider.example.test",
            "capture_type": "model_exchange",
            "tls_ca_file": str(ca_file),
        }],
    })
    with pytest.raises(ValueError, match="upstream CA bundle for route model-provider could not be loaded"):
        config.validate_runtime()


def test_gateway_bind_failure_leaves_empty_journal_for_operator_review(tmp_path):
    import socket

    blocker = socket.socket()
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    occupied_port = blocker.getsockname()[1]
    config = CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": occupied_port,
        "routes": [{
            "name": "model-provider",
            "prefix": "/v1",
            "upstream_url": "http://127.0.0.1:9000",
            "capture_type": "model_exchange",
        }],
    })
    journal_path = tmp_path / "startup-failure.jsonl"
    try:
        with pytest.raises(OSError):
            serve_capture_proxy(
                config,
                journal_path,
                collector_id="startup-failure-collector",
            )
        assert journal_path.exists()
        assert journal_path.read_bytes() == b""
    finally:
        blocker.close()


def test_gateway_startup_failure_does_not_unlink_replaced_empty_journal(
    tmp_path, monkeypatch
):
    import noca_evidence.gateway as gateway

    config = CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": 0,
        "routes": [{
            "name": "model-provider",
            "prefix": "/v1",
            "upstream_url": "http://127.0.0.1:9000",
            "capture_type": "model_exchange",
        }],
    })
    journal_path = tmp_path / "replaced-startup-failure.jsonl"

    def replace_then_fail(_config, journal):
        journal.path.unlink()
        journal.path.write_bytes(b"")
        raise OSError("simulated bind failure after path replacement")

    monkeypatch.setattr(gateway, "create_capture_proxy_server", replace_then_fail)

    with pytest.raises(OSError, match="simulated bind failure"):
        serve_capture_proxy(
            config,
            journal_path,
            collector_id="replaced-startup-failure-collector",
        )

    assert journal_path.exists()
    assert journal_path.read_bytes() == b""


def test_gateway_startup_failure_never_removes_nonempty_existing_journal(tmp_path):
    import socket

    blocker = socket.socket()
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    occupied_port = blocker.getsockname()[1]
    config = CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": occupied_port,
        "routes": [{
            "name": "model-provider",
            "prefix": "/v1",
            "upstream_url": "http://127.0.0.1:9000",
            "capture_type": "model_exchange",
        }],
    })
    journal_path = tmp_path / "existing-nonempty.jsonl"
    original = b"preserve existing evidence\n"
    journal_path.write_bytes(original)
    try:
        with pytest.raises(FileExistsError):
            serve_capture_proxy(
                config,
                journal_path,
                collector_id="existing-evidence-collector",
            )
        assert journal_path.read_bytes() == original
    finally:
        blocker.close()


def test_gateway_rejects_invalid_tls_server_names():
    with pytest.raises(ValueError, match="tls_server_name must be a valid DNS name"):
        CaptureProxyConfig.from_dict({
            "listen_host": "127.0.0.1",
            "listen_port": 0,
            "routes": [{
                "name": "pinned-upstream",
                "prefix": "/computer",
                "upstream_url": "https://controller.example.test:8000",
                "capture_type": "controller_exchange",
                "connect_host": "127.0.0.1",
                "tls_server_name": "controller.example.test/../../escape",
            }],
        })


def test_unsupported_expect_header_is_rejected_and_recorded(tmp_path):
    from http.client import HTTPConnection

    def responder(_request):
        return 200, {}, b"must not reach upstream"

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "unknown-expect.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-unknown-expect-test")
    proxy, proxy_thread, base = start_proxy(config, journal)
    host, port = base.removeprefix("http://").rsplit(":", 1)
    conn = HTTPConnection(host, int(port), timeout=3)
    try:
        conn.putrequest("POST", "/v1/chat/completions")
        conn.putheader("Content-Length", "0")
        conn.putheader("Expect", "something-else")
        conn.endheaders()
        response = conn.getresponse()
        assert response.status == 417
        assert json.loads(response.read())["error"] == "expectation_not_supported"
        assert upstream.observed == []
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "not_attempted"
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        conn.close()
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_gateway_rejects_duplicate_host_headers_before_forwarding(tmp_path):
    from http.client import HTTPConnection

    upstream, upstream_thread = start_upstream(lambda _request: (200, {}, b"not reached"))
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "duplicate-host.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-duplicate-host")
    proxy, proxy_thread, base = start_proxy(config, journal)
    host, port = base.removeprefix("http://").rsplit(":", 1)
    conn = HTTPConnection(host, int(port), timeout=3)
    try:
        conn.putrequest("POST", "/v1/chat/completions", skip_host=True)
        conn.putheader("Host", "first.example")
        conn.putheader("Host", "second.example")
        conn.putheader("Content-Length", "2")
        conn.endheaders()
        conn.send(b"{}")
        response = conn.getresponse()
        assert response.status == 400
        assert json.loads(response.read())["error"] == "invalid_host_header"
        assert upstream.observed == []
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "not_attempted"
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        conn.close()
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_gateway_combines_duplicate_connection_tokens_before_forwarding(tmp_path):
    from http.client import HTTPConnection

    upstream, upstream_thread = start_upstream(lambda _request: (200, {}, b"ok"))
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "connection-tokens.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-connection-tokens")
    proxy, proxy_thread, base = start_proxy(config, journal)
    host, port = base.removeprefix("http://").rsplit(":", 1)
    conn = HTTPConnection(host, int(port), timeout=3)
    try:
        conn.putrequest("POST", "/v1/chat/completions")
        conn.putheader("Connection", "X-Secret")
        conn.putheader("Connection", "keep-alive")
        conn.putheader("X-Secret", "must-not-cross-proxy")
        conn.putheader("Content-Length", "2")
        conn.endheaders()
        conn.send(b"{}")
        response = conn.getresponse()
        assert response.status == 200
        assert response.read() == b"ok"
        assert len(upstream.observed) == 1
        forwarded = {key.lower(): value for key, value in upstream.observed[0]["headers"].items()}
        assert "x-secret" not in forwarded
        assert "connection" in forwarded
        assert forwarded["connection"].lower() == "close"
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        conn.close()
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_gateway_rejects_duplicate_transfer_encoding_even_when_first_value_is_empty(tmp_path):
    from http.client import HTTPConnection

    upstream, upstream_thread = start_upstream(lambda _request: (200, {}, b"must-not-reach"))
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "duplicate-transfer-encoding.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-duplicate-transfer-encoding")
    proxy, proxy_thread, base = start_proxy(config, journal)
    host, port = base.removeprefix("http://").rsplit(":", 1)
    conn = HTTPConnection(host, int(port), timeout=3)
    try:
        conn.putrequest("POST", "/v1/chat/completions")
        conn.putheader("Transfer-Encoding", "")
        conn.putheader("Transfer-Encoding", "chunked")
        conn.putheader("Content-Length", "2")
        conn.endheaders()
        conn.send(b"{}")
        response = conn.getresponse()
        assert response.status == 501
        assert json.loads(response.read())["error"] == "transfer_encoding_not_supported"
        assert upstream.observed == []
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "not_attempted"
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        conn.close()
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


@pytest.mark.parametrize("raw_length", ["+2", "-0", "2.0", "²"])
def test_gateway_rejects_non_decimal_content_length_values(tmp_path, raw_length):
    from http.client import HTTPConnection

    upstream, upstream_thread = start_upstream(lambda _request: (200, {}, b"must-not-reach"))
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "invalid-content-length.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-invalid-content-length")
    proxy, proxy_thread, base = start_proxy(config, journal)
    host, port = base.removeprefix("http://").rsplit(":", 1)
    conn = HTTPConnection(host, int(port), timeout=3)
    try:
        conn.putrequest("POST", "/v1/chat/completions")
        conn.putheader("Content-Length", raw_length)
        conn.endheaders()
        if raw_length == "+2":
            conn.send(b"{}")
        response = conn.getresponse()
        assert response.status == 400
        assert json.loads(response.read())["error"] == "invalid_content_length"
        assert upstream.observed == []
        record = json.loads(journal_path.read_text().splitlines()[0])
        assert record["event"]["outcome"] == "not_attempted"
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        conn.close()
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_gateway_does_not_forward_invalid_upstream_header_names(tmp_path):
    def responder(_request):
        return 200, {
            "Content-Type": "text/plain",
            "Bad Header": "must-not-reach-client",
        }, b"ok"

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "invalid-upstream-header.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-invalid-upstream-header")
    proxy, proxy_thread, base = start_proxy(config, journal)
    try:
        with urlopen(base + "/v1/resource", timeout=3) as response:
            assert response.status == 200
            assert response.headers["Content-Type"] == "text/plain"
            assert "Bad Header" not in response.headers
            assert response.read() == b"ok"
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_proxy_forwards_safe_request_id_and_rate_limits_but_drops_unknown_x_headers(tmp_path):
    def responder(_request):
        return 200, {
            "Content-Type": "application/json",
            "X-Request-ID": "safe-request-123",
            "X-RateLimit-Limit": "100",
            "X-RateLimit-Remaining": "99",
            "X-Internal-Token": "do-not-leak-this",
            "X-Api-Key": "also-secret",
            "Set-Cookie": "session=private-cookie; HttpOnly; Secure",
        }, b'{"ok":true}'

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "response-header-policy.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-response-header-policy")
    proxy, proxy_thread, base = start_proxy(config, journal)
    try:
        with urlopen(base + "/v1/health", timeout=3) as response:
            assert response.status == 200
            assert response.headers["X-Request-ID"] == "safe-request-123"
            assert response.headers["X-RateLimit-Limit"] == "100"
            assert response.headers["X-RateLimit-Remaining"] == "99"
            assert "X-Internal-Token" not in response.headers
            assert "X-Api-Key" not in response.headers
            assert response.headers.get_all("Set-Cookie") is None
        assert b"do-not-leak-this" not in journal_path.read_bytes()
        assert b"also-secret" not in journal_path.read_bytes()
        assert b"private-cookie" not in journal_path.read_bytes()
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_gateway_serves_verified_https_and_proxies_to_upstream(tmp_path):
    import os
    import ssl
    import ipaddress
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    def responder(_request):
        return 200, {"Content-Type": "application/json"}, b'{"tls":true}'

    upstream, upstream_thread = start_upstream(responder)
    cert_path = tmp_path / "gateway-cert.pem"
    key_path = tmp_path / "gateway-key.pem"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
    key_bytes = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    cert_path.write_bytes(cert_bytes)
    key_path.write_bytes(key_bytes)
    os.chmod(key_path, 0o600)
    _secure_windows_private_file(key_path)

    config = CaptureProxyConfig.from_dict({
        "listen_host": "127.0.0.1",
        "listen_port": 0,
        "tls_certificate": str(cert_path),
        "tls_private_key": str(key_path),
        "routes": [{
            "name": "model-provider",
            "prefix": "/v1",
            "upstream_url": f"http://127.0.0.1:{upstream.server_port}",
            "capture_type": "model_exchange",
            "strip_prefix": False,
        }],
    })
    journal_path = tmp_path / "tls-gateway.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-tls-e2e")
    proxy = create_capture_proxy_server(config, journal)
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()
    try:
        trust = ssl.create_default_context(cafile=str(cert_path))
        host, port = proxy.server_address[:2]
        with urlopen(
            f"https://{host}:{port}/v1/health",
            context=trust,
            timeout=3,
        ) as response:
            assert response.status == 200
            assert json.loads(response.read()) == {"tls": True}
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_gateway_strips_inbound_credentials_cookies_and_forwarded_identity_headers(tmp_path):
    def responder(_request):
        return 200, {"Content-Type": "application/json"}, b'{"ok":true}'

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "sensitive-request-headers.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-sensitive-request-headers")
    proxy, proxy_thread, base = start_proxy(config, journal)
    request = Request(
        base + "/v1/chat/completions",
        data=b"{}",
        headers={
            "Content-Type": "application/json",
            "X-API-Key": "private-api-key-value",
            "Api-Key": "private-api-key-value-2",
            "X-Goog-Api-Key": "private-google-key",
            "X-Access-Token": "private-access-token",
            "X-Auth-Token": "private-auth-token",
            "X-Session-Token": "private-session-token",
            "Cookie": "session=private-cookie",
            "Forwarded": "for=203.0.113.8;proto=https",
            "X-Forwarded-For": "203.0.113.8",
            "X-Forwarded-Host": "attacker.example",
            "X-Forwarded-Proto": "https",
            "X-Real-IP": "203.0.113.8",
            "X-Authenticated-User": "admin@example.test",
            "X-Remote-User": "root",
            "X-Envoy-External-Address": "203.0.113.9",
            "CF-Connecting-IP": "203.0.113.10",
            "True-Client-IP": "203.0.113.11",
            "X-Task-ID": "trusted-task-spoof",
            "X-Run-ID": "trusted-run-spoof",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=3) as response:
            assert response.status == 200
            assert json.loads(response.read()) == {"ok": True}
        forwarded = {key.lower(): value for key, value in upstream.observed[0]["headers"].items()}
        for name in (
            "x-api-key", "api-key", "x-goog-api-key", "x-access-token",
            "x-auth-token", "x-session-token", "cookie", "forwarded",
            "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
            "x-authenticated-user", "x-remote-user", "x-envoy-external-address",
            "cf-connecting-ip", "true-client-ip", "x-task-id", "x-run-id",
        ):
            assert name not in forwarded
        assert forwarded["content-type"] == "application/json"
        raw_journal = journal_path.read_bytes()
        for secret in (
            b"private-api-key-value", b"private-api-key-value-2",
            b"private-google-key", b"private-access-token",
            b"private-auth-token", b"private-session-token", b"private-cookie",
            b"203.0.113.8", b"attacker.example", b"admin@example.test",
            b"trusted-task-spoof", b"trusted-run-spoof",
        ):
            assert secret not in raw_journal
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_connection_header_cannot_nominate_identity_header_for_upstream_forwarding(tmp_path):
    from http.client import HTTPConnection

    def responder(_request):
        return 200, {"Content-Type": "text/plain"}, b"ok"

    upstream, upstream_thread = start_upstream(responder)
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "connection-nominated-header.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-connection-nominated-header")
    proxy, proxy_thread, base = start_proxy(config, journal)
    host, port = base.removeprefix("http://").rsplit(":", 1)
    conn = HTTPConnection(host, int(port), timeout=3)
    try:
        conn.putrequest("GET", "/v1/health")
        conn.putheader("Connection", "X-Authenticated-User, X-Task-ID")
        conn.putheader("X-Authenticated-User", "spoofed-admin")
        conn.putheader("X-Task-ID", "spoofed-task")
        conn.endheaders()
        response = conn.getresponse()
        assert response.status == 200
        assert response.read() == b"ok"
        forwarded = {key.lower() for key in upstream.observed[0]["headers"]}
        assert "x-authenticated-user" not in forwarded
        assert "x-task-id" not in forwarded
        assert upstream.observed[0]["headers"]["Connection"].lower() == "close"
        assert b"spoofed-admin" not in journal_path.read_bytes()
        assert b"spoofed-task" not in journal_path.read_bytes()
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        conn.close()
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)



def test_short_upstream_body_with_content_length_is_incomplete_and_never_delivered(tmp_path):
    class TruncatedHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            return

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", "10")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"part")
            self.wfile.flush()
            self.close_connection = True

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), TruncatedHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "truncated-response.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-truncated-response")
    proxy, proxy_thread, base = start_proxy(config, journal)
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(base + "/v1/truncated", timeout=3)
        assert error.value.code == 502
        error_body = error.value.read()
        assert b"part" not in error_body
        payload = json.loads(error_body)
        assert payload["error"] == "upstream_response_incomplete"
        assert payload["outcome"] == "response_incomplete"
        record = json.loads(journal_path.read_text(encoding="utf-8").splitlines()[0])
        event = record["event"]
        assert event["outcome"] == "response_incomplete"
        assert event["response_bytes"] == 4
        assert event["response_sha256"] == hashlib.sha256(b"part").hexdigest()
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)

@pytest.mark.parametrize("raw_value", ["+2", "-0", "2.0", "²", "1_0", "", "\u00a02048", "2048\u00a0", "\u20032048"])
def test_upstream_content_length_requires_ascii_decimal_digits(raw_value):
    import http.client
    from noca_evidence.gateway import _parse_upstream_content_length

    with pytest.raises(http.client.HTTPException, match="invalid upstream Content-Length"):
        _parse_upstream_content_length([raw_value])


def test_upstream_content_length_rejects_duplicate_fields():
    import http.client
    from noca_evidence.gateway import _parse_upstream_content_length

    with pytest.raises(http.client.HTTPException, match="ambiguous upstream Content-Length"):
        _parse_upstream_content_length(["2", "2"])


def test_upstream_content_length_rejects_transfer_encoding_conflict():
    import http.client
    from noca_evidence.gateway import _parse_upstream_content_length

    with pytest.raises(http.client.HTTPException, match="conflicting upstream response framing"):
        _parse_upstream_content_length(["2"], has_transfer_encoding=True)


def test_upstream_content_length_accepts_valid_optional_whitespace():
    from noca_evidence.gateway import _parse_upstream_content_length

    assert _parse_upstream_content_length([" 2048 "]) == 2048
    assert _parse_upstream_content_length([]) is None


def test_gateway_rejects_non_ows_whitespace_in_upstream_content_length(tmp_path):
    upstream, upstream_thread = start_upstream(
        lambda _request: (200, {"Content-Length": "\u00a02"}, b"ok")
    )
    config = proxy_config(f"http://127.0.0.1:{upstream.server_port}")
    journal_path = tmp_path / "non-ows-upstream-content-length.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-non-ows-content-length")
    proxy, proxy_thread, base = start_proxy(config, journal)
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(base + "/v1/resource", timeout=3)
        assert error.value.code == 502
        payload = json.loads(error.value.read())
        assert payload["error"] == "upstream_response_incomplete"
        assert payload["outcome"] == "response_incomplete"
        record = json.loads(journal_path.read_text(encoding="utf-8").splitlines()[0])
        assert record["event"]["outcome"] == "response_incomplete"
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)


def test_gateway_rejects_transfer_encoding_and_content_length_from_raw_upstream(tmp_path):
    import socketserver

    class RawResponseHandler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(2)
            received = bytearray()
            while b"\r\n\r\n" not in received:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                received.extend(chunk)
            self.request.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Content-Length: 2\r\n"
                b"Connection: close\r\n"
                b"\r\n"
                b"2\r\nok\r\n"
                b"0\r\n\r\n"
            )

    upstream = socketserver.ThreadingTCPServer(("127.0.0.1", 0), RawResponseHandler)
    upstream.daemon_threads = True
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()

    config = proxy_config(f"http://127.0.0.1:{upstream.server_address[1]}")
    journal_path = tmp_path / "conflicting-upstream-framing.jsonl"
    journal = CaptureJournal(journal_path, collector_id="proxy-conflicting-framing")
    proxy, proxy_thread, base = start_proxy(config, journal)
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(base + "/v1/resource", timeout=3)
        assert error.value.code == 502
        payload = json.loads(error.value.read())
        assert payload["error"] == "upstream_response_incomplete"
        assert payload["outcome"] == "response_incomplete"

        record = json.loads(journal_path.read_text(encoding="utf-8").splitlines()[0])
        assert record["event"]["outcome"] == "response_incomplete"
        assert record["event"]["http_status"] == 200
        assert verify_capture_journal(journal_path)["valid"] is True
    finally:
        stop_server(proxy, proxy_thread)
        stop_server(upstream, upstream_thread)

@pytest.mark.parametrize(
    "addresses",
    [
        ["10.0.0.8"],
        ["93.184.216.34", "169.254.169.254"],
        ["127.0.0.1"],
        ["::1"],
    ],
)
def test_https_upstream_resolution_rejects_non_public_addresses(monkeypatch, addresses):
    import socket
    from noca_evidence.gateway import _resolve_upstream_address

    def fake_getaddrinfo(_host, port, *, type):
        return [
            (socket.AF_INET6 if ":" in address else socket.AF_INET, type, 0, "", (address, port))
            for address in addresses
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(OSError, match="outside its permitted address scope"):
        _resolve_upstream_address("provider.example", 443, allow_loopback=False)


def test_https_upstream_resolution_returns_pinned_public_address(monkeypatch):
    import socket
    from noca_evidence.gateway import _resolve_upstream_address

    def fake_getaddrinfo(_host, port, *, type):
        return [
            (socket.AF_INET, type, 0, "", ("93.184.216.34", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert _resolve_upstream_address(
        "provider.example", 443, allow_loopback=False
    ) == "93.184.216.34"


def test_http_upstream_resolution_allows_only_loopback(monkeypatch):
    import socket
    from noca_evidence.gateway import _resolve_upstream_address

    def fake_getaddrinfo(_host, port, *, type):
        return [
            (socket.AF_INET, type, 0, "", ("127.0.0.1", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert _resolve_upstream_address(
        "localhost", 8080, allow_loopback=True
    ) == "127.0.0.1"

@pytest.mark.parametrize("value", ["safe\r\nInjected: yes", "bad\x00value", "bad\x7fvalue", "snowman-\u2603"])
def test_response_header_values_reject_controls_and_non_field_octets(value):
    from noca_evidence.gateway import _HEADER_VALUE

    assert _HEADER_VALUE.fullmatch(value) is None


def test_response_header_values_accept_http_field_octets():
    from noca_evidence.gateway import _HEADER_VALUE

    assert _HEADER_VALUE.fullmatch("text/plain; charset=utf-8")
    assert _HEADER_VALUE.fullmatch("tab\tseparated")
    assert _HEADER_VALUE.fullmatch("latin1-\xff")

@pytest.mark.skipif(__import__("os").name == "nt", reason="POSIX permission and change-time validation")
def test_secret_file_reader_rejects_permissions_changed_during_read(tmp_path, monkeypatch):
    import os
    import stat
    import noca_evidence.gateway as gateway

    secret = tmp_path / "secret-token"
    secret.write_text("stable-token\n", encoding="utf-8")
    os.chmod(secret, 0o600)
    assert gateway._read_secret_file(secret) == "stable-token"

    original_fstat = os.fstat
    calls = 0

    class BroadenedPermissions:
        def __init__(self, metadata):
            self._metadata = metadata
            self.st_mode = metadata.st_mode | stat.S_IRGRP

        def __getattr__(self, name):
            return getattr(self._metadata, name)

    def report_broadened_permissions(descriptor):
        nonlocal calls
        metadata = original_fstat(descriptor)
        calls += 1
        if calls == 2:
            return BroadenedPermissions(metadata)
        return metadata

    monkeypatch.setattr(gateway.os, "fstat", report_broadened_permissions)
    assert gateway._read_secret_file(secret) == ""
    assert calls == 2

@pytest.mark.skipif(__import__("os").name != "nt", reason="Windows handle change-time validation")
def test_secret_file_reader_rejects_windows_change_time_drift(tmp_path, monkeypatch):
    import noca_evidence.gateway as gateway
    import noca_evidence.windows_acl as windows_acl

    secret = tmp_path / "windows-secret-token"
    secret.write_text("stable-token\n", encoding="utf-8")
    _secure_windows_private_file(secret)
    values = iter((100, 101))
    calls = []

    def drifting_change_time(descriptor):
        calls.append(descriptor)
        return next(values)

    monkeypatch.setattr(windows_acl, "get_file_change_time_fd", drifting_change_time)
    assert gateway._read_secret_file(secret) == ""
    assert len(calls) == 2

@pytest.mark.skipif(__import__("os").name == "nt", reason="POSIX FIFO regression")
def test_secret_file_reader_rejects_fifo_without_blocking(tmp_path):
    import os
    from noca_evidence.gateway import _read_secret_file

    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO creation is unavailable")
    fifo = tmp_path / "secret.pipe"
    try:
        os.mkfifo(fifo, 0o600)
    except (OSError, NotImplementedError):
        pytest.skip("FIFO creation is unavailable")

    assert _read_secret_file(fifo) == ""
