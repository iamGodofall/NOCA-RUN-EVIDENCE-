import hashlib
import json

import pytest

from noca_evidence.collector import CaptureJournal, verify_capture_journal


def test_capture_journal_records_digests_without_payloads(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-test")
    request = b'{"prompt":"sensitive text"}'
    response = b'{"ok":true}'
    record = journal.append_exchange(
        capture_type="controller_exchange",
        boundary="terminal-controller",
        method="POST",
        path="/v1/execute?access_token=must-not-be-stored",
        request_body=request,
        response_body=response,
        outcome="response_received",
        status_code=200,
        correlation_id="task-123",
        target_label="test-vm",
        elapsed_ns=1234,
    )

    raw = path.read_bytes()
    assert request not in raw
    assert response not in raw
    assert b"access_token" not in raw
    stored = json.loads(raw)
    assert stored["event"]["path"] == "/v1/execute"
    assert stored["event"]["request_sha256"] == hashlib.sha256(request).hexdigest()
    assert stored["event"]["response_sha256"] == hashlib.sha256(response).hexdigest()
    assert stored["event"]["provenance"] == "observed"
    assert record["sequence"] == 0
    assert verify_capture_journal(path)["valid"] is True


def test_capture_journal_distinguishes_transport_error(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-test")
    journal.append_exchange(
        capture_type="model_exchange",
        boundary="model-router",
        method="POST",
        path="/v1/chat/completions",
        request_body=b"request",
        response_body=None,
        outcome="transport_error",
    )
    result = verify_capture_journal(path)
    assert result["valid"] is True
    record = json.loads(path.read_text())
    assert record["event"]["http_status"] is None
    assert record["event"]["response_sha256"] is None
    assert record["event"]["response_bytes"] is None


def test_capture_journal_sequences_and_chains_records(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-test")
    for index in range(3):
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="browser-controller",
            method="GET",
            path=f"/page/{index}",
            request_body=None,
            response_body=b"",
            outcome="response_received",
            status_code=204,
        )
    result = verify_capture_journal(path)
    assert result["valid"] is True
    assert result["record_count"] == 3
    assert result["collector_authenticity"] == "not_established"


def test_tampered_capture_record_is_rejected(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="computer-controller",
        method="POST",
        path="/click",
        request_body=b"{}",
        response_body=b"{}",
        outcome="response_received",
        status_code=200,
    )
    record = json.loads(path.read_text())
    record["event"]["http_status"] = 201
    path.write_text(json.dumps(record) + "\n")
    result = verify_capture_journal(path)
    assert result["valid"] is False
    assert any("hash mismatch" in error for error in result["errors"])


def test_duplicate_json_keys_are_rejected(tmp_path):
    path = tmp_path / "capture.jsonl"
    path.write_text('{"collector_id":"x","collector_id":"y"}\n')
    result = verify_capture_journal(path)
    assert result["valid"] is False
    assert any("duplicate object key" in error for error in result["errors"])


def test_journal_refuses_existing_file_to_avoid_unverified_append(tmp_path):
    path = tmp_path / "capture.jsonl"
    path.write_text("untrusted prior content\n")
    with pytest.raises(FileExistsError):
        CaptureJournal(path, collector_id="collector-test")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"outcome": "response_received", "status_code": None, "response_body": b""},
        {"outcome": "transport_error", "status_code": 503, "response_body": None},
        {"outcome": "response_received", "status_code": 200, "response_body": None},
    ],
)
def test_invalid_exchange_outcome_combinations_rejected(tmp_path, kwargs):
    journal = CaptureJournal(tmp_path / "capture.jsonl", collector_id="collector-test")
    with pytest.raises(ValueError):
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="controller",
            method="POST",
            path="/execute",
            request_body=b"",
            **kwargs,
        )


def test_invalid_path_and_capture_type_rejected(tmp_path):
    journal = CaptureJournal(tmp_path / "capture.jsonl", collector_id="collector-test")
    common = dict(
        boundary="controller",
        method="POST",
        request_body=b"",
        response_body=b"",
        outcome="response_received",
        status_code=200,
    )
    with pytest.raises(ValueError):
        journal.append_exchange(capture_type="controller_exchange", path="//evil.test/path", **common)
    with pytest.raises(ValueError):
        journal.append_exchange(capture_type="approval_decision", path="/approve", **common)
