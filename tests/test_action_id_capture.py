import pytest

from noca_evidence.collector import CaptureJournal, normalize_capture_journal, verify_capture_journal


def test_capture_journal_preserves_host_minted_action_id(tmp_path):
    path = tmp_path / "actions.jsonl"
    journal = CaptureJournal(path, collector_id="action-id-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="terminal-controller",
        method="POST",
        path="/execute",
        request_body=b"request",
        response_body=b"response",
        outcome="response_received",
        status_code=200,
        correlation_id="task-link-1",
        action_id="host-action-0001",
    )

    verified = verify_capture_journal(path)
    assert verified["valid"] is True

    _, events, _ = normalize_capture_journal(path, run_id="test-run")
    observation = events[1]["payload"]["collector_record"]["event"]
    assert observation["action_id"] == "host-action-0001"
    assert observation["correlation_id"] == "task-link-1"


@pytest.mark.parametrize("action_id", ["", "contains space", "bad/value", "x\nforged"])
def test_capture_journal_rejects_malformed_action_id(tmp_path, action_id):
    journal = CaptureJournal(tmp_path / "invalid.jsonl", collector_id="invalid-action-id")
    with pytest.raises(ValueError, match="action_id"):
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="terminal-controller",
            method="POST",
            path="/execute",
            request_body=b"request",
            response_body=b"response",
            outcome="response_received",
            status_code=200,
            action_id=action_id,
        )
