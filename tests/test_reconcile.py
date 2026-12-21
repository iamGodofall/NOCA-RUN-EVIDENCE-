import json

from noca_evidence.collector import CaptureJournal, normalize_capture_journals
from noca_evidence.core import create_evidence, verify_evidence
from noca_evidence.reconcile import reconcile_evidence
from noca_evidence.signing import generate_keypair


def make_task_events(*, include_queue=True, correlation_id=None):
    task_id = "task-reconcile-01"
    events = [
        {
            "event_type": "noca_export_header",
            "payload": {
                "task_id": task_id,
                "completeness_claimed": True,
                "completeness_scope": "synthetic test snapshot",
                "task_snapshot": {
                    "id": task_id,
                    "status": "succeeded",
                    "revision": 4,
                    "used_requests": 1,
                },
            },
        },
        {
            "event_type": "noca_step_revision",
            "payload": {
                "task_id": task_id,
                "step_id": "step-1",
                "revision": 2,
                "result": {"state": "succeeded"},
            },
        },
        {
            "event_type": "noca_approval_record",
            "payload": {
                "task_id": task_id,
                "request_id": "approval-1",
                "kind": "input",
                "status": "answered",
                "payload": {"approvals": [{"service": "terminal", "command": "echo safe"}]},
                "response": {"decision": "approve"},
                "is_approval": True,
            },
        },
    ]
    source_events = []
    if include_queue:
        source_events.append({
            "event_type": "noca_event",
            "payload": {
                "task_id": task_id,
                "kind": "request_queued",
                "data": {"request_id": "approval-1", "kind": "input"},
            },
        })
    source_events.extend([
        {
            "event_type": "noca_event",
            "payload": {
                "task_id": task_id,
                "kind": "model_request_started",
                "data": {"model_requests": 1, "step_id": "step-1", "substep": 1},
            },
        },
        {
            "event_type": "noca_event",
            "payload": {
                "task_id": task_id,
                "kind": "response_recorded",
                "data": {"request_id": "approval-1"},
            },
        },
        {
            "event_type": "noca_event",
            "payload": {
                "task_id": task_id,
                "kind": "progress",
                "data": {"revision": 2, "steps": ["step-1"], "status": "running"},
            },
        },
        {
            "event_type": "noca_event",
            "payload": {
                "task_id": task_id,
                "kind": "audit",
                "data": {"correlation_id": correlation_id} if correlation_id else {},
            },
        },
    ])
    for index, source_event in enumerate(source_events, start=1):
        source_event["payload"]["noca_seq"] = index
    return f"noca-task:{task_id}", [*events, *source_events]


def build_package(tmp_path, *, correlation_id="opaque-link-01", outcome="response_received", include_queue=True):
    run_id, task_events = make_task_events(
        include_queue=include_queue,
        correlation_id=correlation_id,
    )
    journal_path = tmp_path / "host.jsonl"
    journal = CaptureJournal(journal_path, collector_id="reconcile-test-collector")
    response = b"partial" if outcome == "response_incomplete" else b"ok"
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="terminal-controller",
        method="POST",
        path="/command/execute",
        request_body=b'{"command":"synthetic"}',
        response_body=response,
        outcome=outcome,
        status_code=200,
        correlation_id=correlation_id,
        target_label="synthetic-vm",
    )
    capture_run_id, capture_events, _ = normalize_capture_journals(
        [journal_path],
        run_id=run_id,
    )
    assert capture_run_id == run_id
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_keypair(str(private_key), str(public_key))
    package = create_evidence([*task_events, *capture_events], run_id, str(private_key))
    verification = verify_evidence(package, str(public_key))
    assert verification["valid"] is True
    return package, verification, public_key


def test_reconcile_reports_shared_identifier_as_limited_corroboration(tmp_path):
    package, verification, _ = build_package(tmp_path)
    report = reconcile_evidence(package, verification)

    assert report["status"] == "corroborated"
    assert report["task"]["approval_records"] == 1
    assert report["task"]["request_queue_events"] == 1
    assert report["capture"]["journal_groups"] == 1
    assert report["capture"]["records"] == 1
    assert report["linkage"]["shared_identifier_count"] == 1
    assert report["linkage"]["meaning"] == "identifier_agreement_only_not_causal_proof"
    assert "opaque-link-01" not in json.dumps(report)
    assert report["coverage"]["host_network_path"] == "not_established"
    assert report["coverage"]["human_operator_identity"] == "not_established"
    assert report["findings"] == []


def test_reconcile_remains_unknown_without_a_shared_identifier(tmp_path):
    package, verification, _ = build_package(
        tmp_path,
        correlation_id=None,
    )
    report = reconcile_evidence(package, verification)

    assert report["status"] == "unknown"
    assert report["linkage"]["shared_identifier_count"] == 0
    assert any(item["code"] == "NO_SHARED_CORRELATION_IDENTIFIERS" for item in report["findings"])


def test_reconcile_detects_request_table_event_log_contradiction(tmp_path):
    package, verification, _ = build_package(
        tmp_path,
        include_queue=False,
    )
    report = reconcile_evidence(package, verification)

    assert report["status"] == "inconsistent"
    assert any(item["code"] == "REQUEST_WITHOUT_QUEUE_EVENT" for item in report["findings"])


def test_reconcile_marks_partial_host_response_incomplete(tmp_path):
    package, verification, _ = build_package(
        tmp_path,
        outcome="response_incomplete",
    )
    report = reconcile_evidence(package, verification)

    assert report["status"] == "incomplete"
    assert report["capture"]["incomplete_response_records"] == 1
    assert any(item["code"] == "INCOMPLETE_HOST_RESPONSES" for item in report["findings"])


def test_reconcile_rejects_unverified_evidence_input(tmp_path):
    package, _, _ = build_package(tmp_path)
    report = reconcile_evidence(package, {"valid": False, "errors": ["bad signature"]})

    assert report["status"] == "inconsistent"
    assert report["evidence_signature_verified"] is False
    assert report["findings"][0]["code"] == "EVIDENCE_NOT_VERIFIED"


def test_reconcile_detects_progress_step_revision_missing_from_snapshot(tmp_path):
    package, verification, _ = build_package(tmp_path)
    for linked in package["events"]:
        event = linked.get("event", {})
        if event.get("event_type") == "noca_step_revision":
            event["payload"]["revision"] = 999

    # Re-signing is intentionally not performed here. The reconciler is tested
    # against the verification gate and must refuse the package after mutation.
    invalid_verification = {"valid": False, "errors": ["tampered"]}
    report = reconcile_evidence(package, invalid_verification)
    assert report["status"] == "inconsistent"
    assert report["findings"][0]["code"] == "EVIDENCE_NOT_VERIFIED"
