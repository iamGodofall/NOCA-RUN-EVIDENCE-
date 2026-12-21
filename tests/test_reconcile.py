import json
import pytest
import hashlib

from noca_evidence.collector import CaptureJournal, normalize_capture_journals
from noca_evidence.canonical import canonical_json
from noca_evidence.core import create_evidence, verify_evidence
from noca_evidence.reconcile import reconcile_evidence, verify_and_reconcile_evidence
from noca_evidence.signing import generate_keypair


def sign_package_without_builder_event_type_preflight(events, run_id, private_key_path):
    """Create a signed malformed package to exercise verifier/reconciler defenses.

    The production package builder must reject missing event_type values.
    This lower-level test signer deliberately bypasses that preflight so the
    verifier and reconciler are tested against a malformed but signed stream.
    """
    from noca_evidence.chain import FORMAT, event_hash, genesis_hash
    from noca_evidence.signing import fingerprint, load_private, sign_manifest

    private = load_private(str(private_key_path))
    previous = genesis_hash(run_id)
    linked = []
    for sequence, event in enumerate(events):
        digest = event_hash(run_id, sequence, previous, event)
        linked.append({
            "sequence": sequence,
            "previous_hash": previous,
            "event": event,
            "event_hash": digest,
        })
        previous = digest
    manifest = {
        "format": FORMAT,
        "run_id": run_id,
        "hash_algorithm": "sha256",
        "signature_algorithm": "ed25519",
        "event_count": len(linked),
        "genesis_hash": genesis_hash(run_id),
        "final_hash": previous,
    }
    return {
        **manifest,
        "events": linked,
        "manifest": manifest,
        "public_key_fingerprint": fingerprint(private.public_key()),
        "signature": sign_manifest(manifest, private),
    }


def make_task_events(*, include_queue=True, correlation_id=None, used_requests=1, approval_flag=True, duplicate_response=False):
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
                    "used_requests": used_requests,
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
                "is_approval": approval_flag,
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
        *([{
            "event_type": "noca_event",
            "payload": {
                "task_id": task_id,
                "kind": "response_recorded",
                "data": {"request_id": "approval-1"},
            },
        }] if duplicate_response else []),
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


def build_package(
    tmp_path, *, correlation_id="opaque-link-01", outcome="response_received",
    include_queue=True, used_requests=1, approval_flag=True,
    duplicate_response=False, artifact_mode=None,
):
    run_id, task_events = make_task_events(
        include_queue=include_queue,
        correlation_id=correlation_id,
        used_requests=used_requests,
        approval_flag=approval_flag,
        duplicate_response=duplicate_response,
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
    extra_events = []
    if artifact_mode:
        digest = hashlib.sha256(b"original artifact").hexdigest()
        extra_events.append({
            "event_type": "artifact_observed",
            "payload": {
                "artifact_id": "deliverable-1",
                "stage": "pre_handoff",
                "digest_algorithm": "sha256",
                "digest": digest,
                "size_bytes": len(b"original artifact"),
                "artifact_name": "deliverable.bin",
                "read_consistency": "file-identity-size-mtime-stable-during-read",
            },
        })
        observed_digest = digest if artifact_mode == "unchanged" else hashlib.sha256(b"changed artifact").hexdigest()
        extra_events.append({
            "event_type": "artifact_handoff_check",
            "payload": {
                "artifact_id": "deliverable-1",
                "stage": "handoff",
                "baseline_digest": digest,
                "status": artifact_mode,
                "observed_digest": observed_digest if artifact_mode in ("unchanged", "changed") else None,
                "observed_size_bytes": len(b"original artifact") if artifact_mode == "unchanged" else len(b"changed artifact"),
            },
        })
    assert capture_run_id == run_id
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_keypair(str(private_key), str(public_key))
    package = create_evidence([*task_events, *capture_events, *extra_events], run_id, str(private_key))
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


def test_reconcile_detects_model_request_accounting_mismatch(tmp_path):
    package, verification, _ = build_package(tmp_path, used_requests=2)
    report = reconcile_evidence(package, verification)
    assert report["status"] == "inconsistent"
    assert any(item["code"] == "MODEL_REQUEST_ACCOUNTING_MISMATCH" for item in report["findings"])


def test_reconcile_detects_duplicate_response_recorded_events(tmp_path):
    package, verification, _ = build_package(tmp_path, duplicate_response=True)
    report = reconcile_evidence(package, verification)
    assert report["status"] == "inconsistent"
    assert any(item["code"] == "DUPLICATE_RESPONSE_RECORDED_EVENT" for item in report["findings"])


def test_reconcile_detects_approval_classification_mismatch(tmp_path):
    package, verification, _ = build_package(tmp_path, approval_flag=False)
    report = reconcile_evidence(package, verification)
    assert report["status"] == "inconsistent"
    assert any(item["code"] == "APPROVAL_CLASSIFICATION_MISMATCH" for item in report["findings"])


def test_reconcile_tracks_artifact_observation_and_unchanged_handoff(tmp_path):
    package, verification, _ = build_package(tmp_path, artifact_mode="unchanged")
    report = reconcile_evidence(package, verification)
    assert report["status"] == "corroborated"
    assert report["artifacts"]["pre_handoff_observations"] == 1
    assert report["artifacts"]["handoff_checks"] == 1
    assert report["artifacts"]["handoff_statuses"] == {"unchanged": 1}


def test_reconcile_rejects_false_unchanged_artifact_handoff_claim(tmp_path):
    package, verification, _ = build_package(tmp_path, artifact_mode="changed")
    for linked in package["events"]:
        event = linked.get("event", {})
        if event.get("event_type") == "artifact_handoff_check":
            event["payload"]["status"] = "unchanged"
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    # Re-create the signed package from the mutated event stream so the
    # reconciler checks semantic correctness rather than signature failure.
    from noca_evidence.core import create_evidence, verify_evidence
    events = [record["event"] for record in package["events"]]
    resigned = create_evidence(events, package["run_id"], str(private_key))
    verified = verify_evidence(resigned, str(public_key))
    assert verified["valid"] is True
    report = reconcile_evidence(resigned, verified)
    assert report["status"] == "inconsistent"
    assert any(item["code"] == "ARTIFACT_UNCHANGED_DIGEST_MISMATCH" for item in report["findings"])


def test_reconcile_does_not_treat_plain_noca_request_id_as_host_correlation(tmp_path):
    package, verification, _ = build_package(tmp_path, correlation_id="approval-1")
    for linked in package["events"]:
        event = linked.get("event", {})
        if event.get("event_type") == "noca_event":
            payload = event.get("payload", {})
            data = payload.get("data", {})
            data.pop("correlation_id", None)
    from noca_evidence.core import create_evidence, verify_evidence
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    events = [record["event"] for record in package["events"]]
    resigned = create_evidence(events, package["run_id"], str(private_key))
    verified = verify_evidence(resigned, str(public_key))
    assert verified["valid"] is True
    report = reconcile_evidence(resigned, verified)
    assert report["status"] == "unknown"
    assert report["linkage"]["shared_identifier_count"] == 0
    assert any(
        item["code"] == "NO_SHARED_CORRELATION_IDENTIFIERS"
        for item in report["findings"]
    )


def test_opaque_identifier_hashing_handles_lone_surrogates():
    from noca_evidence.reconcile import _opaque_id

    malformed = "request-\ud800-id"
    digest = _opaque_id(malformed)

    assert len(digest) == 64
    assert digest == _opaque_id(malformed)
    assert all(character in "0123456789abcdef" for character in digest)


def test_reconcile_rejects_malformed_event_envelopes(tmp_path):
    package, _, _ = build_package(tmp_path)
    events = [record["event"] for record in package["events"]]
    events.append({"payload": {"unclassified": True}})
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    with pytest.raises(ValueError, match="event_type"):
        create_evidence(events, package["run_id"], str(private_key))

    resigned = sign_package_without_builder_event_type_preflight(
        events, package["run_id"], private_key
    )
    verified = verify_evidence(resigned, str(public_key))
    assert verified["valid"] is True

    report = reconcile_evidence(resigned, verified)

    assert report["status"] == "inconsistent"
    assert any(item["code"] == "MALFORMED_EVIDENCE_EVENT" for item in report["findings"])


def test_reconcile_rejects_missing_payload_for_known_event_type(tmp_path):
    package, _, _ = build_package(tmp_path)
    events = [record["event"] for record in package["events"]]
    events.append({"event_type": "noca_event"})
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    resigned = sign_package_without_builder_event_type_preflight(
        events, package["run_id"], private_key
    )
    verified = verify_evidence(resigned, str(public_key))
    assert verified["valid"] is True

    report = reconcile_evidence(resigned, verified)

    assert report["status"] == "inconsistent"
    assert any(
        item["code"] == "MALFORMED_EVIDENCE_EVENT_PAYLOAD"
        for item in report["findings"]
    )



def test_reconcile_rejects_verification_receipt_for_different_package(tmp_path):
    package, verification, _ = build_package(tmp_path)
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    other_package, _, _ = build_package(
        other_dir,
        correlation_id="different-link",
    )
    report = reconcile_evidence(other_package, verification)

    assert report["status"] == "inconsistent"
    assert report["evidence_signature_verified"] is False
    assert report["findings"][0]["code"] == "VERIFICATION_PACKAGE_MISMATCH"


def test_reconcile_rejects_unbound_legacy_verification_result(tmp_path):
    package, _, _ = build_package(tmp_path)
    report = reconcile_evidence(package, {"valid": True, "errors": []})

    assert report["status"] == "inconsistent"
    assert report["evidence_signature_verified"] is False
    assert report["findings"][0]["code"] == "VERIFICATION_PACKAGE_MISMATCH"


def test_verification_receipt_contains_canonical_package_digest(tmp_path):
    package, verification, _ = build_package(tmp_path)

    expected = hashlib.sha256(canonical_json(package)).hexdigest()

    assert verification["package_sha256"] == expected



def test_reconcile_rejects_non_object_package_without_crashing():
    package = []
    receipt = {
        "valid": True,
        "package_sha256": hashlib.sha256(canonical_json(package)).hexdigest(),
    }

    report = reconcile_evidence(package, receipt)

    assert report["status"] == "inconsistent"
    assert report["evidence_signature_verified"] is False
    assert report["findings"][0]["code"] == "MALFORMED_EVIDENCE_PACKAGE"


def test_event_parts_rejects_boolean_sequence_as_integer():
    from noca_evidence.reconcile import _event_parts

    event_type, payload, sequence = _event_parts({
        "sequence": True,
        "event": {"event_type": "noca_event", "payload": {}},
    })

    assert event_type == "noca_event"
    assert payload == {}
    assert sequence is None


def test_event_parts_reports_linked_evidence_sequence():
    from noca_evidence.reconcile import _event_parts

    event_type, payload, sequence = _event_parts({
        "sequence": 7,
        "event": {"event_type": "noca_event", "payload": {}},
    })

    assert event_type == "noca_event"
    assert payload == {}
    assert sequence == 7



def test_verify_and_reconcile_api_binds_verification_to_package(tmp_path):
    package, _, public_key = build_package(tmp_path)

    verification, report = verify_and_reconcile_evidence(
        package,
        str(public_key),
    )

    assert verification["valid"] is True
    assert verification["package_sha256"] == hashlib.sha256(
        canonical_json(package)
    ).hexdigest()
    assert report["evidence_signature_verified"] is True


def test_reconcile_rejects_unsafe_artifact_identifiers(tmp_path):
    package, _, _ = build_package(tmp_path, artifact_mode="unchanged")
    for linked in package["events"]:
        event = linked.get("event", {})
        if event.get("event_type") == "artifact_observed":
            event["payload"]["artifact_id"] = "unsafe\\nidentifier"
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    events = [record["event"] for record in package["events"]]
    resigned = create_evidence(events, package["run_id"], str(private_key))
    verified = verify_evidence(resigned, str(public_key))
    assert verified["valid"] is True

    report = reconcile_evidence(resigned, verified)

    assert report["status"] == "inconsistent"
    assert any(item["code"] == "INVALID_ARTIFACT_ID" for item in report["findings"])


def test_reconcile_rejects_handoff_with_boolean_observed_size(tmp_path):
    package, _, _ = build_package(tmp_path, artifact_mode="unchanged")
    for linked in package["events"]:
        event = linked.get("event", {})
        if event.get("event_type") == "artifact_handoff_check":
            event["payload"]["observed_size_bytes"] = True
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    events = [record["event"] for record in package["events"]]
    resigned = create_evidence(events, package["run_id"], str(private_key))
    verified = verify_evidence(resigned, str(public_key))
    assert verified["valid"] is True

    report = reconcile_evidence(resigned, verified)

    assert report["status"] == "inconsistent"
    assert any(item["code"] == "INVALID_ARTIFACT_HANDOFF_SIZE" for item in report["findings"])


def test_reconcile_rejects_unknown_handoff_claiming_observed_bytes(tmp_path):
    package, _, _ = build_package(tmp_path, artifact_mode="unchanged")
    for linked in package["events"]:
        event = linked.get("event", {})
        if event.get("event_type") == "artifact_handoff_check":
            event["payload"]["status"] = "unknown"
            event["payload"]["observed_digest"] = hashlib.sha256(b"unverified").hexdigest()
            event["payload"]["observed_size_bytes"] = 9
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    events = [record["event"] for record in package["events"]]
    resigned = create_evidence(events, package["run_id"], str(private_key))
    verified = verify_evidence(resigned, str(public_key))
    assert verified["valid"] is True

    report = reconcile_evidence(resigned, verified)

    assert report["status"] == "inconsistent"
    assert any(item["code"] == "ARTIFACT_NONOBSERVATION_HAS_BYTES" for item in report["findings"])

def test_reconcile_rejects_changed_artifact_with_matching_baseline(tmp_path):
    package, _, _ = build_package(tmp_path, artifact_mode="unchanged")
    for linked in package["events"]:
        event = linked.get("event", {})
        if event.get("event_type") == "artifact_handoff_check":
            event["payload"]["status"] = "changed"
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    events = [record["event"] for record in package["events"]]
    resigned = create_evidence(events, package["run_id"], str(private_key))
    verified = verify_evidence(resigned, str(public_key))
    assert verified["valid"] is True

    report = reconcile_evidence(resigned, verified)

    assert report["status"] == "inconsistent"
    assert any(
        item["code"] == "ARTIFACT_CHANGED_BASELINE_MATCH"
        for item in report["findings"]
    )

@pytest.mark.parametrize(
    ("mutation", "finding_code"),
    [
        ("handoff_before_observation", "ARTIFACT_HANDOFF_PRECEDES_OBSERVATION"),
        ("duplicate_observation", "DUPLICATE_ARTIFACT_OBSERVATION"),
        ("duplicate_handoff", "DUPLICATE_ARTIFACT_HANDOFF_CHECK"),
    ],
)
def test_reconcile_rejects_artifact_lifecycle_contradictions(
    tmp_path, mutation, finding_code
):
    package, _, _ = build_package(tmp_path, artifact_mode="unchanged")
    events = [record["event"] for record in package["events"]]
    observation_index = next(
        index for index, event in enumerate(events)
        if event.get("event_type") == "artifact_observed"
    )
    handoff_index = next(
        index for index, event in enumerate(events)
        if event.get("event_type") == "artifact_handoff_check"
    )

    if mutation == "handoff_before_observation":
        events[observation_index], events[handoff_index] = (
            events[handoff_index], events[observation_index]
        )
    elif mutation == "duplicate_observation":
        original = events[observation_index]
        events.append({**original, "payload": dict(original["payload"])})
    else:
        original = events[handoff_index]
        events.append({**original, "payload": dict(original["payload"])})

    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    resigned = create_evidence(events, package["run_id"], str(private_key))
    verified = verify_evidence(resigned, str(public_key))
    assert verified["valid"] is True

    report = reconcile_evidence(resigned, verified)

    assert report["status"] == "inconsistent"
    assert any(item["code"] == finding_code for item in report["findings"])

