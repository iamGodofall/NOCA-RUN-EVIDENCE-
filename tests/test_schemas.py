import json
from pathlib import Path
from importlib.resources import files

from jsonschema import Draft202012Validator, FormatChecker

from noca_evidence.collector import CaptureJournal
from noca_evidence.core import create_evidence, verify_evidence
from noca_evidence.reconcile import reconcile_evidence
from noca_evidence.signing import generate_keypair


ROOT = Path(__file__).resolve().parents[1]
FORMAT_CHECKER = FormatChecker()


def load_schema(name):
    source_path = ROOT / "schemas" / name
    package_bytes = files("noca_evidence").joinpath("schemas", name).read_bytes()
    source_bytes = source_path.read_bytes()
    assert package_bytes == source_bytes, f"packaged schema is stale: {name}"
    schema = json.loads(source_bytes.decode("utf-8"))
    Draft202012Validator.check_schema(schema)
    return schema


def test_host_capture_schema_accepts_all_declared_outcomes(tmp_path):
    schema = load_schema("host-capture-v0.1.schema.json")
    validator = Draft202012Validator(schema, format_checker=FORMAT_CHECKER)
    journal = CaptureJournal(tmp_path / "host.jsonl", collector_id="schema-test-collector")

    records = [
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="computer-controller",
            method="POST",
            path="/actions/click",
            request_body=b'{"target":"button"}',
            response_body=b'{"ok":true}',
            outcome="response_received",
            status_code=200,
        ),
        journal.append_exchange(
            capture_type="model_exchange",
            boundary="model-router",
            method="POST",
            path="/v1/chat/completions",
            request_body=b"model-request",
            response_body=b"model-response-prefix",
            outcome="response_incomplete",
            status_code=200,
        ),
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="terminal-controller",
            method="POST",
            path="/command/execute",
            request_body=b"command",
            response_body=None,
            outcome="transport_error",
        ),
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="browser-controller",
            method="GET",
            path="/health",
            request_body=None,
            response_body=None,
            outcome="not_attempted",
        ),
    ]

    for record in records:
        errors = list(validator.iter_errors(record))
        assert errors == []


def test_host_capture_schema_rejects_semantic_contradictions(tmp_path):
    schema = load_schema("host-capture-v0.1.schema.json")
    validator = Draft202012Validator(schema, format_checker=FORMAT_CHECKER)
    journal = CaptureJournal(tmp_path / "host.jsonl", collector_id="schema-negative-test")
    record = journal.append_exchange(
        capture_type="controller_exchange",
        boundary="browser-controller",
        method="GET",
        path="/health",
        request_body=None,
        response_body=b"ok",
        outcome="response_received",
        status_code=200,
    )

    invalid = json.loads(json.dumps(record))
    invalid["event"]["response_sha256"] = None
    invalid["event"]["response_bytes"] = None
    assert list(validator.iter_errors(invalid))

    invalid = json.loads(json.dumps(record))
    invalid["event"]["unexpected_payload"] = "not in v0.1"
    assert list(validator.iter_errors(invalid))


def test_reconciliation_schema_accepts_success_and_unverified_reports(tmp_path):
    schema = load_schema("reconciliation-v0.1.schema.json")
    validator = Draft202012Validator(schema, format_checker=FORMAT_CHECKER)

    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_keypair(str(private_key), str(public_key))
    run_id = "noca-task:schema-test"
    source_event = {
        "event_type": "noca_export_header",
        "payload": {
            "task_id": "schema-test",
            "completeness_claimed": True,
            "task_snapshot": {
                "id": "schema-test",
                "status": "succeeded",
                "revision": 1,
                "used_requests": 0,
            },
        },
    }
    package = create_evidence([source_event], run_id, str(private_key))
    verification = verify_evidence(package, str(public_key))
    assert verification["valid"] is True
    report = reconcile_evidence(package, verification)
    assert report["status"] == "unknown"
    assert list(validator.iter_errors(report)) == []

    unverified = reconcile_evidence(package, {"valid": False, "errors": ["invalid signature"]})
    assert unverified["status"] == "inconsistent"
    assert list(validator.iter_errors(unverified)) == []


def test_reconciliation_schema_rejects_unknown_status():
    schema = load_schema("reconciliation-v0.1.schema.json")
    validator = Draft202012Validator(schema)
    report = {
        "format": "noca-reconciliation/0.1",
        "status": "success",
        "evidence_signature_verified": True,
        "findings": [],
        "coverage": {},
    }
    assert list(validator.iter_errors(report))


def test_all_public_schemas_are_installed_as_package_resources():
    names = {
        "evidence-v0.1.schema.json",
        "host-capture-v0.1.schema.json",
        "reconciliation-v0.1.schema.json",
    }
    package_schema_dir = files("noca_evidence").joinpath("schemas")
    assert {item.name for item in package_schema_dir.iterdir()} == names
