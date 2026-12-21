import json
import os
import subprocess
import pytest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run([sys.executable, "-m", "noca_evidence.cli", *map(str, args)],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=20)

def test_create_noca_and_verify_cli_round_trip(tmp_path):
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    source = ROOT / "examples" / "noca-events-response.json"
    output = tmp_path / "evidence.json"
    keygen = run_cli("keygen", "--private-key", private, "--public-key", public)
    assert keygen.returncode == 0, keygen.stderr
    created = run_cli("create-noca", "--input", source, "--output", output, "--private-key", private)
    assert created.returncode == 0, created.stderr
    assert json.loads(created.stdout)["completeness_claimed"] is False
    verified = run_cli("verify", "--input", output, "--public-key", public)
    assert verified.returncode == 0, verified.stdout + verified.stderr
    verified_result = json.loads(verified.stdout)
    assert verified_result["valid"] is True
    assert verified_result["source_metadata_status"] == "signed_and_chain_verified"
    assert verified_result["source_metadata"]["task_id"] == "example-task"
    assert verified_result["source_authenticity"] == "not_established"

def test_verify_cli_returns_nonzero_for_tampered_evidence(tmp_path):
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    source = ROOT / "examples" / "noca-events-response.json"
    output, tampered = tmp_path / "evidence.json", tmp_path / "tampered.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    assert run_cli("create-noca", "--input", source, "--output", output, "--private-key", private).returncode == 0
    package = json.loads(output.read_text())
    package["events"][1]["event"]["payload"]["data"]["mode"] = "changed"
    tampered.write_text(json.dumps(package))
    result = run_cli("verify", "--input", tampered, "--public-key", public)
    assert result.returncode == 2
    assert json.loads(result.stdout)["valid"] is False

def test_create_noca_db_cli_round_trip(tmp_path):
    import sqlite3
    state = tmp_path / "state"
    state.mkdir()
    with sqlite3.connect(state / "tasks.sqlite3") as db:
        db.execute("PRAGMA user_version=1")
        db.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, query TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL, plan TEXT NOT NULL DEFAULT '[]', used_requests INTEGER NOT NULL DEFAULT 0, revision INTEGER NOT NULL DEFAULT 0, final TEXT, owner TEXT)")
        db.execute("CREATE TABLE steps (task_id TEXT NOT NULL, id TEXT NOT NULL, revision INTEGER NOT NULL, result TEXT NOT NULL, PRIMARY KEY(task_id,id,revision))")
        db.execute("CREATE TABLE requests (task_id TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', response TEXT, PRIMARY KEY(task_id,id))")
        db.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL)")
        db.execute("INSERT INTO tasks(id,query,mode,status,plan,used_requests,revision,final,owner) VALUES('task-cli','inspect events','sequential','succeeded','[]',0,3,'done','test-owner')")
        db.execute("INSERT INTO steps(task_id,id,revision,result) VALUES('task-cli','step-1',1,'{\"state\":\"succeeded\"}')")
        db.execute("INSERT INTO requests(task_id,id,kind,payload,status,response) VALUES('task-cli','approval-1','input','{\"approvals\":[{\"command\":\"echo safe\"}]}','answered','{\"decision\":\"approve\"}')")
        db.execute("INSERT INTO events(task_id,kind,payload) VALUES('task-cli','created','{\"mode\":\"sequential\"}')")
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    output = tmp_path / "sqlite-evidence.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    created = run_cli("create-noca-db", "--state-dir", state, "--task-id", "task-cli",
                      "--output", output, "--private-key", private)
    assert created.returncode == 0, created.stderr
    assert json.loads(created.stdout)["completeness_claimed"] is True
    verified = run_cli("verify", "--input", output, "--public-key", public)
    assert verified.returncode == 0, verified.stdout + verified.stderr

def test_create_noca_accepts_multiple_page_files(tmp_path):
    source = ROOT / "examples" / "noca-events-response.json"
    first = json.loads(source.read_text(encoding="utf-8"))
    second = json.loads(source.read_text(encoding="utf-8"))
    first["data"]["events"] = first["data"]["events"][:1]
    second["data"]["events"] = second["data"]["events"][1:]
    page1, page2 = tmp_path / "page1.json", tmp_path / "page2.json"
    page1.write_text(json.dumps(first), encoding="utf-8")
    page2.write_text(json.dumps(second), encoding="utf-8")
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    output = tmp_path / "multi-page-evidence.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    created = run_cli("create-noca", "--input", page1, page2,
                      "--output", output, "--private-key", private)
    assert created.returncode == 0, created.stderr
    summary = json.loads(created.stdout)
    assert summary["page_count"] == 2
    assert summary["source_event_count"] == 3
    verified = run_cli("verify", "--input", output, "--public-key", public)
    assert verified.returncode == 0, verified.stdout + verified.stderr


def test_verify_cli_enforces_independent_fingerprint_pin(tmp_path):
    from noca_evidence.signing import load_public, fingerprint
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    source = ROOT / "examples" / "noca-events-response.json"
    output = tmp_path / "evidence.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    assert run_cli("create-noca", "--input", source, "--output", output, "--private-key", private).returncode == 0
    trusted = fingerprint(load_public(str(public)))
    accepted = run_cli("verify", "--input", output, "--public-key", public,
                       "--expected-fingerprint", trusted)
    assert accepted.returncode == 0, accepted.stdout + accepted.stderr
    rejected = run_cli("verify", "--input", output, "--public-key", public,
                       "--expected-fingerprint", "0" * 64)
    assert rejected.returncode == 2
    assert "trusted public key fingerprint mismatch" in rejected.stdout


def test_verify_cli_rejects_malformed_fingerprint_pin(tmp_path):
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    source = ROOT / "examples" / "noca-events-response.json"
    output = tmp_path / "evidence.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    assert run_cli("create-noca", "--input", source, "--output", output, "--private-key", private).returncode == 0
    rejected = run_cli("verify", "--input", output, "--public-key", public,
                       "--expected-fingerprint", "NOT-HEX")
    assert rejected.returncode == 2
    assert "expected public key fingerprint" in rejected.stdout


def test_fingerprint_cli_outputs_stable_public_key_fingerprint(tmp_path):
    from noca_evidence.signing import load_public, fingerprint
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    result = run_cli("fingerprint", "--public-key", public)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["algorithm"] == "sha256"
    assert payload["public_key_fingerprint"] == fingerprint(load_public(str(public)))
    assert len(payload["public_key_fingerprint"]) == 64


def test_inspect_cli_shows_signed_source_scope_without_claiming_verification(tmp_path):
    source = ROOT / "examples" / "noca-events-response.json"
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    output = tmp_path / "evidence.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    assert run_cli("create-noca", "--input", source, "--output", output,
                   "--private-key", private).returncode == 0
    inspected = run_cli("inspect", "--input", output)
    assert inspected.returncode == 0, inspected.stderr
    summary = json.loads(inspected.stdout)
    assert summary["verification_performed"] is False
    assert summary["integrity_status"] == "not_verified"
    assert summary["source_summary"]["task_id"] == "example-task"
    assert summary["source_summary"]["completeness_claimed"] is False


def test_inspect_cli_rejects_non_object_package(tmp_path):
    source = tmp_path / "scalar.json"
    source.write_text("[]", encoding="utf-8")
    inspected = run_cli("inspect", "--input", source)
    assert inspected.returncode == 1
    assert "evidence package must be a JSON object" in inspected.stderr


def test_artifact_capture_and_handoff_cli_round_trip(tmp_path):
    artifact = tmp_path / "final-report.pdf"
    artifact.write_bytes(b"final report v1")
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    initial, final = tmp_path / "initial.json", tmp_path / "final.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0

    captured = run_cli(
        "artifact-capture", "--path", artifact, "--artifact-id", "report-1",
        "--run-id", "artifact-demo", "--output", initial, "--private-key", private,
    )
    assert captured.returncode == 0, captured.stderr
    assert json.loads(captured.stdout)["size_bytes"] == len(b"final report v1")

    artifact.write_bytes(b"final report v2")
    checked = run_cli(
        "artifact-handoff-check", "--input", initial, "--path", artifact,
        "--artifact-id", "report-1", "--public-key", public,
        "--private-key", private, "--output", final,
    )
    assert checked.returncode == 0, checked.stderr
    assert json.loads(checked.stdout)["status"] == "changed"

    verified = run_cli("verify", "--input", final, "--public-key", public)
    assert verified.returncode == 0, verified.stdout + verified.stderr
    assert json.loads(verified.stdout)["event_count"] == 2


def test_artifact_handoff_cli_rejects_untrusted_input_package(tmp_path):
    artifact = tmp_path / "report"
    artifact.write_bytes(b"bytes")
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    initial, final = tmp_path / "initial.json", tmp_path / "final.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    captured = run_cli(
        "artifact-capture", "--path", artifact, "--artifact-id", "report",
        "--run-id", "run", "--output", initial, "--private-key", private,
    )
    assert captured.returncode == 0, captured.stderr
    package = json.loads(initial.read_text())
    package["events"][0]["event"]["payload"]["digest"] = "0" * 64
    initial.write_text(json.dumps(package))
    checked = run_cli(
        "artifact-handoff-check", "--input", initial, "--path", artifact,
        "--artifact-id", "report", "--public-key", public,
        "--private-key", private, "--output", final,
    )
    assert checked.returncode == 1
    assert "failed verification" in checked.stderr

def test_artifact_capture_can_extend_existing_noca_evidence(tmp_path):
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    artifact = tmp_path / "output.bin"
    artifact.write_bytes(b"deliverable")
    source = ROOT / "examples" / "noca-task-events-v0.0.1.json"
    base, extended = tmp_path / "base.json", tmp_path / "extended.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    created = run_cli("create-noca", "--input", source, "--output", base, "--private-key", private)
    assert created.returncode == 0, created.stderr
    captured = run_cli(
        "artifact-capture", "--input", base, "--public-key", public,
        "--path", artifact, "--artifact-id", "output-1",
        "--private-key", private, "--output", extended,
    )
    assert captured.returncode == 0, captured.stderr
    verified = run_cli("verify", "--input", extended, "--public-key", public)
    assert verified.returncode == 0, verified.stdout + verified.stderr
    assert json.loads(verified.stdout)["event_count"] == 3

def test_create_noca_lite_cli_round_trip(tmp_path):
    import sqlite3
    state = tmp_path / "state"
    state.mkdir()
    with sqlite3.connect(state / "lite.sqlite3") as db:
        db.execute("PRAGMA user_version=1")
        db.execute("""CREATE TABLE sessions (
            id TEXT PRIMARY KEY, status TEXT NOT NULL, started_at TEXT NOT NULL,
            ended_at TEXT, replaced_by TEXT
        )""")
        db.execute("""CREATE TABLE requests (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
            started_at TEXT NOT NULL, duration_ms INTEGER, service TEXT NOT NULL,
            method TEXT NOT NULL, path TEXT NOT NULL, params TEXT NOT NULL DEFAULT '[]',
            body TEXT, status_code INTEGER, error TEXT, artifact TEXT
        )""")
        db.execute("INSERT INTO sessions VALUES('lite-cli','succeeded','2026-12-21T00:00:00Z','2026-12-21T00:01:00Z',NULL)")
        db.execute("""INSERT INTO requests(
            session_id,started_at,duration_ms,service,method,path,params,body,status_code,error,artifact
        ) VALUES('lite-cli','2026-12-21T00:00:10Z',10,'terminal','GET','/health','[]',NULL,200,NULL,NULL)""")
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    output = tmp_path / "lite-evidence.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    created = run_cli("create-noca-lite", "--state-dir", state, "--session-id", "lite-cli",
                      "--output", output, "--private-key", private)
    assert created.returncode == 0, created.stderr
    assert json.loads(created.stdout)["request_count"] == 1
    verified = run_cli("verify", "--input", output, "--public-key", public)
    assert verified.returncode == 0, verified.stdout + verified.stderr
    result = json.loads(verified.stdout)
    assert result["source_metadata_status"] == "signed_and_chain_verified"
    assert result["source_metadata"]["session_id"] == "lite-cli"
    inspected = run_cli("inspect", "--input", output)
    assert inspected.returncode == 0, inspected.stderr
    assert json.loads(inspected.stdout)["source_summary"]["session_id"] == "lite-cli"



def test_create_noca_lite_evidence_cli_combines_session_and_host_journals(tmp_path):
    import sqlite3
    from noca_evidence.collector import CaptureJournal

    state = tmp_path / "state"
    state.mkdir()
    with sqlite3.connect(state / "lite.sqlite3") as db:
        db.execute("PRAGMA user_version=1")
        db.execute("""CREATE TABLE sessions (
            id TEXT PRIMARY KEY, status TEXT NOT NULL, started_at TEXT NOT NULL,
            ended_at TEXT, replaced_by TEXT
        )""")
        db.execute("""CREATE TABLE requests (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
            started_at TEXT NOT NULL, duration_ms INTEGER, service TEXT NOT NULL,
            method TEXT NOT NULL, path TEXT NOT NULL, params TEXT NOT NULL DEFAULT '[]',
            body TEXT, status_code INTEGER, error TEXT, artifact TEXT
        )""")
        db.execute(
            "INSERT INTO sessions VALUES('lite-full-cli','succeeded','2026-12-21T00:00:00Z','2026-12-21T00:01:00Z',NULL)"
        )
        db.execute(
            """INSERT INTO requests(
                session_id,started_at,duration_ms,service,method,path,params,body,status_code,error,artifact
            ) VALUES('lite-full-cli','2026-12-21T00:00:10Z',10,'terminal','GET','/health','[]',NULL,200,NULL,NULL)"""
        )

    model_path = tmp_path / "model-router.jsonl"
    controller_path = tmp_path / "target-vm.jsonl"
    model = CaptureJournal(model_path, collector_id="lite-e2e-model-router")
    controller = CaptureJournal(controller_path, collector_id="lite-e2e-target-vm")
    model.append_exchange(
        capture_type="model_exchange",
        boundary="noca-model-router",
        method="POST",
        path="/v1/chat/completions",
        request_body=b'{"prompt":"digest only"}',
        response_body=b'{"answer":"digest only"}',
        outcome="response_received",
        status_code=200,
    )
    controller.append_exchange(
        capture_type="controller_exchange",
        boundary="terminal-controller",
        method="POST",
        path="/command/execute",
        request_body=b'{"command":"pwd"}',
        response_body=b'{"return_code":0}',
        outcome="response_received",
        status_code=200,
    )

    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    output = tmp_path / "lite-full-evidence.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    created = run_cli(
        "create-noca-lite-evidence",
        "--state-dir", state,
        "--session-id", "lite-full-cli",
        "--capture-journal", model_path, controller_path,
        "--output", output,
        "--private-key", private,
    )
    assert created.returncode == 0, created.stderr
    summary = json.loads(created.stdout)
    assert summary["run_id"] == "noca-lite:lite-full-cli"
    assert summary["session"]["request_count"] == 1
    assert summary["capture"]["journal_count"] == 2

    package = json.loads(output.read_text(encoding="utf-8"))
    event_types = [item["event"]["event_type"] for item in package["events"]]
    assert "noca_lite_export_header" in event_types
    assert "noca_lite_request" in event_types
    assert event_types.count("host_capture_journal_header") == 2

    verified = run_cli("verify", "--input", output, "--public-key", public)
    assert verified.returncode == 0, verified.stdout + verified.stderr
    result = json.loads(verified.stdout)
    assert result["valid"] is True
    assert result["capture_journal_status"] == "verified"

    reconciled = run_cli(
        "reconcile",
        "--input", output,
        "--public-key", public,
    )
    assert reconciled.returncode == 5, reconciled.stderr
    report = json.loads(reconciled.stdout)
    assert report["status"] == "unknown"
    assert report["lite_session"]["session_id"] == "lite-full-cli"
    assert report["lite_session"]["request_records"] == 1
    assert report["lite_session"]["response_bodies_available"] is False


def test_create_capture_cli_combines_model_and_controller_journals(tmp_path):
    from noca_evidence.collector import CaptureJournal

    model_path = tmp_path / "model.jsonl"
    controller_path = tmp_path / "controller.jsonl"
    model = CaptureJournal(model_path, collector_id="cli-model-collector")
    controller = CaptureJournal(controller_path, collector_id="cli-controller-collector")
    model.append_exchange(
        capture_type="model_exchange",
        boundary="noca-model-router",
        method="POST",
        path="/v1/chat/completions",
        request_body=b'{"prompt":"not persisted"}',
        response_body=b'{"answer":"not persisted"}',
        outcome="response_received",
        status_code=200,
    )
    controller.append_exchange(
        capture_type="controller_exchange",
        boundary="browser-controller",
        method="POST",
        path="/navigation/go_to_url",
        request_body=b'{"url":"https://example.com"}',
        response_body=b'{"ok":true}',
        outcome="response_received",
        status_code=200,
    )

    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    output = tmp_path / "combined-capture-evidence.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    created = run_cli(
        "create-capture",
        "--input", model_path, controller_path,
        "--run-id", "noca-task-joined-01",
        "--output", output,
        "--private-key", private,
    )
    assert created.returncode == 0, created.stderr
    summary = json.loads(created.stdout)
    assert summary["journal_count"] == 2
    assert summary["capture_record_count"] == 2
    package = json.loads(output.read_text(encoding="utf-8"))
    headers = [
        item["event"]["payload"]
        for item in package["events"]
        if item["event"]["event_type"] == "host_capture_journal_header"
    ]
    assert [item["collector_id"] for item in headers] == [
        "cli-model-collector", "cli-controller-collector"
    ]
    verified = run_cli("verify", "--input", output, "--public-key", public)
    assert verified.returncode == 0, verified.stdout + verified.stderr
    result = json.loads(verified.stdout)
    assert result["valid"] is True
    assert result["capture_journal_status"] == "verified"


def test_create_capture_cli_requires_run_id_for_multiple_journals(tmp_path):
    from noca_evidence.collector import CaptureJournal

    paths = []
    for index in range(2):
        path = tmp_path / f"source-{index}.jsonl"
        journal = CaptureJournal(path, collector_id=f"cli-multi-{index}")
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="computer-controller",
            method="GET",
            path="/health",
            request_body=None,
            response_body=b"ok",
            outcome="response_received",
            status_code=200,
        )
        paths.append(path)
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    output = tmp_path / "missing-run-id.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    result = run_cli(
        "create-capture", "--input", *paths,
        "--output", output, "--private-key", private,
    )
    assert result.returncode == 1
    assert "run_id is required" in result.stderr


def test_create_noca_evidence_cli_combines_task_snapshot_and_multiple_host_journals(tmp_path):
    import sqlite3
    from noca_evidence.collector import CaptureJournal

    state = tmp_path / "state"
    state.mkdir()
    with sqlite3.connect(state / "tasks.sqlite3") as db:
        db.execute("PRAGMA user_version=1")
        db.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, query TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL, plan TEXT NOT NULL DEFAULT '[]', used_requests INTEGER NOT NULL DEFAULT 0, revision INTEGER NOT NULL DEFAULT 0, final TEXT, owner TEXT)")
        db.execute("CREATE TABLE steps (task_id TEXT NOT NULL, id TEXT NOT NULL, revision INTEGER NOT NULL, result TEXT NOT NULL, PRIMARY KEY(task_id,id,revision))")
        db.execute("CREATE TABLE requests (task_id TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', response TEXT, PRIMARY KEY(task_id,id))")
        db.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL)")
        db.execute("INSERT INTO tasks(id,query,mode,status,plan,used_requests,revision,final,owner) VALUES('task-e2e','inspect target','sequential','succeeded','[]',1,2,'done','test-owner')")
        db.execute("INSERT INTO steps(task_id,id,revision,result) VALUES('task-e2e','step-1',1,'{\"state\":\"succeeded\"}')")
        db.execute("INSERT INTO requests(task_id,id,kind,payload,status,response) VALUES('task-e2e','approval-1','input','{\"approvals\":[{\"command\":\"echo safe\"}]}','answered','{\"decision\":\"approve\"}')")
        db.execute("INSERT INTO events(task_id,kind,payload) VALUES('task-e2e','created','{\"mode\":\"sequential\"}')")
        db.execute("INSERT INTO events(task_id,kind,payload) VALUES('task-e2e','request_queued','{\"request_id\":\"approval-1\",\"kind\":\"input\"}')")
        db.execute("INSERT INTO events(task_id,kind,payload) VALUES('task-e2e','response_recorded','{\"request_id\":\"approval-1\"}')")
        db.execute("INSERT INTO events(task_id,kind,payload) VALUES('task-e2e','model_request_started','{\"model_requests\":1,\"step_id\":\"step-1\",\"substep\":1}')")
        db.execute("INSERT INTO events(task_id,kind,payload) VALUES('task-e2e','audit','{\"correlation_id\":\"noca-request-1\"}')")

    model_path = tmp_path / "model-router.jsonl"
    controller_path = tmp_path / "target-vm.jsonl"
    model = CaptureJournal(model_path, collector_id="e2e-model-router")
    controller = CaptureJournal(controller_path, collector_id="e2e-target-vm")
    model.append_exchange(
        capture_type="model_exchange",
        boundary="noca-model-router",
        method="POST",
        path="/v1/chat/completions",
        request_body=b'{"prompt":"do not retain this prompt"}',
        response_body=b'{"answer":"do not retain this answer"}',
        outcome="response_received",
        status_code=200,
        correlation_id="noca-request-1",
    )
    controller.append_exchange(
        capture_type="controller_exchange",
        boundary="browser-controller",
        method="POST",
        path="/navigation/go_to_url",
        request_body=b'{"url":"https://example.com"}',
        response_body=b'{"ok":true}',
        outcome="response_received",
        status_code=200,
        correlation_id="noca-request-1",
    )

    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    output = tmp_path / "complete-task-evidence.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    created = run_cli(
        "create-noca-evidence",
        "--state-dir", state,
        "--task-id", "task-e2e",
        "--capture-journal", model_path, controller_path,
        "--output", output,
        "--private-key", private,
    )
    assert created.returncode == 0, created.stderr
    summary = json.loads(created.stdout)
    assert summary["run_id"] == "noca-task:task-e2e"
    assert summary["task"]["step_revision_count"] == 1
    assert summary["task"]["request_count"] == 1
    assert summary["capture"]["journal_count"] == 2
    assert summary["combined_event_count"] > 0

    package = json.loads(output.read_text(encoding="utf-8"))
    event_types = [item["event"]["event_type"] for item in package["events"]]
    assert "noca_export_header" in event_types
    assert "noca_step_revision" in event_types
    assert "noca_approval_record" in event_types
    assert event_types.count("host_capture_journal_header") == 2
    package_bytes = output.read_bytes()
    assert b"do not retain this prompt" not in package_bytes
    assert b"do not retain this answer" not in package_bytes

    verified = run_cli("verify", "--input", output, "--public-key", public)
    assert verified.returncode == 0, verified.stdout + verified.stderr
    result = json.loads(verified.stdout)
    assert result["valid"] is True
    assert result["capture_journal_status"] == "verified"
    assert result["event_count"] == summary["combined_event_count"]

    report_path = tmp_path / "reconciliation.json"
    reconciled = run_cli(
        "reconcile",
        "--input", output,
        "--public-key", public,
        "--output", report_path,
    )
    assert reconciled.returncode == 0, reconciled.stderr
    report = json.loads(reconciled.stdout)
    assert report["status"] == "corroborated"
    assert report["task"]["model_request_started_events"] == 1
    assert report["task"]["reserved_model_request_count"] == 1
    assert report["linkage"]["shared_identifier_count"] == 1
    assert report_path.is_file()


def test_reconcile_cli_verifies_signature_and_writes_report(tmp_path):
    from noca_evidence.core import create_evidence
    from noca_evidence.signing import generate_keypair

    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    output = tmp_path / "evidence.json"
    report_path = tmp_path / "reconciliation.json"
    run_id = "noca-task:cli-reconcile"
    events = [{
        "event_type": "noca_export_header",
        "payload": {
            "task_id": "cli-reconcile",
            "completeness_claimed": False,
            "scope": "provided-events-only",
        },
    }]
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    package = create_evidence(events, run_id, str(private))
    output.write_text(json.dumps(package), encoding="utf-8")
    result = run_cli(
        "reconcile",
        "--input", output,
        "--public-key", public,
        "--output", report_path,
    )
    assert result.returncode == 5, result.stderr
    report = json.loads(result.stdout)
    assert report["status"] == "unknown"
    assert report["evidence_signature_verified"] is True
    assert report["task_id"] == "cli-reconcile"
    assert report_path.is_file()
    assert json.loads(report_path.read_text(encoding="utf-8")) == report


def test_reconcile_cli_refuses_invalid_signature(tmp_path):
    from noca_evidence.core import create_evidence
    from noca_evidence.signing import generate_keypair

    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    output = tmp_path / "tampered-evidence.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    package = create_evidence(
        [{"event_type": "synthetic", "payload": {"value": "original"}}],
        "synthetic-run",
        str(private),
    )
    package["events"][0]["event"]["payload"]["value"] = "modified"
    output.write_text(json.dumps(package), encoding="utf-8")
    result = run_cli("reconcile", "--input", output, "--public-key", public)
    assert result.returncode == 2
    report = json.loads(result.stdout)
    assert report["status"] == "inconsistent"
    assert report["evidence_signature_verified"] is False


def test_proxy_check_config_rejects_invalid_listener_tls_material(tmp_path):
    import os

    certificate = tmp_path / "certificate.pem"
    private_key = tmp_path / "private-key.pem"
    journal = tmp_path / "capture.jsonl"
    config = tmp_path / "proxy.json"
    certificate.write_text("not a certificate", encoding="utf-8")
    private_key.write_text("not a private key", encoding="utf-8")
    os.chmod(private_key, 0o600)
    if os.name == "nt":
        from noca_evidence.windows_acl import restrict_private_file
        restrict_private_file(private_key)
    config.write_text(json.dumps({
        "listen_host": "0.0.0.0",
        "listen_port": 8443,
        "tls_certificate": str(certificate),
        "tls_private_key": str(private_key),
        "routes": [{
            "name": "computer",
            "prefix": "/computer",
            "upstream_url": "https://127.0.0.1:8000",
            "capture_type": "controller_exchange",
            "require_bearer_env": "NOCA_CAPTURE_TOKEN",
        }],
    }), encoding="utf-8")
    result = run_cli(
        "proxy",
        "--config", config,
        "--journal", journal,
        "--check-config",
    )
    assert result.returncode == 1
    error = json.loads(result.stderr)
    assert "listener certificate and private key could not be loaded" in error["error"]


def test_create_noca_cli_preflights_aggregate_page_file_size(tmp_path):
    source = tmp_path / "oversized-page.json"
    with source.open("wb") as stream:
        stream.truncate(24 * 1024 * 1024 + 1)
    output = tmp_path / "should-not-exist.json"
    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0

    result = run_cli(
        "create-noca",
        "--input", source,
        "--output", output,
        "--private-key", private,
    )
    assert result.returncode == 1
    error = json.loads(result.stderr)
    assert "aggregate source limit" in error["error"]
    assert not output.exists()


def test_create_noca_cli_preflights_event_page_count(tmp_path):
    pages = []
    for index in range(33):
        path = tmp_path / f"page-{index}.json"
        path.write_text(
            json.dumps({"task_id": "too-many-pages", "events": []}),
            encoding="utf-8",
        )
        pages.append(path)
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    output = tmp_path / "should-not-exist.json"
    assert run_cli("keygen", "--private-key", private, "--public-key", public).returncode == 0
    result = run_cli(
        "create-noca",
        "--input", *pages,
        "--output", output,
        "--private-key", private,
    )
    assert result.returncode == 1
    assert "page limit" in json.loads(result.stderr)["error"]
    assert not output.exists()


def test_create_noca_enforces_aggregate_source_limit_during_each_file_read(
    tmp_path, monkeypatch, capsys
):
    import noca_evidence.cli as cli

    first = tmp_path / "page-1.json"
    second = tmp_path / "page-2.json"
    first.write_text(json.dumps({"task_id": "bounded-task", "events": []}), encoding="utf-8")
    second.write_text(json.dumps({"task_id": "bounded-task", "events": []}), encoding="utf-8")
    first_size = first.stat().st_size
    total_size = first_size + second.stat().st_size
    monkeypatch.setattr(cli, "MAX_SOURCE_EXPORT_BYTES", total_size - 1)
    output = tmp_path / "must-not-exist.json"
    monkeypatch.setattr(sys, "argv", [
        "noca-evidence", "create-noca",
        "--input", str(first), str(second),
        "--output", str(output),
        "--private-key", str(tmp_path / "unused-private.pem"),
    ])

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 1
    captured = capsys.readouterr()
    error = json.loads(captured.err)
    assert "aggregate source limit" in error["error"]
    assert str(total_size - first_size - 1) in error["error"]
    assert not output.exists()
