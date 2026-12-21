import pytest
from noca_evidence.noca import normalize_noca_pages, normalize_noca_sqlite
from noca_evidence.core import create_evidence, verify_evidence
from noca_evidence.signing import generate_keypair

def page(task="task-1", events=None):
    return {"command": "events", "task_id": task, "ok": True, "data": {"events": events or []}}

def test_imports_documented_noca_cli_envelope_and_preserves_source_seq():
    raw = page(events=[{"seq": 2, "kind": "created", "data": {"mode": "sequential"}},
                       {"seq": 8, "kind": "audit", "data": {"event": "tool_started"}}])
    run_id, events, info = normalize_noca_pages(raw)
    assert run_id == "noca-task:task-1"
    assert events[0]["event_type"] == "noca_export_header"
    assert events[1]["payload"]["noca_seq"] == 2
    assert events[2]["payload"]["noca_seq"] == 8
    assert info["completeness_claimed"] is False
    assert info["capture_method"] == "noca-task-events-cli-json"

def test_accepts_multiple_ordered_responses_and_global_sequence_gaps():
    raw = [page(events=[{"seq": 4, "kind": "created", "data": {}}]),
           page(events=[{"seq": 12, "kind": "audit", "data": {"phase": "executor"}}])]
    _, events, info = normalize_noca_pages(raw)
    assert info["page_count"] == 2
    assert [e["payload"].get("noca_seq") for e in events[1:]] == [4, 12]

def test_rejects_mixed_task_ids():
    with pytest.raises(ValueError, match="same task_id"):
        normalize_noca_pages([page("one"), page("two")])

def test_rejects_failed_cli_response():
    raw = page()
    raw["ok"] = False
    with pytest.raises(ValueError, match="successful"):
        normalize_noca_pages(raw)

def test_rejects_non_monotonic_or_duplicate_source_sequences():
    raw = page(events=[{"seq": 7, "kind": "created", "data": {}},
                       {"seq": 7, "kind": "audit", "data": {}}])
    with pytest.raises(ValueError, match="strictly increasing"):
        normalize_noca_pages(raw)

def test_rejects_wrong_command_or_missing_event_data():
    raw = page()
    raw["command"] = "status"
    with pytest.raises(ValueError, match="command"):
        normalize_noca_pages(raw)
    with pytest.raises(ValueError, match="missing data"):
        normalize_noca_pages(page(events=[{"seq": 1, "kind": "created"}]))

@pytest.fixture
def keys_fixture(tmp_path):
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_keypair(str(private), str(public))
    return str(private), str(public)

def test_noca_evidence_is_signed_and_verifiable(keys_fixture):
    private, public = keys_fixture
    run_id, events, _ = normalize_noca_pages(page(events=[{"seq": 3, "kind": "created", "data": {"mode": "parallel"}}]))
    package = create_evidence(events, run_id, private)
    assert verify_evidence(package, public)["valid"]
    package["events"][1]["event"]["payload"]["data"]["mode"] = "tampered"
    assert not verify_evidence(package, public)["valid"]

def make_noca_db(state_dir, *, version=1, task_id="task-db", events=None):
    import sqlite3
    db_path = state_dir / "tasks.sqlite3"
    with sqlite3.connect(db_path) as db:
        db.execute(f"PRAGMA user_version={version}")
        db.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, query TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL, plan TEXT NOT NULL DEFAULT '[]', used_requests INTEGER NOT NULL DEFAULT 0, revision INTEGER NOT NULL DEFAULT 0, final TEXT, owner TEXT)")
        db.execute("CREATE TABLE steps (task_id TEXT NOT NULL, id TEXT NOT NULL, revision INTEGER NOT NULL, result TEXT NOT NULL, PRIMARY KEY(task_id,id,revision))")
        db.execute("CREATE TABLE requests (task_id TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', response TEXT, PRIMARY KEY(task_id,id))")
        db.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL)")
        db.execute("INSERT INTO tasks(id,query,mode,status,plan,used_requests,revision,final,owner) VALUES(?,?,?,?,?,?,?,?,?)", (task_id, "test task", "sequential", "succeeded", "[]", 1, 5, "task complete", "test-owner"))
        db.execute("INSERT INTO tasks(id,query,mode,status,plan,used_requests,revision,final,owner) VALUES(?,?,?,?,?,?,?,?,?)", ("other-task", "other task", "sequential", "running", "[]", 0, 2, None, "test-owner"))
        db.execute("INSERT INTO steps(task_id,id,revision,result) VALUES(?,?,?,?)", (task_id, "step-1", 2, '{"state":"succeeded","stdout":"done"}'))
        db.execute("INSERT INTO requests(task_id,id,kind,payload,status,response) VALUES(?,?,?,?,?,?)", (task_id, "approval-1", "input", '{"approvals":[{"service":"terminal","command":"echo safe"}]}', "answered", '{"decision":"approve"}'))
        selected = events or [("created", '{"mode":"parallel"}'), ("audit", '{"event":"tool_started"}')]
        for index, (kind, payload) in enumerate(selected):
            db.execute("INSERT INTO events(task_id,kind,payload) VALUES(?,?,?)", (task_id, kind, payload))
            if index == 0:
                db.execute("INSERT INTO events(task_id,kind,payload) VALUES(?,?,?)", ("other-task", "created", "{}"))
    return db_path

def test_sqlite_import_reads_all_task_events_and_marks_snapshot_scope(tmp_path):
    import sqlite3
    make_noca_db(tmp_path)
    run_id, events, info = normalize_noca_sqlite(str(tmp_path), "task-db")
    assert run_id == "noca-task:task-db"
    source_events = [event for event in events if event["event_type"] == "noca_event"]
    assert [event["payload"].get("noca_seq") for event in source_events] == [1, 3]
    assert info["completeness_claimed"] is True
    assert info["capture_method"] == "sqlite-read-only-transaction"
    assert info["task_status_at_export"] == "succeeded"
    assert info["task_revision_at_export"] == 5
    assert info["step_revision_count"] == 1
    assert info["request_count"] == 1
    assert events[0]["payload"]["adapter_format"] == "0.5.0"
    with sqlite3.connect(tmp_path / "tasks.sqlite3") as db:
        assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3

def test_sqlite_import_rejects_unknown_schema_version(tmp_path):
    make_noca_db(tmp_path, version=2)
    with pytest.raises(ValueError, match="unsupported NOCA SQLite schema version"):
        normalize_noca_sqlite(str(tmp_path), "task-db")

def test_sqlite_import_rejects_missing_task_and_duplicate_json_keys(tmp_path):
    make_noca_db(tmp_path)
    with pytest.raises(ValueError, match="task not found"):
        normalize_noca_sqlite(str(tmp_path), "not-there")
    other = tmp_path / "bad"
    other.mkdir()
    make_noca_db(other, events=[("audit", '{"x":1,"x":2}')])
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        normalize_noca_sqlite(str(other), "task-db")

def test_sqlite_export_package_verifies(keys_fixture, tmp_path):
    private, public = keys_fixture
    make_noca_db(tmp_path)
    run_id, events, _ = normalize_noca_sqlite(str(tmp_path), "task-db")
    package = create_evidence(events, run_id, private)
    assert verify_evidence(package, public)["valid"]
    assert package["events"][0]["event"]["payload"]["completeness_claimed"] is True

def test_imports_current_upstream_task_events_envelope_fixture():
    from pathlib import Path
    fixture = Path(__file__).parent.parent / "examples" / "noca-task-events-v0.0.1.json"
    raw = __import__("json").loads(fixture.read_text(encoding="utf-8"))
    run_id, events, info = normalize_noca_pages(raw)
    assert run_id == "noca-task:task-1"
    assert info["capture_method"] == "noca-task-events-cli-json"
    assert events[1]["payload"]["kind"] == "audit"
    assert events[1]["payload"]["data"] == {"message": "hello"}


def test_imports_current_native_flat_events_response_and_preserves_full_event():
    raw = {
        "task_id": "native-task",
        "events": [{
            "seq": 6,
            "kind": "audit",
            "type": "audit",
            "data": {"action": "tool_started"},
            "workflow_context": {"task_id": "native-task", "phase": "executor"},
        }],
    }
    run_id, events, info = normalize_noca_pages(raw)
    assert run_id == "noca-task:native-task"
    assert info["source_response_shape"] == "native-flat"
    event = events[1]["payload"]
    assert event["kind"] == "audit"
    assert event["source_event"]["type"] == "audit"
    assert event["source_event"]["workflow_context"]["phase"] == "executor"


def test_accepts_mixed_legacy_and_current_event_response_shapes():
    raw = [
        {"task_id": "mixed-task", "events": [{"seq": 2, "kind": "created", "data": {}}]},
        page("mixed-task", [{"seq": 9, "kind": "audit", "data": {"ok": True}}]),
    ]
    _, events, info = normalize_noca_pages(raw)
    assert info["source_response_shape"] == "mixed"
    assert [event["payload"]["noca_seq"] for event in events[1:]] == [2, 9]


def test_native_flat_response_requires_task_identity_and_events_array():
    with pytest.raises(ValueError, match="task_id"):
        normalize_noca_pages({"events": []})
    with pytest.raises(ValueError, match="events must be an array"):
        normalize_noca_pages({"task_id": "native-task", "events": {}})


def test_sqlite_import_includes_step_revisions_and_approval_decisions(tmp_path):
    make_noca_db(tmp_path)
    _, events, info = normalize_noca_sqlite(str(tmp_path), "task-db")
    step = next(event for event in events if event["event_type"] == "noca_step_revision")
    approval = next(event for event in events if event["event_type"] == "noca_approval_record")
    assert step["payload"]["step_id"] == "step-1"
    assert step["payload"]["revision"] == 2
    assert step["payload"]["result"]["state"] == "succeeded"
    assert approval["payload"]["request_id"] == "approval-1"
    assert approval["payload"]["response"] == {"decision": "approve"}
    assert info["completeness_scope"].startswith("task metadata")


def test_sqlite_import_rejects_excessively_nested_task_plan(tmp_path):
    import sqlite3

    make_noca_db(tmp_path)
    nested = "[" * 1001 + "0" + "]" * 1001
    with sqlite3.connect(tmp_path / "tasks.sqlite3") as db:
        db.execute("UPDATE tasks SET plan=? WHERE id='task-db'", (nested,))
    with pytest.raises(ValueError, match="excessively nested JSON"):
        normalize_noca_sqlite(str(tmp_path), "task-db")


def test_native_event_page_count_is_bounded(monkeypatch):
    import noca_evidence.noca as adapter

    monkeypatch.setattr(adapter, "MAX_SOURCE_EVENT_PAGES", 1)
    with pytest.raises(ValueError, match="page limit"):
        normalize_noca_pages([
            page(events=[{"seq": 1, "kind": "created", "data": {}}]),
            page(events=[{"seq": 2, "kind": "audit", "data": {}}]),
        ])


def test_native_event_import_aggregate_source_bytes_are_bounded(monkeypatch):
    import noca_evidence.noca as adapter

    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_BYTES", 128)
    raw = page(events=[{"seq": 1, "kind": "audit", "data": {"value": "x" * 512}}])
    with pytest.raises(ValueError, match="aggregate source limit"):
        normalize_noca_pages(raw)


def test_native_event_import_total_rows_are_bounded(monkeypatch):
    import noca_evidence.noca as adapter

    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_ROWS", 1)
    raw = page(events=[
        {"seq": 1, "kind": "created", "data": {}},
        {"seq": 2, "kind": "audit", "data": {}},
    ])
    with pytest.raises(ValueError, match="record limit"):
        normalize_noca_pages(raw)


def test_sqlite_import_preflights_aggregate_payload_bytes(tmp_path, monkeypatch):
    import sqlite3
    import noca_evidence.noca as adapter

    make_noca_db(tmp_path)
    with sqlite3.connect(tmp_path / "tasks.sqlite3") as db:
        db.execute(
            "UPDATE steps SET result=? WHERE task_id='task-db'",
            ('{"payload":"' + ("x" * 2048) + '"}',),
        )
    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_BYTES", 512)
    with pytest.raises(ValueError, match="aggregate source limit"):
        normalize_noca_sqlite(str(tmp_path), "task-db")


def test_sqlite_import_preflights_aggregate_row_count(tmp_path, monkeypatch):
    import noca_evidence.noca as adapter

    make_noca_db(tmp_path)
    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_ROWS", 1)
    with pytest.raises(ValueError, match="record limit"):
        normalize_noca_sqlite(str(tmp_path), "task-db")


def test_native_sqlite_preflight_counts_large_step_identifier(tmp_path, monkeypatch):
    import sqlite3
    import noca_evidence.noca as adapter

    make_noca_db(tmp_path)
    with sqlite3.connect(tmp_path / "tasks.sqlite3") as db:
        db.execute(
            "UPDATE steps SET id=? WHERE task_id='task-db'",
            ("x" * 2048,),
        )
    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_BYTES", 512)
    with pytest.raises(ValueError, match="aggregate source limit"):
        normalize_noca_sqlite(str(tmp_path), "task-db")


def test_native_sqlite_preflight_counts_request_kind_and_identifier(tmp_path, monkeypatch):
    import sqlite3
    import noca_evidence.noca as adapter

    make_noca_db(tmp_path)
    with sqlite3.connect(tmp_path / "tasks.sqlite3") as db:
        db.execute(
            "UPDATE requests SET id=?, kind=? WHERE task_id='task-db'",
            ("r" * 512, "k" * 512),
        )
    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_BYTES", 512)
    with pytest.raises(ValueError, match="aggregate source limit"):
        normalize_noca_sqlite(str(tmp_path), "task-db")


def test_native_cli_rejects_overlong_task_identifier():
    event_page = {
        "task_id": "t" * 257,
        "events": [],
    }
    with pytest.raises(ValueError, match="at most 256 UTF-8 bytes"):
        normalize_noca_pages(event_page)



def test_native_sqlite_preflight_counts_repeated_task_id_bytes(tmp_path, monkeypatch):
    import noca_evidence.noca as adapter

    task_id = "task-" + ("x" * 195)
    make_noca_db(tmp_path, task_id=task_id)
    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_BYTES", 600)
    with pytest.raises(ValueError, match="aggregate source limit"):
        normalize_noca_sqlite(str(tmp_path), task_id)


def test_native_sqlite_row_limit_includes_selected_task_row(tmp_path, monkeypatch):
    import noca_evidence.noca as adapter

    make_noca_db(tmp_path)
    # Four matching child rows: one step, one request and two events.
    # The selected task row is the fifth source row.
    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_ROWS", 4)
    with pytest.raises(ValueError, match="record limit"):
        normalize_noca_sqlite(str(tmp_path), "task-db")
