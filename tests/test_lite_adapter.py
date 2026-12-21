import sqlite3

import pytest

from noca_evidence.core import create_evidence, verify_evidence
from noca_evidence.lite import normalize_noca_lite_sqlite
from noca_evidence.signing import generate_keypair


def make_lite_db(state_dir, *, version=1, params='[{"key":"value"}]'):
    path = state_dir / "lite.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute(f"PRAGMA user_version={version}")
        db.execute("""CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            status TEXT NOT NULL CHECK (status IN ('running','succeeded','failed','interrupted')),
            started_at TEXT NOT NULL,
            ended_at TEXT,
            replaced_by TEXT
        )""")
        db.execute("""CREATE TABLE requests (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL REFERENCES sessions(id),
            started_at TEXT NOT NULL,
            duration_ms INTEGER,
            service TEXT NOT NULL,
            method TEXT NOT NULL,
            path TEXT NOT NULL,
            params TEXT NOT NULL DEFAULT '[]',
            body TEXT,
            status_code INTEGER,
            error TEXT,
            artifact TEXT
        )""")
        db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)",
                   ("session-1", "succeeded", "2026-12-21T00:00:00+00:00",
                    "2026-12-21T00:01:00+00:00", None))
        db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)",
                   ("session-2", "interrupted", "2026-12-21T00:02:00+00:00", None, None))
        db.execute("""INSERT INTO requests(
            session_id, started_at, duration_ms, service, method, path,
            params, body, status_code, error, artifact
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                   ("session-1", "2026-12-21T00:00:10+00:00", 120, "terminal",
                    "POST", "/command/execute", params,
                    '{"command":"pwd"}', 200, None, None))
        db.execute("""INSERT INTO requests(
            session_id, started_at, duration_ms, service, method, path,
            params, body, status_code, error, artifact
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                   ("session-2", "2026-12-21T00:02:10+00:00", 5, "computer",
                    "GET", "/screenshot/", "[]", None, 200, None, "lite/session-2/screen.png"))
    return path


def test_lite_import_preserves_session_and_request_scope(tmp_path):
    make_lite_db(tmp_path)
    run_id, events, info = normalize_noca_lite_sqlite(str(tmp_path), "session-1")
    assert run_id == "noca-lite:session-1"
    assert info["request_count"] == 1
    assert info["error_count"] == 0
    assert info["completeness_claimed"] is True
    assert events[0]["event_type"] == "noca_lite_export_header"
    assert events[0]["payload"]["session_status_at_export"] == "succeeded"
    assert events[0]["payload"]["error_count"] == 0
    request = events[1]["payload"]
    assert request["noca_request_seq"] == 1
    assert request["service"] == "terminal"
    assert request["params"] == [{"key": "value"}]
    assert request["request_body"] == '{"command":"pwd"}'
    assert request["response_bodies_in_source_store"] is False
    assert request["artifact_reference"] is None


def test_lite_import_does_not_mix_sessions(tmp_path):
    make_lite_db(tmp_path)
    _, events, _ = normalize_noca_lite_sqlite(str(tmp_path), "session-1")
    assert all(event["payload"].get("session_id", "session-1") == "session-1"
               for event in events[1:])


def test_lite_import_rejects_unknown_schema_and_missing_session(tmp_path):
    make_lite_db(tmp_path, version=2)
    with pytest.raises(ValueError, match="unsupported NOCA Lite SQLite schema version"):
        normalize_noca_lite_sqlite(str(tmp_path), "session-1")
    other = tmp_path / "other"
    other.mkdir()
    make_lite_db(other)
    with pytest.raises(ValueError, match="session not found"):
        normalize_noca_lite_sqlite(str(other), "missing")


def test_lite_import_rejects_malformed_or_non_array_params(tmp_path):
    make_lite_db(tmp_path, params='{"not":"an array"}')
    with pytest.raises(ValueError, match="params must decode to an array"):
        normalize_noca_lite_sqlite(str(tmp_path), "session-1")
    other = tmp_path / "other"
    other.mkdir()
    make_lite_db(other, params='{"x":1,"x":2}')
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        normalize_noca_lite_sqlite(str(other), "session-1")


def test_lite_evidence_is_signed_and_source_metadata_is_reported(tmp_path):
    make_lite_db(tmp_path)
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_keypair(str(private), str(public))
    run_id, events, _ = normalize_noca_lite_sqlite(str(tmp_path), "session-1")
    package = create_evidence(events, run_id, str(private))
    result = verify_evidence(package, str(public))
    assert result["valid"], result["errors"]
    assert result["source_metadata_status"] == "signed_and_chain_verified"
    assert result["source_metadata"]["session_id"] == "session-1"
    assert result["source_metadata"]["request_count"] == 1
    assert result["source_metadata"]["error_count"] == 0
    assert result["source_authenticity"] == "not_established"


def test_lite_error_count_includes_http_failures_and_transport_errors(tmp_path):
    make_lite_db(tmp_path)
    with sqlite3.connect(tmp_path / "lite.sqlite3") as db:
        db.execute(
            """INSERT INTO requests(
                session_id, started_at, duration_ms, service, method, path,
                params, body, status_code, error, artifact
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            ("session-1", "2026-12-21T00:00:20+00:00", 30, "browser",
             "GET", "/health", "[]", None, 503, None, None),
        )
        db.execute(
            """INSERT INTO requests(
                session_id, started_at, duration_ms, service, method, path,
                params, body, status_code, error, artifact
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            ("session-1", "2026-12-21T00:00:30+00:00", 5, "terminal",
             "POST", "/command/execute", "[]", None, None, "service_timeout", None),
        )
    _, events, info = normalize_noca_lite_sqlite(str(tmp_path), "session-1")
    assert info["request_count"] == 3
    assert info["error_count"] == 2
    assert events[0]["payload"]["request_count"] == 3
    assert events[0]["payload"]["error_count"] == 2


def test_lite_import_handles_a_session_with_no_requests(tmp_path):
    make_lite_db(tmp_path)
    # The shared fixture includes a second-session request for isolation tests.
    # Remove it here so this case exercises a session with genuinely no rows.
    with sqlite3.connect(tmp_path / "lite.sqlite3") as db:
        db.execute("DELETE FROM requests WHERE session_id='session-2'")
    run_id, events, info = normalize_noca_lite_sqlite(str(tmp_path), "session-2")
    assert run_id == "noca-lite:session-2"
    assert info["request_count"] == 0
    assert info["error_count"] == 0
    assert len(events) == 1
    assert events[0]["event_type"] == "noca_lite_export_header"
    assert events[0]["payload"]["first_request_seq"] is None
    assert events[0]["payload"]["last_request_seq"] is None

    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_keypair(str(private), str(public))
    package = create_evidence(events, run_id, str(private))
    result = verify_evidence(package, str(public))
    assert result["valid"], result["errors"]
    assert result["source_metadata"]["request_count"] == 0
    assert result["source_metadata"]["error_count"] == 0


def test_lite_import_rejects_excessively_nested_request_params(tmp_path):
    nested = "[" * 1001 + "0" + "]" * 1001
    make_lite_db(tmp_path, params=nested)
    with pytest.raises(ValueError, match="excessively nested JSON"):
        normalize_noca_lite_sqlite(str(tmp_path), "session-1")


def test_lite_import_preflights_aggregate_payload_bytes(tmp_path, monkeypatch):
    import noca_evidence.lite as adapter

    make_lite_db(tmp_path)
    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_BYTES", 16)
    with pytest.raises(ValueError, match="aggregate source limit"):
        normalize_noca_lite_sqlite(str(tmp_path), "session-1")


def test_lite_import_preflights_request_count(tmp_path, monkeypatch):
    import noca_evidence.lite as adapter

    make_lite_db(tmp_path)
    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_ROWS", 0)
    with pytest.raises(ValueError, match="record limit"):
        normalize_noca_lite_sqlite(str(tmp_path), "session-1")


def test_lite_session_identifier_is_bounded(tmp_path):
    make_lite_db(tmp_path)
    with pytest.raises(ValueError, match="at most 256 UTF-8 bytes"):
        normalize_noca_lite_sqlite(str(tmp_path), "s" * 257)


def test_lite_request_preflight_counts_session_id_column(tmp_path, monkeypatch):
    import sqlite3
    import noca_evidence.lite as adapter

    make_lite_db(tmp_path)
    session_id = "session-" + ("x" * 100)
    with sqlite3.connect(tmp_path / "lite.sqlite3") as db:
        db.execute(
            "UPDATE sessions SET id=? WHERE id='session-1'",
            (session_id,),
        )
        db.execute(
            "UPDATE requests SET session_id=? WHERE session_id='session-1'",
            (session_id,),
        )
    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_BYTES", 200)
    with pytest.raises(ValueError, match="aggregate source limit"):
        normalize_noca_lite_sqlite(str(tmp_path), session_id)



def test_lite_row_limit_includes_selected_session_row(tmp_path, monkeypatch):
    import noca_evidence.lite as adapter

    make_lite_db(tmp_path)
    # One request plus the selected session row.
    monkeypatch.setattr(adapter, "MAX_SOURCE_EXPORT_ROWS", 1)
    with pytest.raises(ValueError, match="record limit"):
        normalize_noca_lite_sqlite(str(tmp_path), "session-1")
