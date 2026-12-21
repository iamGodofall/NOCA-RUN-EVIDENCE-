"""Read-only adapter for NOCA Lite session request history.

Lite uses a separate lite.sqlite3 store. This adapter preserves persisted
request metadata; it cannot recover response bodies that NOCA does not store.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from .core import parse_json_text
from .limits import MAX_SOURCE_EXPORT_BYTES, MAX_SOURCE_EXPORT_ROWS

SOURCE = "https://github.com/NVIDIA/NOCA"


def _strict_json(value: str) -> Any:
    return parse_json_text(value)

def normalize_noca_lite_sqlite(state_dir: str, session_id: str):
    """Import one Lite session and all request rows visible in one DB snapshot."""
    if (
        not isinstance(session_id, str)
        or not session_id.strip()
        or len(session_id.encode("utf-8", errors="strict")) > 256
    ):
        raise ValueError("session_id must be a non-empty string of at most 256 UTF-8 bytes")

    db_path = Path(state_dir).expanduser().resolve() / "lite.sqlite3"
    if not db_path.is_file():
        raise ValueError(f"NOCA Lite database not found: {db_path}")

    uri = db_path.as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version != 1:
                raise ValueError(f"unsupported NOCA Lite SQLite schema version: {version}")

            session_columns = {row[1] for row in db.execute("PRAGMA table_info(sessions)")}
            request_columns = {row[1] for row in db.execute("PRAGMA table_info(requests)")}
            required_sessions = {"id", "status", "started_at", "ended_at", "replaced_by"}
            required_requests = {
                "seq", "session_id", "started_at", "duration_ms", "service",
                "method", "path", "params", "body", "status_code", "error", "artifact",
            }
            if not required_sessions.issubset(session_columns) or not required_requests.issubset(request_columns):
                raise ValueError("NOCA Lite SQLite schema does not match the supported sessions/requests tables")

            session = db.execute(
                "SELECT id, status, started_at, ended_at, replaced_by FROM sessions WHERE id=?",
                (session_id,),
            ).fetchone()
            if session is None:
                raise ValueError("NOCA Lite session not found")
            session_bytes = sum(
                len(value.encode("utf-8")) for value in session if isinstance(value, str)
            )
            if session_bytes > MAX_SOURCE_EXPORT_BYTES:
                raise ValueError(
                    f"NOCA Lite export exceeds the {MAX_SOURCE_EXPORT_BYTES}-byte aggregate source limit"
                )

            request_count, error_count, request_bytes = db.execute(
                """SELECT
                       COUNT(*),
                       COALESCE(SUM(CASE WHEN error IS NOT NULL OR COALESCE(status_code, 0) >= 400 THEN 1 ELSE 0 END), 0),
                       COALESCE(SUM(
                           length(CAST(session_id AS BLOB)) +
                           length(CAST(started_at AS BLOB)) +
                           length(CAST(service AS BLOB)) +
                           length(CAST(method AS BLOB)) +
                           length(CAST(path AS BLOB)) +
                           length(CAST(params AS BLOB)) +
                           COALESCE(length(CAST(body AS BLOB)), 0) +
                           COALESCE(length(CAST(error AS BLOB)), 0) +
                           COALESCE(length(CAST(artifact AS BLOB)), 0)
                       ), 0)
                   FROM requests WHERE session_id=?""",
                (session_id,),
            ).fetchone()
            if request_count + 1 > MAX_SOURCE_EXPORT_ROWS:
                raise ValueError(
                    f"NOCA Lite export exceeds the source record limit of {MAX_SOURCE_EXPORT_ROWS}"
                )
            if request_bytes + session_bytes > MAX_SOURCE_EXPORT_BYTES:
                raise ValueError(
                    f"NOCA Lite export exceeds the {MAX_SOURCE_EXPORT_BYTES}-byte aggregate source limit"
                )

            rows = db.execute(
                """SELECT seq, session_id, started_at, duration_ms, service, method,
                          path, params, body, status_code, error, artifact
                   FROM requests WHERE session_id=? ORDER BY seq""",
                (session_id,),
            ).fetchall()
    except sqlite3.Error as exc:
        raise ValueError(f"could not read NOCA Lite database: {exc}") from exc

    session_id_value, status, started_at, ended_at, replaced_by = session
    if not isinstance(session_id_value, str) or session_id_value != session_id:
        raise ValueError("NOCA Lite database returned an invalid session identity")
    if status not in {"running", "succeeded", "failed", "interrupted"} or not isinstance(started_at, str):
        raise ValueError("NOCA Lite session metadata has invalid status or started_at")
    if ended_at is not None and not isinstance(ended_at, str):
        raise ValueError("NOCA Lite session ended_at must be a string or null")
    if replaced_by is not None and not isinstance(replaced_by, str):
        raise ValueError("NOCA Lite session replaced_by must be a string or null")

    if request_count != len(rows):
        raise ValueError("NOCA Lite request count changed within the read snapshot")
    request_events = []
    previous_seq = 0
    for row in rows:
        (seq, row_session_id, request_started_at, duration_ms, service, method,
         path, params_text, body, status_code, error, artifact) = row
        if isinstance(seq, bool) or not isinstance(seq, int) or seq <= previous_seq:
            raise ValueError("NOCA Lite database returned invalid or non-monotonic request sequence")
        if row_session_id != session_id:
            raise ValueError(f"NOCA Lite request {seq} belongs to a different session")
        if not isinstance(request_started_at, str):
            raise ValueError(f"NOCA Lite request {seq} has invalid started_at")
        if duration_ms is not None and (isinstance(duration_ms, bool) or not isinstance(duration_ms, int) or duration_ms < 0):
            raise ValueError(f"NOCA Lite request {seq} has invalid duration_ms")
        if status_code is not None and (isinstance(status_code, bool) or not isinstance(status_code, int) or not 100 <= status_code <= 599):
            raise ValueError(f"NOCA Lite request {seq} has invalid status_code")
        for field, value in (("service", service), ("method", method), ("path", path)):
            if not isinstance(value, str):
                raise ValueError(f"NOCA Lite request {seq} has invalid {field}")
        if not isinstance(params_text, str):
            raise ValueError(f"NOCA Lite request {seq} has invalid params storage")
        params = _strict_json(params_text)
        if not isinstance(params, list):
            raise ValueError(f"NOCA Lite request {seq} params must decode to an array")
        for field, value in (("body", body), ("error", error), ("artifact", artifact)):
            if value is not None and not isinstance(value, str):
                raise ValueError(f"NOCA Lite request {seq} has invalid {field}")

        request_events.append({
            "event_type": "noca_lite_request",
            "payload": {
                "source": SOURCE,
                "session_id": session_id,
                "noca_request_seq": seq,
                "started_at": request_started_at,
                "duration_ms": duration_ms,
                "service": service,
                "method": method,
                "path": path,
                "params": params,
                "request_body": body,
                "status_code": status_code,
                "error": error,
                "artifact_reference": artifact,
                "body_semantics": "upstream-redacted-and-truncated-request-body",
                "response_body_available": False,
                "response_bodies_in_source_store": False,
            },
        })
        previous_seq = seq

    header = {
        "event_type": "noca_lite_export_header",
        "payload": {
            "source": SOURCE,
            "adapter": "noca-run-evidence",
            "adapter_format": "0.4.0",
            "capture_method": "sqlite-read-only-transaction",
            "database": "lite.sqlite3",
            "database_schema_version": version,
            "session_id": session_id,
            "session_status_at_export": status,
            "session_started_at": started_at,
            "session_ended_at": ended_at,
            "session_replaced_by": replaced_by,
            "request_count": len(request_events),
            "error_count": error_count or 0,
            "first_request_seq": request_events[0]["payload"]["noca_request_seq"] if request_events else None,
            "last_request_seq": request_events[-1]["payload"]["noca_request_seq"] if request_events else None,
            "completeness_claimed": True,
            "completeness_scope": "all request rows for this session visible in one Lite SQLite read transaction",
            "response_bodies_in_source_store": False,
            "source_authenticity": "not_established",
        },
    }
    info = {
        "session_id": session_id,
        "capture_method": "sqlite-read-only-transaction",
        "database_schema_version": version,
        "request_count": len(request_events),
        "error_count": error_count or 0,
        "completeness_claimed": True,
        "completeness_scope": "all request rows for this session visible in one Lite SQLite read transaction",
        "source_authenticity": "not_established",
    }
    return f"noca-lite:{session_id}", [header, *request_events], info
