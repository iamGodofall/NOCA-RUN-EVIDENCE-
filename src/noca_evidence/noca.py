"""Adapter for current and earlier NOCA agent events CLI JSON responses.

The adapter signs exactly the event records supplied by the operator. It does
not authenticate the origin of the JSON or prove that every event was exported.
"""
from typing import Any

from .core import parse_json_text
from .canonical import canonical_json
from .limits import (
    MAX_SOURCE_EXPORT_BYTES,
    MAX_SOURCE_EXPORT_ROWS,
    MAX_SOURCE_EVENT_PAGES,
)

SOURCE = "https://github.com/NVIDIA/NOCA"


def normalize_noca_pages(raw: Any) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    """Normalize current native output and the earlier documented envelope.

    Current NOCA native CLI output is a top-level task_id plus events array.
    Earlier or alternate CLI builds use command=events, ok=true and data.events.
    Both shapes are accepted.
    """
    pages = raw if isinstance(raw, list) else [raw]
    if not pages:
        raise ValueError("at least one NOCA events response is required")
    if len(pages) > MAX_SOURCE_EVENT_PAGES:
        raise ValueError(
            f"NOCA event import exceeds the {MAX_SOURCE_EVENT_PAGES}-page limit"
        )

    task_id: str | None = None
    source_bytes = 0
    source_row_count = 0
    source_events: list[dict[str, Any]] = []
    response_shapes: list[str] = []
    last_seq = 0

    for page_index, page in enumerate(pages):
        if not isinstance(page, dict):
            raise ValueError(f"NOCA page {page_index} must be a JSON object")
        source_bytes += len(canonical_json(page))
        if source_bytes > MAX_SOURCE_EXPORT_BYTES:
            raise ValueError(
                f"NOCA event import exceeds the {MAX_SOURCE_EXPORT_BYTES}-byte aggregate source limit"
            )

        command = page.get("command")
        if command is not None and command != "events":
            raise ValueError(f"NOCA page {page_index} command must be 'events'")
        if "ok" in page and page["ok"] is not True:
            raise ValueError(f"NOCA page {page_index} is not a successful CLI response")

        page_task = page.get("task_id")
        if (
            not isinstance(page_task, str)
            or not page_task.strip()
            or len(page_task.encode("utf-8", errors="strict")) > 256
        ):
            raise ValueError(f"NOCA page {page_index} has no valid task_id of at most 256 UTF-8 bytes")
        if task_id is None:
            task_id = page_task
        elif page_task != task_id:
            raise ValueError("all NOCA pages must belong to the same task_id")

        if "events" in page:
            events = page["events"]
            response_shape = "native-flat"
        elif command == "events":
            if page.get("ok") is not True:
                raise ValueError(f"NOCA page {page_index} is not a successful CLI response")
            data = page.get("data")
            if not isinstance(data, dict) or "events" not in data:
                raise ValueError(f"NOCA page {page_index} must contain data.events array")
            events = data["events"]
            response_shape = "legacy-envelope"
        else:
            raise ValueError(
                f"NOCA page {page_index} must contain top-level events or an events response envelope"
            )

        if not isinstance(events, list):
            raise ValueError(f"NOCA page {page_index} events must be an array")
        response_shapes.append(response_shape)

        source_row_count += len(events)
        if source_row_count > MAX_SOURCE_EXPORT_ROWS:
            raise ValueError(
                f"NOCA event import exceeds the {MAX_SOURCE_EXPORT_ROWS}-record limit"
            )
        for event_index, event in enumerate(events):
            if not isinstance(event, dict):
                raise ValueError(f"NOCA event {page_index}:{event_index} must be an object")
            seq = event.get("seq")
            if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
                raise ValueError(f"NOCA event {page_index}:{event_index} has invalid seq")
            if seq <= last_seq:
                raise ValueError("NOCA event seq values must be strictly increasing across pages")
            kind = event.get("kind")
            if not isinstance(kind, str) or not kind.strip():
                raise ValueError(f"NOCA event {seq} has invalid kind")
            if "data" not in event:
                raise ValueError(f"NOCA event {seq} is missing data")

            # Keep the familiar fields while retaining every upstream field,
            # including type and workflow_context, for forward compatibility.
            source_events.append({
                "event_type": "noca_event",
                "payload": {
                    "source": SOURCE,
                    "task_id": task_id,
                    "noca_seq": seq,
                    "kind": kind,
                    "data": event["data"],
                    "source_event": dict(event),
                },
            })
            last_seq = seq

    if task_id is None:
        raise ValueError("NOCA task_id could not be determined")

    first_seq = source_events[0]["payload"]["noca_seq"] if source_events else None
    last_source_seq = source_events[-1]["payload"]["noca_seq"] if source_events else None
    response_shape = response_shapes[0] if len(set(response_shapes)) == 1 else "mixed"
    info = {
        "task_id": task_id,
        "capture_method": "noca-task-events-cli-json",
        "page_count": len(pages),
        "source_event_count": len(source_events),
        "first_source_seq": first_seq,
        "last_source_seq": last_source_seq,
        "source_response_shape": response_shape,
        "completeness_claimed": False,
    }
    header = {
        "event_type": "noca_export_header",
        "payload": {
            "source": SOURCE,
            "adapter": "noca-run-evidence",
            "adapter_format": "0.5.0",
            **info,
            "scope": "only-the-events-present-in-the-supplied-responses",
        },
    }
    return f"noca-task:{task_id}", [header, *source_events], info


def normalize_noca_sqlite(state_dir: str, task_id: str):
    """Read task, step, request and event records in one read-only snapshot."""
    import sqlite3
    from contextlib import closing
    from pathlib import Path

    if (
        not isinstance(task_id, str)
        or not task_id.strip()
        or len(task_id.encode("utf-8", errors="strict")) > 256
    ):
        raise ValueError("task_id must be a non-empty string of at most 256 UTF-8 bytes")
    db_path = Path(state_dir).expanduser().resolve() / "tasks.sqlite3"
    if not db_path.is_file():
        raise ValueError(f"NOCA task database not found: {db_path}")

    def strict_json(value):
        return parse_json_text(value)

    uri = db_path.as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version != 1:
                raise ValueError(f"unsupported NOCA SQLite schema version: {version}")

            task_columns = [row[1] for row in db.execute("PRAGMA table_info(tasks)")]
            step_columns = {row[1] for row in db.execute("PRAGMA table_info(steps)")}
            request_columns = {row[1] for row in db.execute("PRAGMA table_info(requests)")}
            event_columns = {row[1] for row in db.execute("PRAGMA table_info(events)")}
            if not {"id", "status", "revision"}.issubset(task_columns):
                raise ValueError("NOCA SQLite tasks table does not match the supported schema")
            if not {"task_id", "id", "revision", "result"}.issubset(step_columns):
                raise ValueError("NOCA SQLite steps table does not match the supported schema")
            if not {"task_id", "id", "kind", "payload", "status", "response"}.issubset(request_columns):
                raise ValueError("NOCA SQLite requests table does not match the supported schema")
            if not {"seq", "task_id", "kind", "payload"}.issubset(event_columns):
                raise ValueError("NOCA SQLite events table does not match the supported schema")

            # Check counts and aggregate raw JSON bytes before fetchall. These
            # queries run inside the same read transaction as the export.
            step_count, step_bytes = db.execute(
                "SELECT COUNT(*), COALESCE(SUM(length(CAST(task_id AS BLOB)) + "
                "length(CAST(id AS BLOB)) + length(CAST(result AS BLOB))), 0) "
                "FROM steps WHERE task_id=?",
                (task_id,),
            ).fetchone()
            request_count, request_bytes = db.execute(
                "SELECT COUNT(*), COALESCE(SUM(length(CAST(task_id AS BLOB)) + "
                "length(CAST(id AS BLOB)) + length(CAST(kind AS BLOB)) + length(CAST(payload AS BLOB)) + "
                "COALESCE(length(CAST(response AS BLOB)), 0)), 0) "
                "FROM requests WHERE task_id=?",
                (task_id,),
            ).fetchone()
            event_count, event_bytes = db.execute(
                "SELECT COUNT(*), COALESCE(SUM(length(CAST(task_id AS BLOB)) + "
                "length(CAST(kind AS BLOB)) + length(CAST(payload AS BLOB))), 0) "
                "FROM events WHERE task_id=?",
                (task_id,),
            ).fetchone()
            source_row_count = 1 + step_count + request_count + event_count
            source_bytes = step_bytes + request_bytes + event_bytes
            if source_row_count > MAX_SOURCE_EXPORT_ROWS:
                raise ValueError(
                    f"NOCA task export exceeds the source record limit of {MAX_SOURCE_EXPORT_ROWS}"
                )
            if source_bytes > MAX_SOURCE_EXPORT_BYTES:
                raise ValueError(
                    f"NOCA task export exceeds the {MAX_SOURCE_EXPORT_BYTES}-byte aggregate source limit"
                )

            task_row = db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if task_row is None:
                raise ValueError("NOCA task not found")
            task_snapshot = dict(zip(task_columns, task_row))
            task_metadata_bytes = sum(
                len(value.encode("utf-8")) if isinstance(value, str)
                else len(value) if isinstance(value, bytes)
                else 0
                for value in task_snapshot.values()
            )
            source_bytes += task_metadata_bytes
            if source_bytes > MAX_SOURCE_EXPORT_BYTES:
                raise ValueError(
                    f"NOCA task export exceeds the {MAX_SOURCE_EXPORT_BYTES}-byte aggregate source limit"
                )
            if "plan" in task_snapshot and isinstance(task_snapshot["plan"], str):
                task_snapshot["plan"] = strict_json(task_snapshot["plan"])

            step_rows = db.execute(
                "SELECT id, revision, result FROM steps WHERE task_id=? ORDER BY id, revision",
                (task_id,),
            ).fetchall()
            request_rows = db.execute(
                "SELECT id, kind, payload, status, response FROM requests WHERE task_id=? ORDER BY rowid",
                (task_id,),
            ).fetchall()
            event_rows = db.execute(
                "SELECT seq, kind, payload FROM events WHERE task_id=? ORDER BY seq",
                (task_id,),
            ).fetchall()
    except sqlite3.Error as exc:
        raise ValueError(f"could not read NOCA task database: {exc}") from exc

    step_records = []
    for step_id, revision, result_text in step_rows:
        if not isinstance(step_id, str) or not step_id:
            raise ValueError("NOCA step has an invalid id")
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
            raise ValueError(f"NOCA step {step_id} has an invalid revision")
        result = strict_json(result_text)
        if not isinstance(result, dict):
            raise ValueError(f"NOCA step {step_id} result must be a JSON object")
        step_records.append({
            "event_type": "noca_step_revision",
            "payload": {
                "source": SOURCE,
                "task_id": task_id,
                "step_id": step_id,
                "revision": revision,
                "result": result,
            },
        })

    request_records = []
    for request_id, kind, payload_text, status, response_text in request_rows:
        if not isinstance(request_id, str) or not request_id:
            raise ValueError("NOCA request has an invalid id")
        if not isinstance(kind, str) or not kind:
            raise ValueError(f"NOCA request {request_id} has an invalid kind")
        if not isinstance(status, str) or not status:
            raise ValueError(f"NOCA request {request_id} has an invalid status")
        payload = strict_json(payload_text)
        if not isinstance(payload, dict):
            raise ValueError(f"NOCA request {request_id} payload must be a JSON object")
        response = strict_json(response_text) if response_text is not None else None
        if response is not None and not isinstance(response, dict):
            raise ValueError(f"NOCA request {request_id} response must be a JSON object or null")
        is_approval = bool(payload.get("approvals"))
        request_records.append({
            "event_type": "noca_approval_record" if is_approval else "noca_request_record",
            "payload": {
                "source": SOURCE,
                "task_id": task_id,
                "request_id": request_id,
                "kind": kind,
                "status": status,
                "payload": payload,
                "response": response,
                "is_approval": is_approval,
            },
        })

    source_events = []
    previous_seq = 0
    for seq, kind, payload_text in event_rows:
        if isinstance(seq, bool) or not isinstance(seq, int) or seq <= previous_seq:
            raise ValueError("NOCA database returned invalid or non-monotonic event sequence")
        if not isinstance(kind, str) or not kind:
            raise ValueError(f"NOCA event {seq} has invalid kind")
        payload = strict_json(payload_text)
        if not isinstance(payload, dict):
            raise ValueError(f"NOCA event {seq} payload must be a JSON object")
        source_events.append({
            "event_type": "noca_event",
            "payload": {
                "source": SOURCE,
                "task_id": task_id,
                "noca_seq": seq,
                "kind": kind,
                "data": payload,
            },
        })
        previous_seq = seq

    first_seq = source_events[0]["payload"]["noca_seq"] if source_events else None
    last_seq = source_events[-1]["payload"]["noca_seq"] if source_events else None
    info = {
        "task_id": task_id,
        "task_status_at_export": task_snapshot.get("status"),
        "task_revision_at_export": task_snapshot.get("revision"),
        "capture_method": "sqlite-read-only-transaction",
        "database_schema_version": version,
        "step_revision_count": len(step_records),
        "request_count": len(request_records),
        "source_event_count": len(source_events),
        "first_source_seq": first_seq,
        "last_source_seq": last_seq,
        "completeness_claimed": True,
        "completeness_scope": (
            "task metadata, all step revisions, all requests and all event rows "
            "for this task visible in one SQLite read transaction"
        ),
    }
    header = {
        "event_type": "noca_export_header",
        "payload": {
            "source": SOURCE,
            "adapter": "noca-run-evidence",
            "adapter_format": "0.5.0",
            **info,
            "task_snapshot": task_snapshot,
        },
    }
    return f"noca-task:{task_id}", [header, *step_records, *request_records, *source_events], info

