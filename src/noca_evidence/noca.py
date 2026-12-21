"""Adapter for the documented NOCA agent events CLI JSON envelope.

The adapter signs exactly the event records supplied by the operator. It does
not authenticate the origin of the JSON or prove that every page was exported.
"""
from typing import Any

SOURCE = "https://github.com/NVIDIA/NOCA"


def normalize_noca_pages(raw: Any) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    """Convert one or more noca-agent events response envelopes."""
    pages = raw if isinstance(raw, list) else [raw]
    if not pages:
        raise ValueError("at least one NOCA events response page is required")
    task_id = None
    source_events: list[dict[str, Any]] = []
    last_seq = -1
    for page_index, page in enumerate(pages):
        if not isinstance(page, dict):
            raise ValueError(f"NOCA page {page_index} must be a JSON object")
        if page.get("command") != "events":
            raise ValueError(f"NOCA page {page_index} command must be 'events'")
        if page.get("ok") is not True:
            raise ValueError(f"NOCA page {page_index} is not a successful CLI response")
        page_task = page.get("task_id")
        if not isinstance(page_task, str) or not page_task.strip():
            raise ValueError(f"NOCA page {page_index} has no valid task_id")
        if task_id is None:
            task_id = page_task
        elif page_task != task_id:
            raise ValueError("all NOCA pages must belong to the same task_id")
        data = page.get("data")
        if not isinstance(data, dict) or not isinstance(data.get("events"), list):
            raise ValueError(f"NOCA page {page_index} must contain data.events array")
        for event_index, event in enumerate(data["events"]):
            if not isinstance(event, dict):
                raise ValueError(f"NOCA event {page_index}:{event_index} must be an object")
            seq = event.get("seq")
            if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
                raise ValueError(f"NOCA event {page_index}:{event_index} has invalid seq")
            if seq <= last_seq:
                raise ValueError("NOCA event seq values must be strictly increasing across pages")
            if not isinstance(event.get("kind"), str) or not event["kind"]:
                raise ValueError(f"NOCA event {seq} has invalid kind")
            if "data" not in event:
                raise ValueError(f"NOCA event {seq} is missing data")
            source_events.append({"event_type": "noca_event", "payload": {
                "source": SOURCE, "task_id": task_id, "noca_seq": seq,
                "kind": event["kind"], "data": event["data"]}})
            last_seq = seq
    if task_id is None:
        raise ValueError("NOCA task_id could not be determined")
    first_seq = source_events[0]["payload"]["noca_seq"] if source_events else None
    last_source_seq = source_events[-1]["payload"]["noca_seq"] if source_events else None
    header = {"event_type": "noca_export_header", "payload": {
        "source": SOURCE, "adapter": "noca-run-evidence", "adapter_format": "0.3.0",
        "task_id": task_id, "capture_method": "noca-task-events-cli-json", "page_count": len(pages), "source_event_count": len(source_events),
        "first_source_seq": first_seq, "last_source_seq": last_source_seq,
        "scope": "only-the-events-present-in-the-supplied-pages", "completeness_claimed": False}}
    return f"noca-task:{task_id}", [header, *source_events], {
        "task_id": task_id, "capture_method": "noca-task-events-cli-json", "page_count": len(pages), "source_event_count": len(source_events),
        "first_source_seq": first_seq, "last_source_seq": last_source_seq,
        "completeness_claimed": False}


def normalize_noca_sqlite(state_dir: str, task_id: str):
    """Read task events from NOCA's documented SQLite schema in one snapshot."""
    import json
    import sqlite3
    from contextlib import closing
    from pathlib import Path
    if not isinstance(task_id, str) or not task_id.strip():
        raise ValueError("task_id must be a non-empty string")
    db_path = Path(state_dir).expanduser().resolve() / "tasks.sqlite3"
    if not db_path.is_file():
        raise ValueError(f"NOCA task database not found: {db_path}")
    def strict_json(value):
        def reject_constant(constant):
            raise ValueError(f"invalid JSON numeric constant: {constant}")
        def reject_duplicates(pairs):
            result = {}
            for key, item in pairs:
                if key in result:
                    raise ValueError(f"duplicate JSON object key: {key}")
                result[key] = item
            return result
        return json.loads(value, parse_constant=reject_constant, object_pairs_hook=reject_duplicates)
    uri = db_path.as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version != 1:
                raise ValueError(f"unsupported NOCA SQLite schema version: {version}")
            task_columns = {row[1] for row in db.execute("PRAGMA table_info(tasks)")}
            event_columns = {row[1] for row in db.execute("PRAGMA table_info(events)")}
            if not {"id", "status", "revision"}.issubset(task_columns) or not {"seq", "task_id", "kind", "payload"}.issubset(event_columns):
                raise ValueError("NOCA SQLite schema does not match the supported task/event tables")
            task_row = db.execute("SELECT status, revision FROM tasks WHERE id=?", (task_id,)).fetchone()
            if task_row is None:
                raise ValueError("NOCA task not found")
            task_status, task_revision = task_row
            rows = db.execute("SELECT seq, kind, payload FROM events WHERE task_id=? ORDER BY seq",
                              (task_id,)).fetchall()
    except sqlite3.Error as exc:
        raise ValueError(f"could not read NOCA task database: {exc}") from exc
    source_events = []
    previous_seq = 0
    for seq, kind, payload_text in rows:
        if isinstance(seq, bool) or not isinstance(seq, int) or seq <= previous_seq:
            raise ValueError("NOCA database returned invalid or non-monotonic event sequence")
        if not isinstance(kind, str) or not kind:
            raise ValueError(f"NOCA event {seq} has invalid kind")
        payload = strict_json(payload_text)
        if not isinstance(payload, dict):
            raise ValueError(f"NOCA event {seq} payload must be a JSON object")
        source_events.append({"event_type": "noca_event", "payload": {
            "source": SOURCE, "task_id": task_id, "noca_seq": seq, "kind": kind, "data": payload}})
        previous_seq = seq
    first_seq = source_events[0]["payload"]["noca_seq"] if source_events else None
    last_seq = source_events[-1]["payload"]["noca_seq"] if source_events else None
    info = {"task_id": task_id, "task_status_at_export": task_status,
            "task_revision_at_export": task_revision, "capture_method": "sqlite-read-only-transaction",
            "database_schema_version": version, "source_event_count": len(source_events),
            "first_source_seq": first_seq, "last_source_seq": last_seq,
            "completeness_claimed": True,
            "completeness_scope": "all rows for this task visible in one SQLite read transaction"}
    header = {"event_type": "noca_export_header", "payload": {
        "source": SOURCE, "adapter": "noca-run-evidence", "adapter_format": "0.3.0", **info}}
    return f"noca-task:{task_id}", [header, *source_events], info
