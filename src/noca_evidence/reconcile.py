"""Deterministic reconciliation of NOCA task records and host observations.

The report distinguishes internal consistency from source authenticity,
collector trust, network coverage and causal linkage. A matching opaque
identifier is a link hint, not proof that two records describe the same
real-world action.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from typing import Any

from .canonical import canonical_json

FORMAT = "noca-reconciliation/0.1"
_ARTIFACT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}")
_REQUEST_TRANSITIONS = {
    "request_applied": "applied",
    "request_consumed": "consumed",
    "request_superseded": "superseded",
}


def _event_parts(item: Any) -> tuple[str | None, dict[str, Any] | None, int | None]:
    if not isinstance(item, dict):
        return None, None, None
    sequence = item.get("sequence", item.get("seq"))
    evidence_sequence = (
        sequence if isinstance(sequence, int) and not isinstance(sequence, bool) else None
    )
    event = item.get("event")
    if not isinstance(event, dict):
        return None, None, evidence_sequence
    event_type = event.get("event_type")
    payload = event.get("payload")
    if not isinstance(event_type, str):
        return None, None, item.get("seq") if isinstance(item.get("seq"), int) else None
    return event_type, payload if isinstance(payload, dict) else None, evidence_sequence


def _opaque_id(value: str) -> str:
    """Return a stable digest even for malformed Unicode in signed input.

    JSON permits escaped lone surrogates. Reconciliation must report malformed
    evidence rather than crash while trying to redact one of its identifiers.
    surrogatepass preserves the original code point sequence in the digest input.
    """
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()


def reconcile_evidence(
    package: dict[str, Any],
    verification_result: dict[str, Any],
) -> dict[str, Any]:
    """Reconcile a package only after signature and chain verification.

    Status values:
      corroborated: at least one shared opaque identifier links host and NOCA
                    records, with no detected contradiction or partial response.
      inconsistent: a deterministic contradiction exists between the NOCA
                    task tables and its own event log, or a package binding fails.
      incomplete: at least one host response was explicitly partial.
      unknown: no trustworthy cross-source link was available.

    "corroborated" is deliberately limited to identifier agreement. It does not
    mean the source is authentic, the network path is complete, or the linked
    records prove causation.
    """
    if not isinstance(package, dict):
        return {
            "format": FORMAT,
            "status": "inconsistent",
            "evidence_signature_verified": False,
            "findings": [{
                "code": "MALFORMED_EVIDENCE_PACKAGE",
                "severity": "error",
                "message": "Evidence package must be an object.",
            }],
            "coverage": {
                "host_network_path": "not_established",
                "collector_authenticity": "not_established",
                "cross_host_causality": "not_established",
            },
        }
    if not isinstance(verification_result, dict) or verification_result.get("valid") is not True:
        return {
            "format": FORMAT,
            "status": "inconsistent",
            "evidence_signature_verified": False,
            "findings": [{
                "code": "EVIDENCE_NOT_VERIFIED",
                "severity": "error",
                "message": "Evidence signature or chain verification did not succeed.",
            }],
            "coverage": {
                "host_network_path": "not_established",
                "collector_authenticity": "not_established",
                "cross_host_causality": "not_established",
            },
        }
    supplied_package_digest = verification_result.get("package_sha256")
    try:
        actual_package_digest = hashlib.sha256(canonical_json(package)).hexdigest()
    except (TypeError, ValueError, RecursionError):
        actual_package_digest = None
    if (
        not isinstance(supplied_package_digest, str)
        or len(supplied_package_digest) != 64
        or any(character not in "0123456789abcdef" for character in supplied_package_digest)
        or actual_package_digest is None
        or supplied_package_digest != actual_package_digest
    ):
        return {
            "format": FORMAT,
            "status": "inconsistent",
            "evidence_signature_verified": False,
            "findings": [{
                "code": "VERIFICATION_PACKAGE_MISMATCH",
                "severity": "error",
                "message": "Verification receipt is missing or does not bind to this exact evidence package.",
            }],
            "coverage": {
                "host_network_path": "not_established",
                "collector_authenticity": "not_established",
                "cross_host_causality": "not_established",
            },
        }
    if not isinstance(package, dict) or not isinstance(package.get("events"), list):
        return {
            "format": FORMAT,
            "status": "inconsistent",
            "evidence_signature_verified": True,
            "findings": [{
                "code": "MALFORMED_EVIDENCE_EVENTS",
                "severity": "error",
                "message": "Verified package does not contain an event array.",
            }],
            "coverage": {
                "host_network_path": "not_established",
                "collector_authenticity": "not_established",
                "cross_host_causality": "not_established",
            },
        }

    events = package["events"]
    run_id = package.get("run_id")
    source_headers: list[dict[str, Any]] = []
    lite_headers: list[dict[str, Any]] = []
    lite_request_records: list[dict[str, Any]] = []
    step_records: list[dict[str, Any]] = []
    request_records: list[dict[str, Any]] = []
    noca_events: list[dict[str, Any]] = []
    capture_groups: list[dict[str, Any]] = []
    artifact_observations: list[dict[str, Any]] = []
    artifact_handoff_checks: list[dict[str, Any]] = []
    artifact_observation_order: dict[str, int] = {}
    artifact_handoff_order: dict[str, int] = {}
    current_group: dict[str, Any] | None = None
    findings: list[dict[str, Any]] = []

    def finding(code: str, severity: str, message: str, **context: Any) -> None:
        item = {"code": code, "severity": severity, "message": message}
        if context:
            item["context"] = context
        findings.append(item)

    recognized_event_types = {
        "noca_export_header",
        "noca_lite_export_header",
        "noca_lite_request",
        "noca_step_revision",
        "noca_request_record",
        "noca_approval_record",
        "noca_event",
        "artifact_observed",
        "artifact_handoff_check",
        "host_capture_journal_header",
        "host_capture_observation",
    }

    for index, linked in enumerate(events):
        event_type, payload, seq = _event_parts(linked)
        if event_type is None:
            finding(
                "MALFORMED_EVIDENCE_EVENT",
                "error",
                "An evidence event record has no valid event envelope or event type.",
                event_index=index,
                evidence_sequence=seq,
            )
            continue
        if event_type in recognized_event_types and payload is None:
            finding(
                "MALFORMED_EVIDENCE_EVENT_PAYLOAD",
                "error",
                "A recognized evidence event does not contain an object payload.",
                event_index=index,
                evidence_sequence=seq,
                event_type=event_type,
            )
            continue
        if event_type == "noca_export_header":
            if payload is not None:
                source_headers.append(payload)
        elif event_type == "noca_lite_export_header":
            if payload is not None:
                lite_headers.append(payload)
        elif event_type == "noca_lite_request":
            if payload is not None:
                lite_request_records.append(payload)
        elif event_type == "noca_step_revision":
            if payload is not None:
                step_records.append(payload)
        elif event_type in ("noca_request_record", "noca_approval_record"):
            if payload is not None:
                request_records.append(payload)
        elif event_type == "noca_event":
            if payload is not None:
                noca_events.append(payload)
        elif event_type == "artifact_observed":
            if payload is not None:
                artifact_observations.append(payload)
                artifact_id = payload.get("artifact_id")
                if isinstance(artifact_id, str) and artifact_id not in artifact_observation_order:
                    artifact_observation_order[artifact_id] = index
        elif event_type == "artifact_handoff_check":
            if payload is not None:
                artifact_handoff_checks.append(payload)
                artifact_id = payload.get("artifact_id")
                if isinstance(artifact_id, str) and artifact_id not in artifact_handoff_order:
                    artifact_handoff_order[artifact_id] = index
        elif event_type == "host_capture_journal_header":
            if current_group is not None:
                capture_groups.append(current_group)
            if payload is None:
                current_group = None
            else:
                current_group = {"header": payload, "observations": []}
        elif event_type == "host_capture_observation":
            if current_group is None:
                finding(
                    "ORPHAN_CAPTURE_OBSERVATION",
                    "error",
                    "A host capture observation is not inside a declared collector group.",
                    event_index=index,
                    evidence_sequence=seq,
                )
            elif payload is None or not isinstance(payload.get("collector_record"), dict):
                finding(
                    "MALFORMED_CAPTURE_OBSERVATION",
                    "error",
                    "A host capture observation does not contain a collector record.",
                    event_index=index,
                )
            else:
                current_group["observations"].append(payload["collector_record"])
        else:
            # Capture groups must remain contiguous in the package.
            if current_group is not None:
                capture_groups.append(current_group)
                current_group = None
    if current_group is not None:
        capture_groups.append(current_group)

    if len(source_headers) > 1:
        finding("MULTIPLE_NOCA_EXPORT_HEADERS", "error",
                "More than one NOCA task export header exists in one package.")
    if len(lite_headers) > 1:
        finding("MULTIPLE_NOCA_LITE_EXPORT_HEADERS", "error",
                "More than one NOCA Lite export header exists in one package.")
    if source_headers and lite_headers:
        finding("MIXED_NOCA_SOURCE_TYPES", "error",
                "Native/Codex task evidence and Lite session evidence must not share one package.")
    source_header = source_headers[0] if source_headers else None
    lite_header = lite_headers[0] if lite_headers else None
    task_id = source_header.get("task_id") if source_header else None
    task_snapshot = source_header.get("task_snapshot") if source_header else None
    session_id = lite_header.get("session_id") if lite_header else None

    if not isinstance(task_id, str) or not task_id:
        if source_header is not None:
            finding("INVALID_NOCA_TASK_ID", "error",
                    "The NOCA export header contains no valid task ID.")
    if task_id is not None:
        expected_run_id = f"noca-task:{task_id}"
        if run_id != expected_run_id:
            finding(
                "TASK_RUN_ID_MISMATCH", "error",
                "Package run_id does not match the task ID in its NOCA export header.",
                expected_run_id=expected_run_id,
                package_run_id=run_id,
            )

    if lite_header is not None:
        if not isinstance(session_id, str) or not session_id:
            finding("INVALID_NOCA_LITE_SESSION_ID", "error",
                    "The NOCA Lite export header contains no valid session ID.")
        else:
            expected_run_id = f"noca-lite:{session_id}"
            if run_id != expected_run_id:
                finding(
                    "LITE_SESSION_RUN_ID_MISMATCH", "error",
                    "Package run_id does not match the session ID in the NOCA Lite export header.",
                    expected_run_id=expected_run_id,
                    package_run_id=run_id,
                )

    if lite_header is None and lite_request_records:
        finding("LITE_REQUESTS_WITHOUT_HEADER", "error",
                "NOCA Lite request records exist without a session export header.")

    lite_last_seq = 0
    lite_error_count = 0
    for lite_request in lite_request_records:
        if session_id is not None and lite_request.get("session_id") != session_id:
            finding("LITE_REQUEST_SESSION_ID_MISMATCH", "error",
                    "A Lite request belongs to a different session.")
        seq = lite_request.get("noca_request_seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq <= lite_last_seq:
            finding("NON_MONOTONIC_LITE_REQUEST_SEQUENCE", "error",
                    "Lite request sequence values are missing, invalid or non-monotonic.")
        else:
            lite_last_seq = seq
        if lite_request.get("response_body_available") is not False:
            finding("LITE_RESPONSE_BODY_CLAIM_MISMATCH", "error",
                    "Lite export must explicitly state that response bodies are unavailable.")
        if lite_request.get("response_bodies_in_source_store") is not False:
            finding("LITE_SOURCE_RESPONSE_BODY_CLAIM_MISMATCH", "error",
                    "Lite source-store response body availability claim is inconsistent.")
        status_code = lite_request.get("status_code")
        error = lite_request.get("error")
        if error is not None or (
            isinstance(status_code, int) and not isinstance(status_code, bool) and status_code >= 400
        ):
            lite_error_count += 1

    if lite_header is not None:
        if lite_header.get("request_count") != len(lite_request_records):
            finding("LITE_REQUEST_COUNT_MISMATCH", "error",
                    "Lite export header request_count differs from the embedded request rows.")
        if lite_header.get("error_count") != lite_error_count:
            finding("LITE_ERROR_COUNT_MISMATCH", "error",
                    "Lite export header error_count differs from the embedded request rows.")
        if lite_header.get("response_bodies_in_source_store") is not False:
            finding("LITE_HEADER_RESPONSE_BODY_CLAIM_MISMATCH", "error",
                    "Lite export header incorrectly claims response-body availability.")

    request_by_id: dict[str, dict[str, Any]] = {}
    for record in request_records:
        request_id = record.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            finding("INVALID_REQUEST_ID", "error",
                    "A NOCA request record has no valid request ID.")
            continue
        if request_id in request_by_id:
            finding("DUPLICATE_REQUEST_RECORD", "error",
                    "The task export contains duplicate request IDs.",
                    request_id_hash=_opaque_id(request_id))
            continue
        request_by_id[request_id] = record

    queued_ids: Counter[str] = Counter()
    queued_kinds: dict[str, str] = {}
    response_ids: Counter[str] = Counter()
    transition_ids: dict[str, Counter[str]] = defaultdict(Counter)
    progress_events: list[dict[str, Any]] = []
    model_request_started = 0
    model_request_steps: Counter[tuple[str, int]] = Counter()
    noca_correlation_ids: set[str] = set()
    last_noca_seq = 0

    for source_event in noca_events:
        kind = source_event.get("kind")
        source_seq = source_event.get("noca_seq")
        if isinstance(source_seq, bool) or not isinstance(source_seq, int) or source_seq <= last_noca_seq:
            finding("NON_MONOTONIC_NOCA_EVENT_SEQUENCE", "error",
                    "NOCA event sequence values are missing, invalid or non-monotonic.")
        else:
            last_noca_seq = source_seq
        if task_id is not None and source_event.get("task_id") != task_id:
            finding("NOCA_EVENT_TASK_ID_MISMATCH", "error",
                    "A NOCA event belongs to a different task than the export header.")
        data = source_event.get("data")
        if not isinstance(data, dict):
            data = {}
        request_id = data.get("request_id")
        if kind == "request_queued" and isinstance(request_id, str):
            queued_ids[request_id] += 1
            request_kind = data.get("kind")
            if isinstance(request_kind, str):
                queued_kinds[request_id] = request_kind
        elif kind == "response_recorded" and isinstance(request_id, str):
            response_ids[request_id] += 1
        elif kind in _REQUEST_TRANSITIONS and isinstance(request_id, str):
            transition_ids[request_id][kind] += 1
        elif kind == "progress":
            progress_events.append(data)
        elif kind == "model_request_started":
            model_request_started += 1
            step_id = data.get("step_id")
            substep = data.get("substep")
            if isinstance(step_id, str) and step_id and isinstance(substep, int) and not isinstance(substep, bool):
                model_request_steps[(step_id, substep)] += 1

        # Only explicit, bounded identifiers are considered link candidates.
        for key in ("correlation_id", "request_id_ref"):
            value = data.get(key)
            if isinstance(value, str) and value and len(value) <= 256:
                noca_correlation_ids.add(value)

    # Do not conflate NOCA request IDs with caller-supplied host correlation IDs.
    # Only an explicitly named correlation_id or request_id_ref is a link hint.
    for request_id, record in request_by_id.items():
        if task_id is not None and record.get("task_id") != task_id:
            finding(
                "REQUEST_RECORD_TASK_ID_MISMATCH", "error",
                "A persisted request record belongs to a different task.",
                request_id_hash=_opaque_id(request_id),
            )
        if queued_ids[request_id] == 0:
            finding(
                "REQUEST_WITHOUT_QUEUE_EVENT", "error",
                "A persisted request has no matching request_queued event.",
                request_id_hash=_opaque_id(request_id),
            )
        elif queued_ids[request_id] > 1:
            finding(
                "DUPLICATE_REQUEST_QUEUE_EVENT", "error",
                "A persisted request has multiple request_queued events.",
                request_id_hash=_opaque_id(request_id),
                event_count=queued_ids[request_id],
            )

        response = record.get("response")
        status = record.get("status")
        record_kind = record.get("kind")
        approval_payload = record.get("payload")
        expected_approval = (
            isinstance(approval_payload, dict) and bool(approval_payload.get("approvals"))
        )
        if record.get("is_approval") is not expected_approval:
            finding(
                "APPROVAL_CLASSIFICATION_MISMATCH", "error",
                "The exported approval flag disagrees with the request payload.",
                request_id_hash=_opaque_id(request_id),
            )
        if queued_ids[request_id] > 0 and request_id not in queued_kinds:
            finding(
                "REQUEST_QUEUE_KIND_MISSING", "error",
                "A request_queued event has no request kind.",
                request_id_hash=_opaque_id(request_id),
            )
        if queued_kinds.get(request_id) and queued_kinds[request_id] != record_kind:
            finding(
                "REQUEST_KIND_MISMATCH", "error",
                "The request queue event kind differs from the persisted request row.",
                request_id_hash=_opaque_id(request_id),
            )
        if status in ("answered", "consumed") and response is None:
            finding(
                "REQUEST_STATUS_WITHOUT_RESPONSE", "error",
                "A request is marked answered or consumed but has no persisted response.",
                request_id_hash=_opaque_id(request_id),
                request_status=status,
            )
        if response is not None:
            if status in ("pending", "applied"):
                finding(
                    "REQUEST_RESPONSE_STATUS_MISMATCH", "error",
                    "A request has a persisted response but remains pending or is marked applied.",
                    request_id_hash=_opaque_id(request_id),
                    request_status=status,
                )
            if response_ids[request_id] > 1:
                finding(
                    "DUPLICATE_RESPONSE_RECORDED_EVENT", "error",
                    "A request has more than one response_recorded event.",
                    request_id_hash=_opaque_id(request_id),
                    event_count=response_ids[request_id],
                )
            if response_ids[request_id] == 0:
                finding(
                    "REQUEST_RESPONSE_WITHOUT_EVENT", "error",
                    "A persisted request response has no matching response_recorded event.",
                    request_id_hash=_opaque_id(request_id),
                )
            if not isinstance(response, dict):
                finding(
                    "MALFORMED_REQUEST_RESPONSE", "error",
                    "A persisted request response is not an object.",
                    request_id_hash=_opaque_id(request_id),
                )
            elif record.get("is_approval") is True:
                if set(response) != {"decision"} or response.get("decision") not in ("approve", "deny"):
                    finding(
                        "INVALID_APPROVAL_RESPONSE", "error",
                        "An approval request has no valid approve/deny decision.",
                        request_id_hash=_opaque_id(request_id),
                    )
            elif set(response) != {"answer"} or not isinstance(response.get("answer"), str) or not response["answer"].strip():
                finding(
                    "INVALID_INPUT_RESPONSE", "error",
                    "A non-approval input request has no non-empty answer.",
                    request_id_hash=_opaque_id(request_id),
                )
        elif response_ids[request_id] > 0:
            finding(
                "RESPONSE_EVENT_WITHOUT_RESPONSE", "error",
                "A response_recorded event exists but the request row has no response.",
                request_id_hash=_opaque_id(request_id),
            )

        required_transition = {
            "applied": "request_applied",
            "consumed": "request_consumed",
            "superseded": "request_superseded",
        }.get(status)
        if required_transition and transition_ids[request_id][required_transition] == 0:
            finding(
                "REQUEST_TRANSITION_WITHOUT_EVENT", "error",
                "A persisted request state has no matching transition event.",
                request_id_hash=_opaque_id(request_id),
                request_status=status,
            )
        if required_transition and transition_ids[request_id][required_transition] > 1:
            finding(
                "DUPLICATE_REQUEST_TRANSITION_EVENT", "error",
                "A persisted request state has multiple matching transition events.",
                request_id_hash=_opaque_id(request_id),
                request_status=status,
            )

    if isinstance(task_snapshot, dict):
        used_requests = task_snapshot.get("used_requests")
        if isinstance(used_requests, int) and not isinstance(used_requests, bool):
            if used_requests != model_request_started:
                finding(
                    "MODEL_REQUEST_ACCOUNTING_MISMATCH", "error",
                    "The task's reserved model request count differs from model_request_started events.",
                    task_used_requests=used_requests,
                    model_request_started_events=model_request_started,
                )

    duplicate_model_steps = [
        {"step_id_hash": _opaque_id(step_id), "substep": substep, "count": count}
        for (step_id, substep), count in model_request_steps.items()
        if count > 1
    ]
    for duplicate in duplicate_model_steps:
        finding(
            "DUPLICATE_MODEL_REQUEST_SUBSTEP", "error",
            "A step/substep pair has more than one model_request_started event.",
            **duplicate,
        )

    for request_id in queued_ids:
        if request_id not in request_by_id:
            finding(
                "QUEUE_EVENT_WITHOUT_REQUEST", "error",
                "A request_queued event has no matching persisted request.",
                request_id_hash=_opaque_id(request_id),
            )
    for request_id in response_ids:
        if request_id not in request_by_id:
            finding(
                "RESPONSE_EVENT_WITHOUT_REQUEST", "error",
                "A response_recorded event has no matching persisted request.",
                request_id_hash=_opaque_id(request_id),
            )
    for request_id, transitions in transition_ids.items():
        if request_id not in request_by_id:
            finding(
                "TRANSITION_EVENT_WITHOUT_REQUEST", "error",
                "A request transition event has no matching persisted request.",
                request_id_hash=_opaque_id(request_id),
            )

    step_index: dict[tuple[int, str], dict[str, Any]] = {}
    for step in step_records:
        if task_id is not None and step.get("task_id") != task_id:
            finding("STEP_RECORD_TASK_ID_MISMATCH", "error",
                    "A step revision belongs to a different task.")
        revision = step.get("revision")
        step_id = step.get("step_id")
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
            finding("INVALID_STEP_REVISION", "error",
                    "A step record has an invalid revision.")
            continue
        if not isinstance(step_id, str) or not step_id:
            finding("INVALID_STEP_ID", "error",
                    "A step record has an invalid step ID.")
            continue
        key = (revision, step_id)
        if key in step_index:
            finding("DUPLICATE_STEP_REVISION", "error",
                    "The task export contains duplicate step/revision records.",
                    revision=revision,
                    step_id_hash=_opaque_id(step_id))
        else:
            step_index[key] = step

    progress_step_count = 0
    for progress in progress_events:
        revision = progress.get("revision")
        step_ids = progress.get("steps", [])
        if not isinstance(step_ids, list):
            finding("MALFORMED_PROGRESS_STEPS", "error",
                    "A progress event has a non-array steps field.")
            continue
        if not step_ids:
            continue
        if isinstance(revision, bool) or not isinstance(revision, int):
            finding("PROGRESS_WITHOUT_REVISION", "error",
                    "A progress event with step updates has no valid revision.")
            continue
        for step_id in step_ids:
            progress_step_count += 1
            if not isinstance(step_id, str) or (revision, step_id) not in step_index:
                finding(
                    "PROGRESS_STEP_RECORD_MISSING", "error",
                    "A progress event references a step revision absent from the task snapshot.",
                    revision=revision,
                    step_id_hash=_opaque_id(step_id) if isinstance(step_id, str) else None,
                )

    capture_record_count = 0
    capture_types: Counter[str] = Counter()
    outcomes: Counter[str] = Counter()
    routes: set[str] = set()
    target_labels: set[str] = set()
    capture_correlation_ids: set[str] = set()
    request_bytes = 0
    response_bytes = 0
    incomplete_response_count = 0

    for group_index, group in enumerate(capture_groups):
        header = group["header"]
        collector_id = header.get("collector_id")
        if not isinstance(collector_id, str) or not collector_id:
            finding("INVALID_CAPTURE_COLLECTOR_ID", "error",
                    "A capture group has no valid collector ID.",
                    group_index=group_index)
        observations = group["observations"]
        if header.get("record_count") != len(observations):
            finding("CAPTURE_GROUP_COUNT_MISMATCH", "error",
                    "A capture group's declared record count differs from its observations.",
                    group_index=group_index)
        for record in observations:
            event = record.get("event")
            if not isinstance(event, dict):
                continue
            capture_record_count += 1
            capture_types[str(event.get("capture_type"))] += 1
            outcome = event.get("outcome")
            outcomes[str(outcome)] += 1
            if outcome == "response_incomplete":
                incomplete_response_count += 1
            if isinstance(event.get("boundary"), str):
                routes.add(event["boundary"])
            if isinstance(event.get("target_label"), str):
                target_labels.add(event["target_label"])
            request_size = event.get("request_bytes")
            response_size = event.get("response_bytes")
            if isinstance(request_size, int) and not isinstance(request_size, bool):
                request_bytes += request_size
            if isinstance(response_size, int) and not isinstance(response_size, bool):
                response_bytes += response_size
            correlation_id = event.get("correlation_id")
            if isinstance(correlation_id, str) and correlation_id:
                capture_correlation_ids.add(correlation_id)

    artifact_observation_by_id: dict[str, dict[str, Any]] = {}
    artifact_statuses: Counter[str] = Counter()
    for observation in artifact_observations:
        artifact_id = observation.get("artifact_id")
        digest = observation.get("digest")
        size = observation.get("size_bytes")
        if not isinstance(artifact_id, str) or _ARTIFACT_ID_RE.fullmatch(artifact_id) is None:
            finding("INVALID_ARTIFACT_ID", "error",
                    "An artifact observation has no valid bounded ASCII artifact ID.")
            continue
        if artifact_id in artifact_observation_by_id:
            finding(
                "DUPLICATE_ARTIFACT_OBSERVATION", "error",
                "An artifact ID has more than one pre-handoff observation.",
                artifact_id_hash=_opaque_id(artifact_id),
            )
            continue
        if observation.get("stage") != "pre_handoff" or observation.get("digest_algorithm") != "sha256":
            finding(
                "INVALID_ARTIFACT_OBSERVATION_STAGE", "error",
                "An artifact observation has an unsupported stage or digest algorithm.",
                artifact_id_hash=_opaque_id(artifact_id),
            )
        if not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            finding(
                "INVALID_ARTIFACT_DIGEST", "error",
                "An artifact observation does not contain a lowercase SHA-256 digest.",
                artifact_id_hash=_opaque_id(artifact_id),
            )
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            finding(
                "INVALID_ARTIFACT_SIZE", "error",
                "An artifact observation does not contain a valid byte count.",
                artifact_id_hash=_opaque_id(artifact_id),
            )
        artifact_observation_by_id[artifact_id] = observation

    handoff_by_id: dict[str, dict[str, Any]] = {}
    for handoff in artifact_handoff_checks:
        artifact_id = handoff.get("artifact_id")
        status_value = handoff.get("status")
        if not isinstance(artifact_id, str) or _ARTIFACT_ID_RE.fullmatch(artifact_id) is None:
            finding("INVALID_ARTIFACT_HANDOFF_ID", "error",
                    "An artifact handoff check has no valid bounded ASCII artifact ID.")
            continue
        if artifact_id in handoff_by_id:
            finding(
                "DUPLICATE_ARTIFACT_HANDOFF_CHECK", "error",
                "An artifact has more than one handoff check in the same package.",
                artifact_id_hash=_opaque_id(artifact_id),
            )
            continue
        handoff_by_id[artifact_id] = handoff
        artifact_statuses[str(status_value)] += 1
        if handoff.get("stage") != "handoff":
            finding(
                "INVALID_ARTIFACT_HANDOFF_STAGE", "error",
                "An artifact handoff record has an unsupported stage.",
                artifact_id_hash=_opaque_id(artifact_id),
            )
        observation = artifact_observation_by_id.get(artifact_id)
        if observation is None:
            if status_value != "unknown":
                finding(
                    "HANDOFF_WITHOUT_OBSERVATION", "error",
                    "An artifact handoff result has no matching pre-handoff observation.",
                    artifact_id_hash=_opaque_id(artifact_id),
                )
            continue
        if artifact_observation_order.get(artifact_id, -1) >= artifact_handoff_order.get(artifact_id, -1):
            finding(
                "ARTIFACT_HANDOFF_PRECEDES_OBSERVATION", "error",
                "The handoff check appears before its pre-handoff observation.",
                artifact_id_hash=_opaque_id(artifact_id),
            )
        baseline = observation.get("digest")
        if handoff.get("baseline_digest") != baseline:
            finding(
                "ARTIFACT_BASELINE_MISMATCH", "error",
                "The handoff check baseline differs from the signed pre-handoff digest.",
                artifact_id_hash=_opaque_id(artifact_id),
            )
        observed_digest = handoff.get("observed_digest")
        observed_size = handoff.get("observed_size_bytes")
        if status_value in ("unchanged", "changed"):
            if (
                not isinstance(observed_digest, str)
                or len(observed_digest) != 64
                or any(ch not in "0123456789abcdef" for ch in observed_digest)
            ):
                finding(
                    "INVALID_ARTIFACT_HANDOFF_DIGEST", "error",
                    "A changed/unchanged handoff result requires a lowercase SHA-256 digest.",
                    artifact_id_hash=_opaque_id(artifact_id),
                )
        if status_value in ("unchanged", "changed"):
            if isinstance(observed_size, bool) or not isinstance(observed_size, int) or observed_size < 0:
                finding(
                    "INVALID_ARTIFACT_HANDOFF_SIZE", "error",
                    "A changed/unchanged handoff result requires a non-negative integer byte count.",
                    artifact_id_hash=_opaque_id(artifact_id),
                )
        elif status_value in ("missing", "unknown") and (
            observed_digest is not None or observed_size is not None
        ):
            finding(
                "ARTIFACT_NONOBSERVATION_HAS_BYTES", "error",
                "A missing or unknown handoff result must not claim observed bytes or a digest.",
                artifact_id_hash=_opaque_id(artifact_id),
            )
        if status_value == "unchanged":
            if observed_digest != baseline:
                finding(
                    "ARTIFACT_UNCHANGED_DIGEST_MISMATCH", "error",
                    "An artifact is labelled unchanged although its digest differs from baseline.",
                    artifact_id_hash=_opaque_id(artifact_id),
                )
            if observed_size != observation.get("size_bytes"):
                finding(
                    "ARTIFACT_UNCHANGED_SIZE_MISMATCH", "error",
                    "An artifact is labelled unchanged although its byte count differs from baseline.",
                    artifact_id_hash=_opaque_id(artifact_id),
                )
        if status_value == "changed" and (
            observed_digest == baseline
            and observed_size == observation.get("size_bytes")
        ):
            finding(
                "ARTIFACT_CHANGED_BASELINE_MATCH", "error",
                "An artifact is labelled changed although its digest and byte count both equal baseline.",
                artifact_id_hash=_opaque_id(artifact_id),
            )
        if status_value == "missing" and (observed_digest is not None or observed_size is not None):
            finding(
                "ARTIFACT_MISSING_WITH_OBSERVATION", "error",
                "An artifact marked missing must not include observed bytes or digest.",
                artifact_id_hash=_opaque_id(artifact_id),
            )
        if status_value not in ("unchanged", "changed", "missing", "unknown"):
            finding(
                "UNKNOWN_ARTIFACT_HANDOFF_STATUS", "error",
                "An artifact handoff check has an unsupported status.",
                artifact_id_hash=_opaque_id(artifact_id),
            )

    shared_ids = sorted(noca_correlation_ids & capture_correlation_ids)
    if not capture_groups:
        finding(
            "NO_HOST_CAPTURE_GROUPS",
            "warning",
            "No independently captured host journal is present. Host execution coverage is unknown.",
        )
    if capture_groups and not shared_ids:
        finding(
            "NO_SHARED_CORRELATION_IDENTIFIERS",
            "warning",
            "No explicit identifier links NOCA event data to host observations. Cross-source linkage is unknown.",
        )
    if incomplete_response_count:
        finding(
            "INCOMPLETE_HOST_RESPONSES",
            "warning",
            "One or more upstream responses were only partially captured.",
            count=incomplete_response_count,
        )

    error_count = sum(1 for item in findings if item["severity"] == "error")
    if error_count:
        status = "inconsistent"
    elif incomplete_response_count:
        status = "incomplete"
    elif shared_ids:
        status = "corroborated"
    else:
        status = "unknown"

    task_completeness = (
        "snapshot_scoped"
        if source_header and source_header.get("completeness_claimed") is True
        else "export_scope_only"
        if source_header
        else "not_available"
    )
    lite_session_completeness = (
        "snapshot_scoped"
        if lite_header and lite_header.get("completeness_claimed") is True
        else "export_scope_only"
        if lite_header
        else "not_available"
    )

    return {
        "format": FORMAT,
        "status": status,
        "evidence_signature_verified": True,
        "run_id": run_id,
        "task_id": task_id,
        "task": {
            "source_header_count": len(source_headers),
            "database_snapshot_completeness": task_completeness,
            "step_revision_records": len(step_records),
            "progress_step_references": progress_step_count,
            "request_records": len(request_records),
            "approval_records": sum(1 for record in request_records if record.get("is_approval") is True),
            "request_queue_events": sum(queued_ids.values()),
            "response_recorded_events": sum(response_ids.values()),
            "model_request_started_events": model_request_started,
            "reserved_model_request_count": (
                task_snapshot.get("used_requests") if isinstance(task_snapshot, dict) else None
            ),
            "task_status_at_export": (
                task_snapshot.get("status") if isinstance(task_snapshot, dict) else None
            ),
            "task_revision_at_export": (
                task_snapshot.get("revision") if isinstance(task_snapshot, dict) else None
            ),
        },
        "lite_session": {
            "session_id": session_id,
            "status_at_export": lite_header.get("session_status_at_export") if lite_header else None,
            "database_snapshot_completeness": lite_session_completeness,
            "request_records": len(lite_request_records),
            "error_records": lite_error_count,
            "response_bodies_available": False if lite_header else None,
        },
        "capture": {
            "journal_groups": len(capture_groups),
            "records": capture_record_count,
            "capture_types": dict(sorted(capture_types.items())),
            "outcomes": dict(sorted(outcomes.items())),
            "incomplete_response_records": incomplete_response_count,
            "routes": sorted(routes),
            "target_labels": sorted(target_labels),
            "request_bytes_hashed": request_bytes,
            "response_bytes_hashed": response_bytes,
            "collector_authenticity": "not_established",
            "network_path_coverage": "not_established",
        },
        "artifacts": {
            "pre_handoff_observations": len(artifact_observations),
            "handoff_checks": len(artifact_handoff_checks),
            "handoff_statuses": dict(sorted(artifact_statuses.items())),
            "provenance_authenticity": "not_established",
        },
        "linkage": {
            "shared_identifier_count": len(shared_ids),
            "shared_identifier_sha256": [_opaque_id(value) for value in shared_ids],
            "meaning": "identifier_agreement_only_not_causal_proof",
            "cross_host_ordering": "not_established",
        },
        "coverage": {
            "task_database": task_completeness,
            "lite_session_database": lite_session_completeness,
            "model_traffic": "observations_present" if capture_types.get("model_exchange") else "unknown",
            "controller_traffic": "observations_present" if capture_types.get("controller_exchange") else "unknown",
            "host_network_path": "not_established",
            "collector_authenticity": "not_established",
            "human_operator_identity": "not_established",
            "artifact_observation": "present" if artifact_observations else "unknown",
            "artifact_handoff": (
                "checks_present" if artifact_handoff_checks else "unknown"
            ),
        },
        "findings": findings,
        "limitations": [
            "A signed package proves integrity relative to its signing key, not source authenticity.",
            "A SQLite snapshot is internally scoped and is not independently authenticated by this report.",
            "Host capture groups are not proof of exclusive network-path coverage or absence of bypass.",
            "Shared identifiers are metadata and do not prove causality or action completion.",
            "Unsynchronised host clocks are not merged into a global causal timeline.",
            "Persisted approval decisions do not independently identify the human operator.",
            "Artifact digests bind observed file bytes and later handoff bytes, not the identity or authenticity of the process producing them.",
        ],
    }



def verify_and_reconcile_evidence(
    package: dict[str, Any],
    public_key_path: str,
    expected_fingerprint: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify and reconcile one package without accepting a caller-built receipt."""
    from .core import verify_evidence

    verification = verify_evidence(
        package,
        public_key_path,
        expected_fingerprint=expected_fingerprint,
    )
    report = reconcile_evidence(package, verification)
    return verification, report
