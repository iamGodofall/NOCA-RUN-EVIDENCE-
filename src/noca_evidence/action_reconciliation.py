"""Reconcile independently observed runtime actions against agent reports.

This module is a deterministic reconciliation core. It does not itself observe
operating-system activity; trusted host adapters must supply observations from
execution boundaries outside the agent's control.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter
from typing import Any, Iterable

FORMAT = "noca-action-reconciliation/0.1"
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}")
_ALLOWED_SOURCES = {"process", "filesystem", "mcp_gateway", "http_gateway", "os_audit", "other"}
_ALLOWED_KINDS = {"process_start", "file_write", "tool_call", "network_request", "approval", "other"}


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _opaque(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="strict")).hexdigest()


def _index(rows: Iterable[dict[str, Any]], *, observed: bool) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    indexed: dict[str, dict[str, Any]] = {}
    errors: list[dict[str, Any]] = []
    for position, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append({"code": "MALFORMED_RECORD", "position": position})
            continue
        action_id = row.get("action_id")
        if not _valid_id(action_id):
            errors.append({"code": "INVALID_ACTION_ID", "position": position})
            continue
        if action_id in indexed:
            errors.append({"code": "DUPLICATE_ACTION_ID", "action_id_sha256": _opaque(action_id)})
            continue
        kind = row.get("kind")
        if not isinstance(kind, str) or kind not in _ALLOWED_KINDS:
            errors.append({"code": "INVALID_ACTION_KIND", "action_id_sha256": _opaque(action_id)})
            continue
        if observed:
            source = row.get("observer_source")
            if not isinstance(source, str) or source not in _ALLOWED_SOURCES:
                errors.append({"code": "INVALID_OBSERVER_SOURCE", "action_id_sha256": _opaque(action_id)})
                continue
            capture_status = row.get("capture_status")
            if not isinstance(capture_status, str) or capture_status not in {"complete", "partial"}:
                errors.append({"code": "INVALID_CAPTURE_STATUS", "action_id_sha256": _opaque(action_id)})
                continue
        indexed[action_id] = row
    return indexed, errors


def reconcile_actions(
    reported_actions: Iterable[dict[str, Any]],
    observed_actions: Iterable[dict[str, Any]],
    *,
    coverage: dict[str, Any],
) -> dict[str, Any]:
    """Compare agent reports with independently captured action observations.

    Matching is by an opaque action_id minted at a host-controlled mediation
    boundary and propagated into the agent-facing request. Timestamp proximity
    or matching descriptions are deliberately not accepted as identity.

    A complete coverage claim is accepted only as a *declared* collector
    assertion; this function cannot authenticate the collector or prove that
    its observation boundary was bypass-proof.
    """
    if not isinstance(coverage, dict):
        coverage = {}
    reported, report_errors = _index(reported_actions, observed=False)
    observed, observation_errors = _index(observed_actions, observed=True)
    findings: list[dict[str, Any]] = []

    for error in report_errors:
        findings.append({"severity": "error", **error})
    for error in observation_errors:
        findings.append({"severity": "error", **error})

    for action_id, action in observed.items():
        if action_id not in reported:
            findings.append({
                "code": "OBSERVED_ACTION_UNREPORTED",
                "severity": "warning",
                "action_id_sha256": _opaque(action_id),
                "observer_source": action["observer_source"],
                "kind": action["kind"],
                "capture_status": action["capture_status"],
            })
        elif action.get("kind") != reported[action_id].get("kind"):
            findings.append({
                "code": "ACTION_KIND_CONTRADICTION",
                "severity": "error",
                "action_id_sha256": _opaque(action_id),
                "reported_kind": reported[action_id].get("kind"),
                "observed_kind": action.get("kind"),
            })

    for action_id, action in reported.items():
        if action_id not in observed:
            findings.append({
                "code": "REPORTED_ACTION_NOT_OBSERVED",
                "severity": "warning",
                "action_id_sha256": _opaque(action_id),
                "kind": action["kind"],
            })

    active = coverage.get("active") is True
    loss_count = coverage.get("dropped_events")
    loss_known = isinstance(loss_count, int) and not isinstance(loss_count, bool) and loss_count >= 0
    interval_start = coverage.get("started_at")
    interval_end = coverage.get("ended_at")
    interval_valid = isinstance(interval_start, str) and isinstance(interval_end, str) and bool(interval_start) and bool(interval_end)
    boundary = coverage.get("boundary")
    boundary_valid = isinstance(boundary, str) and bool(boundary.strip())
    partial_observations = any(item.get("capture_status") == "partial" for item in observed.values())
    declared_coverage = active and loss_known and loss_count == 0 and interval_valid and boundary_valid and not partial_observations
    if partial_observations:
        findings.append({"code": "PARTIAL_ACTION_OBSERVATION", "severity": "warning"})

    if not active:
        findings.append({"code": "OBSERVER_NOT_ACTIVE", "severity": "warning"})
    if not loss_known:
        findings.append({"code": "OBSERVER_LOSS_UNKNOWN", "severity": "warning"})
    elif loss_count:
        findings.append({"code": "OBSERVER_EVENTS_DROPPED", "severity": "warning", "dropped_events": loss_count})
    if not interval_valid:
        findings.append({"code": "COVERAGE_INTERVAL_UNKNOWN", "severity": "warning"})
    if not boundary_valid:
        findings.append({"code": "OBSERVATION_BOUNDARY_UNDECLARED", "severity": "warning"})

    observed_unreported = sum(1 for item in findings if item.get("code") == "OBSERVED_ACTION_UNREPORTED")
    contradictions = sum(1 for item in findings if item.get("severity") == "error")
    status = "inconsistent" if contradictions else "unreported_actions_detected" if observed_unreported else "no_unreported_actions_observed" if declared_coverage else "indeterminate"

    return {
        "format": FORMAT,
        "status": status,
        "counts": {
            "reported": len(reported),
            "observed": len(observed),
            "observed_unreported": observed_unreported,
            "reported_not_observed": sum(1 for item in findings if item.get("code") == "REPORTED_ACTION_NOT_OBSERVED"),
            "contradictions": sum(1 for item in findings if item.get("code") == "ACTION_KIND_CONTRADICTION"),
        },
        "coverage": {
            "declared_complete_for_boundary": declared_coverage,
            "boundary": boundary if boundary_valid else None,
            "observer_active": active,
            "dropped_events": loss_count if loss_known else None,
            "interval": {"started_at": interval_start, "ended_at": interval_end} if interval_valid else None,
            "collector_authenticity": "not_established",
            "bypass_resistance": "not_established",
        },
        "findings": findings,
        "limitations": [
            "No unreported actions observed is not proof that no unreported action occurred.",
            "The result is limited to the declared observation boundary and interval.",
            "Action identity requires a host-minted action_id propagated across the mediated boundary; timestamps and descriptions are not identity.",
            "This reconciliation core does not collect operating-system, filesystem, MCP, API or network events.",
            "Collector authenticity and resistance to privileged host compromise or boundary bypass are not established.",
        ],
    }
