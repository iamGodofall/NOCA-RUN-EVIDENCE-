from noca_evidence.action_reconciliation import reconcile_actions


def coverage(**overrides):
    value = {
        "active": True,
        "dropped_events": 0,
        "started_at": "2026-12-24T00:00:00Z",
        "ended_at": "2026-12-24T00:01:00Z",
        "boundary": "isolated-test-host",
    }
    value.update(overrides)
    return value


def test_detects_observed_action_missing_from_agent_report():
    report = reconcile_actions(
        reported_actions=[],
        observed_actions=[{
            "action_id": "host-action-001",
            "kind": "file_write",
            "observer_source": "filesystem",
            "capture_status": "complete",
        }],
        coverage=coverage(),
    )
    assert report["status"] == "unreported_actions_detected"
    assert report["counts"]["observed_unreported"] == 1
    finding = next(item for item in report["findings"] if item["code"] == "OBSERVED_ACTION_UNREPORTED")
    assert finding["observer_source"] == "filesystem"


def test_matching_action_is_not_flagged_as_unreported():
    report = reconcile_actions(
        reported_actions=[{"action_id": "host-action-002", "kind": "tool_call"}],
        observed_actions=[{
            "action_id": "host-action-002",
            "kind": "tool_call",
            "observer_source": "mcp_gateway",
            "capture_status": "complete",
        }],
        coverage=coverage(),
    )
    assert report["status"] == "no_unreported_actions_observed"
    assert report["counts"]["observed_unreported"] == 0


def test_missing_coverage_health_prevents_negative_assurance():
    report = reconcile_actions(
        reported_actions=[],
        observed_actions=[],
        coverage=coverage(dropped_events=None),
    )
    assert report["status"] == "indeterminate"
    assert report["coverage"]["declared_complete_for_boundary"] is False


def test_dropped_events_prevent_negative_assurance():
    report = reconcile_actions(
        reported_actions=[],
        observed_actions=[],
        coverage=coverage(dropped_events=3),
    )
    assert report["status"] == "indeterminate"
    assert any(item["code"] == "OBSERVER_EVENTS_DROPPED" for item in report["findings"])


def test_kind_conflict_is_reported():
    report = reconcile_actions(
        reported_actions=[{"action_id": "host-action-003", "kind": "tool_call"}],
        observed_actions=[{
            "action_id": "host-action-003",
            "kind": "process_start",
            "observer_source": "process",
            "capture_status": "complete",
        }],
        coverage=coverage(),
    )
    assert report["status"] == "inconsistent"
    assert any(item["code"] == "ACTION_KIND_CONTRADICTION" for item in report["findings"])


def test_duplicate_observation_ids_are_rejected():
    row = {
        "action_id": "host-action-004",
        "kind": "file_write",
        "observer_source": "filesystem",
        "capture_status": "complete",
    }
    report = reconcile_actions([], [row, row], coverage=coverage())
    assert report["status"] == "inconsistent"
    assert any(item["code"] == "DUPLICATE_ACTION_ID" for item in report["findings"])


def test_partial_capture_is_not_silently_treated_as_complete():
    report = reconcile_actions(
        [],
        [{
            "action_id": "host-action-005",
            "kind": "network_request",
            "observer_source": "http_gateway",
            "capture_status": "partial",
        }],
        coverage=coverage(),
    )
    assert report["status"] == "unreported_actions_detected"
    assert report["coverage"]["declared_complete_for_boundary"] is False
    assert any(item["code"] == "PARTIAL_ACTION_OBSERVATION" for item in report["findings"])
