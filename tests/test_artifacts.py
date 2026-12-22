import json
import hashlib
from pathlib import Path

import pytest

from noca_evidence.artifacts import (
    append_artifact_handoff_check,
    compare_artifact,
    make_artifact_observation,
)
from noca_evidence.core import create_evidence, verify_evidence
from noca_evidence.signing import fingerprint, generate_keypair, load_public


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_keypair(str(private), str(public))
    return str(private), str(public)


def test_observation_records_streamed_sha256_and_size(tmp_path):
    artifact = tmp_path / "result.bin"
    artifact.write_bytes(b"NOCA artifact\x00payload")
    event = make_artifact_observation(artifact, "result-1")
    payload = event["payload"]
    import hashlib
    assert payload["digest"] == hashlib.sha256(artifact.read_bytes()).hexdigest()
    assert payload["size_bytes"] == len(artifact.read_bytes())
    assert payload["artifact_id"] == "result-1"
    assert payload["stage"] == "pre_handoff"
    assert "tmp_path" not in json.dumps(payload)


@pytest.mark.parametrize("content,expected", [
    (b"same bytes", "unchanged"),
    (b"different bytes", "changed"),
])
def test_compare_artifact_reports_byte_level_status(tmp_path, content, expected):
    artifact = tmp_path / "report.pdf"
    artifact.write_bytes(b"same bytes")
    import hashlib
    baseline = hashlib.sha256(b"same bytes").hexdigest()
    artifact.write_bytes(content)
    assert compare_artifact(artifact, baseline)["status"] == expected


def test_compare_artifact_reports_missing_and_unknown(tmp_path):
    assert compare_artifact(tmp_path / "absent", "0" * 64)["status"] == "missing"
    assert compare_artifact(tmp_path / "absent", "invalid")["status"] == "unknown"


def test_handoff_check_appends_signed_unchanged_result(tmp_path, keys):
    private, public = keys
    artifact = tmp_path / "deliverable.pdf"
    artifact.write_bytes(b"verified PDF bytes")
    observation = make_artifact_observation(artifact, "deliverable")
    package = create_evidence([observation], "artifact-run", private)
    updated, result = append_artifact_handoff_check(
        package, artifact, "deliverable", public, private,
        expected_fingerprint=fingerprint(load_public(public)),
    )
    assert result["status"] == "unchanged"
    verified = verify_evidence(updated, public)
    assert verified["valid"], verified["errors"]
    assert verified["event_count"] == 2
    assert updated["events"][-1]["event"]["event_type"] == "artifact_handoff_check"


def test_handoff_check_detects_post_observation_change(tmp_path, keys):
    private, public = keys
    artifact = tmp_path / "deliverable.pdf"
    artifact.write_bytes(b"verified bytes")
    package = create_evidence(
        [make_artifact_observation(artifact, "deliverable")], "artifact-run", private
    )
    artifact.write_bytes(b"changed after observation")
    updated, result = append_artifact_handoff_check(
        package, artifact, "deliverable", public, private
    )
    assert result["status"] == "changed"
    assert verify_evidence(updated, public)["valid"]


def test_handoff_check_detects_missing_artifact(tmp_path, keys):
    private, public = keys
    artifact = tmp_path / "deliverable.pdf"
    artifact.write_bytes(b"verified bytes")
    package = create_evidence(
        [make_artifact_observation(artifact, "deliverable")], "artifact-run", private
    )
    artifact.unlink()
    updated, result = append_artifact_handoff_check(
        package, artifact, "deliverable", public, private
    )
    assert result["status"] == "missing"
    assert verify_evidence(updated, public)["valid"]


def test_handoff_check_rejects_wrong_signing_key(tmp_path, keys):
    private, public = keys
    artifact = tmp_path / "deliverable"
    artifact.write_bytes(b"bytes")
    package = create_evidence(
        [make_artifact_observation(artifact, "a")], "run", private
    )
    other_private, other_public = tmp_path / "other-private.pem", tmp_path / "other-public.pem"
    generate_keypair(str(other_private), str(other_public))
    with pytest.raises(ValueError, match="does not match"):
        append_artifact_handoff_check(
            package, artifact, "a", public, str(other_private)
        )


def test_handoff_check_records_unknown_when_observation_is_ambiguous(tmp_path, keys):
    private, public = keys
    artifact = tmp_path / "deliverable"
    artifact.write_bytes(b"bytes")
    observation = make_artifact_observation(artifact, "a")
    package = create_evidence([observation, observation], "run", private)
    updated, result = append_artifact_handoff_check(
        package, artifact, "a", public, private
    )
    assert result["status"] == "unknown"
    assert verify_evidence(updated, public)["valid"]

def test_append_artifact_observation_to_existing_signed_run(tmp_path, keys):
    private, public = keys
    artifact = tmp_path / "final.bin"
    artifact.write_bytes(b"artifact bytes")
    base = create_evidence(
        [{"event_type": "run_started", "payload": {"task": "demo"}}],
        "existing-run", private,
    )
    from noca_evidence.artifacts import append_artifact_observation
    updated, info = append_artifact_observation(
        base, artifact, "final", public, private
    )
    assert info["digest"]
    result = verify_evidence(updated, public)
    assert result["valid"], result["errors"]
    assert result["event_count"] == 2
    assert updated["events"][-1]["event"]["event_type"] == "artifact_observed"


def test_artifact_observation_rejects_symlink_paths(tmp_path):
    source = tmp_path / "source.bin"
    source.write_bytes(b"trusted content")
    link = tmp_path / "link.bin"
    link.symlink_to(source)
    with pytest.raises(ValueError, match="symbolic link"):
        make_artifact_observation(link, "artifact-symlink")


@pytest.mark.parametrize("artifact_id", ["", " " , "bad\nidentifier", "x" * 257])
def test_artifact_id_is_bounded_and_control_free(tmp_path, artifact_id):
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"bytes")
    with pytest.raises(ValueError, match="at most 256 characters"):
        make_artifact_observation(artifact, artifact_id)


def test_missing_artifact_remains_distinct_from_unknown_snapshot_failure(tmp_path):
    artifact = tmp_path / "missing.bin"
    baseline = hashlib.sha256(b"original").hexdigest()
    assert compare_artifact(artifact, baseline)["status"] == "missing"


@pytest.mark.parametrize("artifact_id", ["", " ", "bad\nidentifier", "x" * 257, "\ud800"])
def test_handoff_check_rejects_invalid_artifact_ids_before_signing(tmp_path, keys, artifact_id):
    private, public = keys
    artifact = tmp_path / "deliverable.bin"
    artifact.write_bytes(b"verified bytes")
    package = create_evidence(
        [make_artifact_observation(artifact, "valid-id")], "artifact-run", private
    )
    with pytest.raises(ValueError, match="artifact_id"):
        append_artifact_handoff_check(
            package, artifact, artifact_id, public, private
        )


@pytest.mark.skipif(__import__("os").name == "nt", reason="POSIX change-time validation")
def test_artifact_snapshot_rejects_change_time_drift_during_hash(tmp_path, monkeypatch):
    import os
    import noca_evidence.artifacts as artifacts

    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"artifact contents")
    original_fstat = os.fstat
    calls = 0

    class ChangedChangeTime:
        def __init__(self, metadata):
            self._metadata = metadata
            self.st_ctime_ns = metadata.st_ctime_ns + 1

        def __getattr__(self, name):
            return getattr(self._metadata, name)

    def report_changed_change_time(descriptor):
        nonlocal calls
        metadata = original_fstat(descriptor)
        calls += 1
        if calls == 2:
            return ChangedChangeTime(metadata)
        return metadata

    monkeypatch.setattr(artifacts.os, "fstat", report_changed_change_time)
    with pytest.raises(ValueError, match="artifact changed or was replaced"):
        make_artifact_observation(artifact, "artifact-ctime-drift")
    assert calls == 2


@pytest.mark.skipif(__import__("os").name != "nt", reason="Windows handle change-time validation")
def test_artifact_snapshot_rejects_windows_change_time_drift(tmp_path, monkeypatch):
    import noca_evidence.windows_acl as windows_acl

    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"artifact contents")
    values = iter((100, 101))
    calls = []

    def drifting_change_time(descriptor):
        calls.append(descriptor)
        return next(values)

    monkeypatch.setattr(windows_acl, "get_file_change_time_fd", drifting_change_time)
    with pytest.raises(ValueError, match="artifact changed or was replaced"):
        make_artifact_observation(artifact, "artifact-windows-ctime-drift")
    assert len(calls) == 2


@pytest.mark.skipif(__import__("os").name == "nt", reason="POSIX FIFO regression")
def test_artifact_snapshot_rejects_fifo_without_blocking(tmp_path):
    import os
    from noca_evidence.artifacts import make_artifact_observation

    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO creation is unavailable")
    fifo = tmp_path / "artifact.pipe"
    try:
        os.mkfifo(fifo, 0o600)
    except (OSError, NotImplementedError):
        pytest.skip("FIFO creation is unavailable")

    with pytest.raises(ValueError, match="regular file"):
        make_artifact_observation(fifo, "artifact-fifo")
