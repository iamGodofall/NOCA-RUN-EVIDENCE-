import hashlib
import json
import os

def _sign_evidence_without_builder_capture_preflight(events, run_id, private_key_path):
    from noca_evidence.chain import FORMAT, build_chain, genesis_hash
    from noca_evidence.signing import fingerprint, load_private, sign_manifest

    private_key = load_private(str(private_key_path))
    linked = build_chain(run_id, events)
    genesis = genesis_hash(run_id)
    final_hash = linked[-1]["event_hash"] if linked else genesis
    manifest = {
        "format": FORMAT,
        "run_id": run_id,
        "hash_algorithm": "sha256",
        "signature_algorithm": "ed25519",
        "event_count": len(linked),
        "genesis_hash": genesis,
        "final_hash": final_hash,
    }
    return {
        **manifest,
        "events": linked,
        "manifest": manifest,
        "public_key_fingerprint": fingerprint(private_key.public_key()),
        "signature": sign_manifest(manifest, private_key),
    }


import pytest

from noca_evidence.collector import CaptureJournal, verify_capture_journal


def _secure_test_capture_file(path):
    """Apply the same private-file permissions required by journal readers."""
    if os.name == "nt":
        from noca_evidence.windows_acl import restrict_private_file
        restrict_private_file(path)
    else:
        path.chmod(0o600)


def test_capture_journal_records_digests_without_payloads(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-test")
    request = b'{"prompt":"sensitive text"}'
    response = b'{"ok":true}'
    record = journal.append_exchange(
        capture_type="controller_exchange",
        boundary="terminal-controller",
        method="POST",
        path="/v1/execute?access_token=must-not-be-stored",
        request_body=request,
        response_body=response,
        outcome="response_received",
        status_code=200,
        correlation_id="task-123",
        target_label="test-vm",
        elapsed_ns=1234,
    )

    raw = path.read_bytes()
    assert request not in raw
    assert response not in raw
    assert b"access_token" not in raw
    stored = json.loads(raw)
    assert stored["event"]["path"] == "/v1/execute"
    assert stored["event"]["request_sha256"] == hashlib.sha256(request).hexdigest()
    assert stored["event"]["response_sha256"] == hashlib.sha256(response).hexdigest()
    assert stored["event"]["provenance"] == "observed"
    assert record["sequence"] == 0
    assert verify_capture_journal(path)["valid"] is True


def test_capture_journal_distinguishes_transport_error(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-test")
    journal.append_exchange(
        capture_type="model_exchange",
        boundary="model-router",
        method="POST",
        path="/v1/chat/completions",
        request_body=b"request",
        response_body=None,
        outcome="transport_error",
    )
    result = verify_capture_journal(path)
    assert result["valid"] is True
    record = json.loads(path.read_text())
    assert record["event"]["http_status"] is None
    assert record["event"]["response_sha256"] is None
    assert record["event"]["response_bytes"] is None


def test_capture_journal_sequences_and_chains_records(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-test")
    for index in range(3):
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="browser-controller",
            method="GET",
            path=f"/page/{index}",
            request_body=None,
            response_body=b"",
            outcome="response_received",
            status_code=204,
        )
    result = verify_capture_journal(path)
    assert result["valid"] is True
    assert result["record_count"] == 3
    assert result["collector_authenticity"] == "not_established"


def test_tampered_capture_record_is_rejected(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="computer-controller",
        method="POST",
        path="/click",
        request_body=b"{}",
        response_body=b"{}",
        outcome="response_received",
        status_code=200,
    )
    record = json.loads(path.read_text())
    record["event"]["http_status"] = 201
    path.write_text(json.dumps(record) + "\n")
    result = verify_capture_journal(path)
    assert result["valid"] is False
    assert any("hash mismatch" in error for error in result["errors"])


def test_duplicate_json_keys_are_rejected(tmp_path):
    path = tmp_path / "capture.jsonl"
    path.write_text('{"collector_id":"x","collector_id":"y"}\n')
    _secure_test_capture_file(path)
    result = verify_capture_journal(path)
    assert result["valid"] is False
    assert any("duplicate object key" in error for error in result["errors"])


@pytest.mark.parametrize(
    "raw",
    [
        b"\n",
        b"{}\n\n",
        b"{\xff}\n",
        b"{}\r\n",
        b"{}",
        b"{not-json}\n",
    ],
)
def test_capture_journal_rejects_malformed_framing_and_encoding(tmp_path, raw):
    path = tmp_path / "malformed.jsonl"
    path.write_bytes(raw)
    _secure_test_capture_file(path)

    result = verify_capture_journal(path)

    assert result["valid"] is False
    assert result["errors"]


def test_journal_refuses_existing_file_to_avoid_unverified_append(tmp_path):
    path = tmp_path / "capture.jsonl"
    path.write_text("untrusted prior content\n")
    with pytest.raises(FileExistsError):
        CaptureJournal(path, collector_id="collector-test")

def _append_test_exchange(journal):
    return journal.append_exchange(
        capture_type="controller_exchange",
        boundary="test-controller",
        method="POST",
        path="/execute",
        request_body=b"request",
        response_body=b"response",
        outcome="response_received",
        status_code=200,
    )


def test_capture_journal_rejects_replaced_regular_file_before_append(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-identity-test")
    replacement = tmp_path / "replacement.jsonl"
    replacement.write_bytes(b"")

    path.unlink()
    replacement.rename(path)

    with pytest.raises(ValueError, match="capture journal"):
        _append_test_exchange(journal)

    assert path.read_bytes() == b""
    with pytest.raises(RuntimeError, match="poisoned"):
        _append_test_exchange(journal)


def test_capture_journal_rejects_symlink_replacement_without_writing_target(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-symlink-replacement-test")
    target = tmp_path / "target.jsonl"
    target.write_bytes(b"target must remain unchanged")

    path.unlink()
    try:
        path.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic link creation is unavailable")

    with pytest.raises(ValueError, match="capture journal"):
        _append_test_exchange(journal)

    assert target.read_bytes() == b"target must remain unchanged"


@pytest.mark.skipif(os.name == "nt", reason="POSIX owner-only mode validation")
def test_capture_journal_rejects_permissions_broadened_after_creation(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-permission-change-test")
    path.chmod(0o640)

    with pytest.raises(ValueError, match="identity changed or was replaced"):
        _append_test_exchange(journal)


def test_capture_journal_rejects_external_size_change_before_append(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-size-change-test")
    _append_test_exchange(journal)
    with path.open("ab") as stream:
        stream.write(b"external modification\n")

    with pytest.raises(ValueError, match="size changed outside this writer"):
        _append_test_exchange(journal)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO creation is unavailable")
def test_capture_journal_rejects_fifo_replacement_without_blocking(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-fifo-replacement-test")
    path.unlink()
    try:
        os.mkfifo(path, 0o600)
    except (OSError, NotImplementedError):
        pytest.skip("FIFO creation is unavailable")

    with pytest.raises(ValueError, match="capture journal"):
        _append_test_exchange(journal)


@pytest.mark.skipif(os.name == "nt", reason="Replacing an open file path is POSIX-specific")
def test_capture_journal_detects_path_replacement_during_append(tmp_path, monkeypatch):
    from pathlib import Path
    import noca_evidence.collector as collector

    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-mid-append-replacement-test")
    replacement = tmp_path / "replacement.jsonl"
    replacement.write_bytes(b"")
    original_stat = os.stat
    calls = 0

    def replace_before_post_write_path_check(target, *args, **kwargs):
        nonlocal calls
        if Path(target) == path and kwargs.get("follow_symlinks") is False:
            calls += 1
            if calls == 2:
                path.unlink()
                replacement.rename(path)
        return original_stat(target, *args, **kwargs)

    monkeypatch.setattr(collector.os, "stat", replace_before_post_write_path_check)

    with pytest.raises(ValueError, match="identity changed or was replaced"):
        _append_test_exchange(journal)

    assert calls == 2
    assert path.read_bytes() == b""


@pytest.mark.skipif(os.name != "nt", reason="Windows owner/SYSTEM DACL integration")
def test_capture_journal_uses_owner_system_dacl_for_creation_and_append(
    tmp_path, monkeypatch
):
    import noca_evidence.windows_acl as windows_acl

    path = tmp_path / "private-capture.jsonl"
    original_validate = windows_acl.validate_private_file_fd
    checked_descriptors = []

    def validate_and_record(descriptor):
        checked_descriptors.append(descriptor)
        original_validate(descriptor)

    monkeypatch.setattr(
        windows_acl, "validate_private_file_fd", validate_and_record
    )

    journal = CaptureJournal(path, collector_id="windows-private-journal-test")
    windows_acl.validate_private_file(path)
    assert path.read_bytes() == b""
    checked_descriptors.clear()

    _append_test_exchange(journal)

    assert len(checked_descriptors) == 2
    windows_acl.validate_private_file(path)
    assert verify_capture_journal(path)["valid"] is True


@pytest.mark.skipif(os.name != "nt", reason="Windows reparse-point append handle")
def test_private_capture_journal_append_open_rejects_symlink(tmp_path):
    from noca_evidence.windows_acl import open_private_file_append_fd

    target = tmp_path / "target.jsonl"
    journal = CaptureJournal(target, collector_id="windows-private-journal-link-target")
    link = tmp_path / "capture-link.jsonl"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic link creation is unavailable on this Windows runner")

    with pytest.raises((OSError, ValueError), match="regular|reparse|private|file"):
        open_private_file_append_fd(link)

    assert target.read_bytes() == b""
    _append_test_exchange(journal)
    assert verify_capture_journal(target)["valid"] is True


@pytest.mark.skipif(os.name != "nt", reason="Windows DACL failure handling")
def test_capture_journal_poisons_writer_when_post_append_dacl_check_fails(
    tmp_path, monkeypatch
):
    import noca_evidence.windows_acl as windows_acl

    path = tmp_path / "dacl-failure-capture.jsonl"
    journal = CaptureJournal(path, collector_id="windows-dacl-failure-journal-test")
    original_validate = windows_acl.validate_private_file_fd
    calls = 0

    def fail_after_append(descriptor):
        nonlocal calls
        calls += 1
        original_validate(descriptor)
        if calls == 2:
            raise ValueError("simulated post-append DACL drift")

    monkeypatch.setattr(
        windows_acl, "validate_private_file_fd", fail_after_append
    )

    with pytest.raises(ValueError, match="owner/SYSTEM-only Windows DACL"):
        _append_test_exchange(journal)

    assert calls == 2
    assert len(path.read_bytes().splitlines()) == 1
    with pytest.raises(RuntimeError, match="poisoned"):
        _append_test_exchange(journal)


def test_capture_journal_verifier_rejects_symbolic_link_paths(tmp_path):
    source = tmp_path / "source.jsonl"
    source.write_bytes(b"not a capture journal\n")
    link = tmp_path / "capture-link.jsonl"
    try:
        link.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links are unavailable on this platform")

    result = verify_capture_journal(link)

    assert result["valid"] is False
    assert any("symbolic link" in error for error in result["errors"])


def test_capture_journal_verifier_rejects_non_regular_paths(tmp_path):
    directory = tmp_path / "capture-directory"
    directory.mkdir()

    result = verify_capture_journal(directory)

    assert result["valid"] is False
    assert result["errors"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"outcome": "response_received", "status_code": None, "response_body": b""},
        {"outcome": "transport_error", "status_code": 503, "response_body": None},
        {"outcome": "response_received", "status_code": 200, "response_body": None},
        {"outcome": "not_attempted", "status_code": None, "response_body": b"unexpected"},
        {"outcome": "transport_error", "status_code": None, "response_body": b"unexpected"},
        {"outcome": "not_attempted", "status_code": None, "response_body": None, "request_body": b"not-sent"},
    ],
)
def test_invalid_exchange_outcome_combinations_rejected(tmp_path, kwargs):
    journal = CaptureJournal(tmp_path / "capture.jsonl", collector_id="collector-test")
    with pytest.raises(ValueError):
        options = dict(kwargs)
        request_body = options.pop("request_body", b"")
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="controller",
            method="POST",
            path="/execute",
            request_body=request_body,
            **options,
        )


def test_invalid_path_and_capture_type_rejected(tmp_path):
    journal = CaptureJournal(tmp_path / "capture.jsonl", collector_id="collector-test")
    common = dict(
        boundary="controller",
        method="POST",
        request_body=b"",
        response_body=b"",
        outcome="response_received",
        status_code=200,
    )
    with pytest.raises(ValueError):
        journal.append_exchange(capture_type="controller_exchange", path="//evil.test/path", **common)
    with pytest.raises(ValueError):
        journal.append_exchange(capture_type="approval_decision", path="/approve", **common)


def test_capture_journal_exports_to_signed_evidence(tmp_path):
    from noca_evidence.collector import normalize_capture_journal
    from noca_evidence.core import create_evidence, verify_evidence
    from noca_evidence.signing import generate_keypair

    journal_path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(journal_path, collector_id="collector-signed-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="terminal-controller",
        method="POST",
        path="/execute",
        request_body=b"command",
        response_body=b"completed",
        outcome="response_received",
        status_code=200,
    )
    run_id, events, source = normalize_capture_journal(journal_path)
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_keypair(str(private_key), str(public_key))
    package = create_evidence(events, run_id, str(private_key))
    result = verify_evidence(package, str(public_key))
    assert result["valid"] is True
    assert result["source_authenticity"] == "not_established"
    assert result["capture_journal_status"] == "verified"
    assert source["capture_record_count"] == 1
    assert events[0]["event_type"] == "host_capture_journal_header"
    assert events[1]["payload"]["collector_record"]["event"]["provenance"] == "observed"


def test_invalid_capture_journal_cannot_be_exported(tmp_path):
    from noca_evidence.collector import normalize_capture_journal

    journal_path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(journal_path, collector_id="collector-tamper-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="browser-controller",
        method="GET",
        path="/",
        request_body=None,
        response_body=b"page",
        outcome="response_received",
        status_code=200,
    )
    record = json.loads(journal_path.read_text())
    record["event"]["response_bytes"] = 999
    journal_path.write_text(json.dumps(record) + "\n")
    with pytest.raises(ValueError, match="verification failed"):
        normalize_capture_journal(journal_path)


def test_nonstandard_json_constants_are_rejected(tmp_path):
    path = tmp_path / "capture.jsonl"
    path.write_text('{"collector_id":"x","sequence":0,"previous_hash":null,"event":{"n":NaN},"record_hash":"x"}\n')
    _secure_test_capture_file(path)
    result = verify_capture_journal(path)
    assert result["valid"] is False
    assert any("invalid JSON constant" in error for error in result["errors"])


def test_incomplete_final_line_is_rejected(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-incomplete-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="controller",
        method="GET",
        path="/",
        request_body=None,
        response_body=b"ok",
        outcome="response_received",
        status_code=200,
    )
    path.write_bytes(path.read_bytes().rstrip(b"\n"))
    result = verify_capture_journal(path)
    assert result["valid"] is False
    assert any("incomplete final line" in error for error in result["errors"])


def test_capture_journal_creation_fsyncs_file_and_parent_directory(
    tmp_path, monkeypatch
):
    import stat
    import noca_evidence.collector as collector

    path = tmp_path / "durable-capture.jsonl"
    original_file_sync = collector._fsync_file_descriptor
    original_directory_sync = collector._fsync_parent_directory
    flushed = []

    def record_file_sync(descriptor):
        flushed.append("file")
        original_file_sync(descriptor)

    def record_directory_sync(directory):
        if os.name != "nt":
            flushed.append("directory")
        original_directory_sync(directory)

    monkeypatch.setattr(
        collector, "_fsync_file_descriptor", record_file_sync
    )
    monkeypatch.setattr(
        collector, "_fsync_parent_directory", record_directory_sync
    )
    CaptureJournal(path, collector_id="durable-capture-test")

    expected = ["file"] if os.name == "nt" else ["file", "directory"]
    assert flushed == expected


def test_capture_journal_creation_fsync_failure_leaves_empty_file_for_review(
    tmp_path, monkeypatch
):
    import noca_evidence.collector as collector

    path = tmp_path / "creation-fsync-failure.jsonl"

    def fail_fsync(_descriptor):
        raise OSError("simulated journal creation fsync failure")

    monkeypatch.setattr(collector, "_fsync_file_descriptor", fail_fsync)

    with pytest.raises(OSError, match="simulated journal creation fsync failure"):
        CaptureJournal(path, collector_id="creation-fsync-failure-test")

    assert path.exists()
    assert path.stat().st_size == 0


def test_writer_is_poisoned_after_fsync_failure(tmp_path, monkeypatch):
    journal = CaptureJournal(tmp_path / "capture.jsonl", collector_id="collector-fsync-test")

    def fail_fsync(_fd):
        raise OSError("simulated fsync failure")

    monkeypatch.setattr("noca_evidence.collector._fsync_file_descriptor", fail_fsync)
    kwargs = dict(
        capture_type="controller_exchange",
        boundary="controller",
        method="GET",
        path="/",
        request_body=None,
        response_body=b"ok",
        outcome="response_received",
        status_code=200,
    )
    with pytest.raises(OSError, match="simulated fsync failure"):
        journal.append_exchange(**kwargs)
    with pytest.raises(RuntimeError, match="poisoned"):
        journal.append_exchange(**kwargs)


def test_capture_event_schema_requires_paired_digest_and_size(tmp_path):
    from noca_evidence.collector import _validate_capture_event

    journal = CaptureJournal(tmp_path / "capture.jsonl", collector_id="collector-schema-test")
    record = journal.append_exchange(
        capture_type="controller_exchange",
        boundary="controller",
        method="GET",
        path="/",
        request_body=None,
        response_body=b"ok",
        outcome="response_received",
        status_code=200,
    )
    event = dict(record["event"])
    event["response_bytes"] = None
    with pytest.raises(ValueError, match="both be null or both be present"):
        _validate_capture_event(event)


def test_capture_export_accepts_external_run_id(tmp_path):
    from noca_evidence.collector import normalize_capture_journal

    journal_path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(journal_path, collector_id="collector-run-id-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="terminal-controller",
        method="GET",
        path="/health",
        request_body=None,
        response_body=b"ok",
        outcome="response_received",
        status_code=200,
    )
    run_id, events, _ = normalize_capture_journal(journal_path, run_id="noca-task-abc123")
    assert run_id == "noca-task-abc123"


def test_capture_journal_rejects_non_lf_record_separators(tmp_path):
    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-framing-test")
    common = dict(
        capture_type="controller_exchange",
        boundary="controller",
        method="GET",
        request_body=None,
        response_body=b"ok",
        outcome="response_received",
        status_code=200,
    )
    journal.append_exchange(path="/one", **common)
    journal.append_exchange(path="/two", **common)
    first, second = path.read_bytes().splitlines(keepends=True)

    # CR is a line boundary to bytes.splitlines(), but it is not the journal's
    # declared LF record delimiter. Accepting it creates ambiguous framing.
    path.write_bytes(first.rstrip(b"\n") + b"\r" + second)
    result = verify_capture_journal(path)
    assert result["valid"] is False
    assert any("LF-only line endings" in error for error in result["errors"])


def test_streaming_body_digest_matches_one_shot_hash_and_rejects_late_updates(tmp_path):
    from noca_evidence.collector import StreamingBodyDigest

    payload = b'large-body-' * 10000
    digest = StreamingBodyDigest()
    for offset in range(0, len(payload), 137):
        digest.update(payload[offset:offset + 137])
    result = digest.finish()
    assert result.sha256 == hashlib.sha256(payload).hexdigest()
    assert result.byte_count == len(payload)
    with pytest.raises(RuntimeError, match='finished'):
        digest.update(b'late')


def test_capture_journal_accepts_streamed_body_digests(tmp_path):
    from noca_evidence.collector import StreamingBodyDigest

    path = tmp_path / 'streamed-capture.jsonl'
    request = StreamingBodyDigest()
    response = StreamingBodyDigest()
    request.update(b'request-')
    request.update(b'stream')
    response.update(b'response-')
    response.update(b'stream')
    request_digest = request.finish()
    response_digest = response.finish()

    journal = CaptureJournal(path, collector_id='collector-stream-test')
    journal.append_exchange(
        capture_type='controller_exchange', boundary='controller', method='POST',
        path='/stream', request_body=request_digest, response_body=response_digest,
        outcome='response_received', status_code=200,
    )
    raw = path.read_bytes()
    assert b'request-stream' not in raw
    assert b'response-stream' not in raw
    record = json.loads(raw)
    assert record['event']['request_sha256'] == hashlib.sha256(b'request-stream').hexdigest()
    assert record['event']['request_bytes'] == len(b'request-stream')
    assert record['event']['response_sha256'] == hashlib.sha256(b'response-stream').hexdigest()
    assert record['event']['response_bytes'] == len(b'response-stream')
    assert verify_capture_journal(path)['valid'] is True

def test_verifier_rejects_semantically_invalid_outcome_even_with_recomputed_chain(tmp_path):
    from noca_evidence.collector import _event_hash

    path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(path, collector_id="collector-semantic-test")
    record = journal.append_exchange(
        capture_type="controller_exchange",
        boundary="controller",
        method="POST",
        path="/execute",
        request_body=b"request",
        response_body=b"response",
        outcome="response_received",
        status_code=200,
    )
    record["event"]["outcome"] = "transport_error"
    record["event"]["http_status"] = None
    record["record_hash"] = _event_hash(
        record["collector_id"],
        record["sequence"],
        record["previous_hash"],
        record["event"],
    )
    path.write_text(json.dumps(record) + "\n")
    result = verify_capture_journal(path)
    assert result["valid"] is False
    assert any("transport_error" in error for error in result["errors"])


def test_package_builder_and_verifier_reject_rehashed_but_semantically_invalid_capture(tmp_path):
    from noca_evidence.collector import normalize_capture_journal, _event_hash
    from noca_evidence.core import create_evidence, verify_evidence
    from noca_evidence.signing import generate_keypair

    journal_path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(journal_path, collector_id="collector-semantic-package-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="terminal-controller",
        method="POST",
        path="/execute",
        request_body=b"command",
        response_body=b"completed",
        outcome="response_received",
        status_code=200,
    )
    run_id, events, _ = normalize_capture_journal(journal_path)
    record = events[1]["payload"]["collector_record"]
    event = record["event"]
    event["outcome"] = "transport_error"
    event["http_status"] = None
    record["record_hash"] = _event_hash(
        record["collector_id"], record["sequence"], record["previous_hash"], event
    )
    events[0]["payload"]["journal_final_hash"] = record["record_hash"]

    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_keypair(str(private_key), str(public_key))
    with pytest.raises(ValueError, match="transport_error"):
        create_evidence(events, run_id, str(private_key))

    # Exercise the independent verifier with a valid outer signature around
    # an intentionally invalid nested collector record. This bypasses the
    # package builder's new pre-signing capture validation.
    package = _sign_evidence_without_builder_capture_preflight(events, run_id, private_key)
    result = verify_evidence(package, str(public_key))
    assert result["valid"] is False
    assert result["capture_journal_status"] == "invalid"
    assert any("transport_error" in error for error in result["errors"])


def test_package_builder_and_verifier_reject_host_capture_hash_mismatch(tmp_path):
    from noca_evidence.collector import normalize_capture_journal
    from noca_evidence.core import create_evidence, verify_evidence
    from noca_evidence.signing import generate_keypair

    journal_path = tmp_path / "capture.jsonl"
    journal = CaptureJournal(journal_path, collector_id="collector-hash-package-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="browser-controller",
        method="GET",
        path="/",
        request_body=None,
        response_body=b"page",
        outcome="response_received",
        status_code=200,
    )
    run_id, events, _ = normalize_capture_journal(journal_path)
    events[1]["payload"]["collector_record"]["event"]["response_bytes"] = 999

    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_keypair(str(private_key), str(public_key))
    with pytest.raises(ValueError, match="hash mismatch"):
        create_evidence(events, run_id, str(private_key))

    package = _sign_evidence_without_builder_capture_preflight(events, run_id, private_key)
    result = verify_evidence(package, str(public_key))
    assert result["valid"] is False
    assert result["capture_journal_status"] == "invalid"
    assert any("hash mismatch" in error for error in result["errors"])


def test_two_independent_host_journals_combine_and_verify_in_one_signed_package(tmp_path):
    from noca_evidence.collector import normalize_capture_journals
    from noca_evidence.core import create_evidence, verify_evidence
    from noca_evidence.signing import generate_keypair

    first_path = tmp_path / "model-capture.jsonl"
    second_path = tmp_path / "controller-capture.jsonl"
    first = CaptureJournal(first_path, collector_id="model-host-collector")
    second = CaptureJournal(second_path, collector_id="target-vm-collector")
    first.append_exchange(
        capture_type="model_exchange",
        boundary="noca-model-router",
        method="POST",
        path="/v1/chat/completions",
        request_body=b'{"prompt":"private model prompt"}',
        response_body=b'{"answer":"private model response"}',
        outcome="response_received",
        status_code=200,
    )
    second.append_exchange(
        capture_type="controller_exchange",
        boundary="computer-controller",
        method="POST",
        path="/computer/actions/click",
        request_body=b'{"target":"button-1"}',
        response_body=b'{"ok":true}',
        outcome="response_received",
        status_code=200,
    )

    run_id, events, source = normalize_capture_journals(
        [first_path, second_path], run_id="noca-task-multi-host"
    )
    assert run_id == "noca-task-multi-host"
    assert source["journal_count"] == 2
    assert source["capture_record_count"] == 2
    assert [event["payload"]["collector_id"] for event in events if event["event_type"] == "host_capture_journal_header"] == [
        "model-host-collector", "target-vm-collector"
    ]

    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_keypair(str(private_key), str(public_key))
    package = create_evidence(events, run_id, str(private_key))
    result = verify_evidence(package, str(public_key))
    assert result["valid"] is True
    assert result["capture_journal_status"] == "verified"
    raw_package = json.dumps(package).encode()
    assert b"private model prompt" not in raw_package
    assert b"private model response" not in raw_package


def test_multiple_capture_journals_require_explicit_run_id(tmp_path):
    from noca_evidence.collector import normalize_capture_journals

    paths = []
    for index in range(2):
        path = tmp_path / f"capture-{index}.jsonl"
        journal = CaptureJournal(path, collector_id=f"collector-{index}")
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="controller",
            method="GET",
            path="/health",
            request_body=None,
            response_body=b"ok",
            outcome="response_received",
            status_code=200,
        )
        paths.append(path)
    with pytest.raises(ValueError, match="run_id is required"):
        normalize_capture_journals(paths)


def test_multiple_capture_journals_reject_duplicate_collector_ids(tmp_path):
    from noca_evidence.collector import normalize_capture_journals

    paths = []
    for index in range(2):
        path = tmp_path / f"same-collector-{index}.jsonl"
        journal = CaptureJournal(path, collector_id="duplicated-collector-id")
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="controller",
            method="GET",
            path="/health",
            request_body=None,
            response_body=b"ok",
            outcome="response_received",
            status_code=200,
        )
        paths.append(path)
    with pytest.raises(ValueError, match="distinct collector_id"):
        normalize_capture_journals(paths, run_id="noca-task-duplicate")


def test_incomplete_response_requires_http_status_and_response_digest(tmp_path):
    journal = CaptureJournal(
        tmp_path / "invalid-incomplete.jsonl",
        collector_id="collector-invalid-incomplete-test",
    )
    with pytest.raises(ValueError, match="response_incomplete requires an HTTP status"):
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="browser-controller",
            method="GET",
            path="/",
            request_body=None,
            response_body=b"partial",
            outcome="response_incomplete",
        )
    with pytest.raises(ValueError, match="response_incomplete requires response_body"):
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="browser-controller",
            method="GET",
            path="/",
            request_body=None,
            response_body=None,
            outcome="response_incomplete",
            status_code=200,
        )


def test_capture_journal_writer_enforces_size_limit_without_poisoning_writer(tmp_path, monkeypatch):
    import noca_evidence.collector as collector

    path = tmp_path / "bounded-journal.jsonl"
    journal = CaptureJournal(path, collector_id="bounded-writer-test")
    monkeypatch.setattr(collector, "MAX_CAPTURE_JOURNAL_BYTES", 1)
    options = dict(
        capture_type="controller_exchange",
        boundary="terminal-controller",
        method="POST",
        path="/command/execute",
        request_body=b"command",
        response_body=b"ok",
        outcome="response_received",
        status_code=200,
    )
    with pytest.raises(ValueError, match="capture journal exceeds"):
        journal.append_exchange(**options)
    assert path.stat().st_size == 0

    monkeypatch.setattr(collector, "MAX_CAPTURE_JOURNAL_BYTES", 1024 * 1024)
    journal.append_exchange(**options)
    assert verify_capture_journal(path)["valid"] is True


def test_capture_journal_reader_rejects_oversized_files(tmp_path, monkeypatch):
    import noca_evidence.collector as collector

    path = tmp_path / "oversized-capture.jsonl"
    path.write_bytes(b"x" * 33)
    _secure_test_capture_file(path)
    monkeypatch.setattr(collector, "MAX_CAPTURE_JOURNAL_BYTES", 32)
    result = verify_capture_journal(path)
    assert result["valid"] is False
    assert "32-byte limit" in result["errors"][0]


def test_capture_package_enforces_aggregate_journal_bytes(tmp_path, monkeypatch):
    import noca_evidence.collector as collector
    from noca_evidence.collector import normalize_capture_journals

    paths = []
    for index in range(2):
        path = tmp_path / f"aggregate-{index}.jsonl"
        journal = CaptureJournal(path, collector_id=f"aggregate-collector-{index}")
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="browser-controller",
            method="GET",
            path="/health",
            request_body=None,
            response_body=b"ok",
            outcome="response_received",
            status_code=200,
        )
        paths.append(path)
    total_bytes = sum(path.stat().st_size for path in paths)
    monkeypatch.setattr(collector, "MAX_CAPTURE_TOTAL_BYTES", total_bytes - 1)
    with pytest.raises(ValueError, match="aggregate limit"):
        normalize_capture_journals(paths, run_id="noca-task-aggregate")


def test_capture_package_enforces_aggregate_record_count(tmp_path, monkeypatch):
    import noca_evidence.collector as collector
    from noca_evidence.collector import normalize_capture_journals

    paths = []
    for index in range(2):
        path = tmp_path / f"records-{index}.jsonl"
        journal = CaptureJournal(path, collector_id=f"records-collector-{index}")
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
    monkeypatch.setattr(collector, "MAX_CAPTURE_RECORDS", 1)
    with pytest.raises(ValueError, match="record aggregate limit"):
        normalize_capture_journals(paths, run_id="noca-task-records")


def test_package_builder_refuses_embedded_capture_group_over_journal_limit(tmp_path, monkeypatch):
    import noca_evidence.collector as collector
    from noca_evidence.collector import normalize_capture_journal
    from noca_evidence.core import create_evidence
    from noca_evidence.signing import generate_keypair

    path = tmp_path / "embedded-over-limit.jsonl"
    journal = CaptureJournal(path, collector_id="embedded-limit-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="terminal-controller",
        method="POST",
        path="/command/execute",
        request_body=b"command",
        response_body=b"completed",
        outcome="response_received",
        status_code=200,
    )
    run_id, events, _ = normalize_capture_journal(path)
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_keypair(str(private), str(public))
    monkeypatch.setattr(collector, "MAX_CAPTURE_JOURNAL_BYTES", 32)
    with pytest.raises(ValueError, match="embedded host capture evidence failed validation"):
        create_evidence(events, run_id, str(private))


def test_embedded_capture_verifier_enforces_aggregate_record_limit(tmp_path, monkeypatch):
    import noca_evidence.collector as collector
    from noca_evidence.collector import normalize_capture_journals, verify_embedded_capture_events

    paths = []
    for index in range(2):
        path = tmp_path / f"embedded-count-{index}.jsonl"
        journal = CaptureJournal(path, collector_id=f"embedded-count-{index}")
        journal.append_exchange(
            capture_type="controller_exchange",
            boundary="browser-controller",
            method="GET",
            path="/health",
            request_body=None,
            response_body=b"ok",
            outcome="response_received",
            status_code=200,
        )
        paths.append(path)
    _, events, _ = normalize_capture_journals(paths, run_id="noca-task-embedded-count")
    monkeypatch.setattr(collector, "MAX_CAPTURE_RECORDS", 1)
    status, errors = verify_embedded_capture_events([
        {"event": event} for event in events
    ])
    assert status == "invalid"
    assert any("record aggregate limit" in error for error in errors)



def test_embedded_capture_verifier_enforces_collector_group_limit(tmp_path, monkeypatch):
    import noca_evidence.collector as collector
    from noca_evidence.collector import normalize_capture_journals, verify_embedded_capture_events
    from noca_evidence.core import create_evidence, verify_evidence
    from noca_evidence.signing import generate_keypair

    run_id = "noca-task-collector-group-limit"
    source_events = []
    journal_paths = []
    for index in range(2):
        path = tmp_path / f"collector-group-{index}.jsonl"
        journal = CaptureJournal(path, collector_id=f"collector-group-{index}")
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
        journal_paths.append(path)

    _, source_events, _ = normalize_capture_journals(journal_paths, run_id=run_id)
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_keypair(str(private), str(public))
    package = create_evidence(source_events, run_id, str(private))

    monkeypatch.setattr(collector, "MAX_CAPTURE_JOURNALS", 1)
    status, errors = verify_embedded_capture_events(package["events"])
    assert status == "invalid"
    assert any("collector limit" in error for error in errors)

    verification = verify_evidence(package, str(public))
    assert verification["valid"] is False
    assert any("collector limit" in error for error in verification["errors"])


def test_embedded_capture_verifier_enforces_maximum_collector_groups(tmp_path, monkeypatch):
    import noca_evidence.collector as collector
    from noca_evidence.collector import normalize_capture_journals, verify_embedded_capture_events

    paths = []
    for index in range(33):
        path = tmp_path / f"group-{index}.jsonl"
        journal = CaptureJournal(path, collector_id=f"group-collector-{index}")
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

    monkeypatch.setattr(collector, "MAX_CAPTURE_JOURNALS", 33)
    _, events, _ = normalize_capture_journals(paths, run_id="noca-task-too-many-groups")
    monkeypatch.setattr(collector, "MAX_CAPTURE_JOURNALS", 32)
    status, errors = verify_embedded_capture_events([
        {"event": event} for event in events
    ])
    assert status == "invalid"
    assert any("32-group limit" in error for error in errors)



@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-12-21T12:34:56Z",
        "2026-12-21T12:34:56.123456789+02:00",
        "2026-12-21T12:34:56.12345678901234567890Z",
        "2026-12-21T12:34:56-05:30",
        "2026-12-21T12:34:56+23:59",
        "0000-02-29T12:34:56Z",
    ],
)
def test_capture_event_accepts_rfc3339_timestamps(tmp_path, timestamp):
    from noca_evidence.collector import _validate_capture_event

    path = tmp_path / "timestamp.jsonl"
    journal = CaptureJournal(path, collector_id="timestamp-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="browser-controller",
        method="GET",
        path="/health",
        request_body=None,
        response_body=b"ok",
        outcome="response_received",
        status_code=200,
    )
    event = json.loads(path.read_text())["event"]
    event["observed_at"] = timestamp

    _validate_capture_event(event)


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-12-21 12:34:56+00:00",
        "2026-12-21T12:34:56",
        "2026-12-21t12:34:56z",
        "2026-12-21T12:34:56+0000",
        "2026-12-21T12:34:56+24:00",
        "2026-12-21T12:34:56+23:60",
        "2026-02-30T12:34:56Z",
        "0000-02-30T12:34:56Z",
    ],
)
def test_capture_event_rejects_non_rfc3339_timestamp_forms(tmp_path, timestamp):
    from noca_evidence.collector import _validate_capture_event

    path = tmp_path / "timestamp-invalid.jsonl"
    journal = CaptureJournal(path, collector_id="timestamp-invalid-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="browser-controller",
        method="GET",
        path="/health",
        request_body=None,
        response_body=b"ok",
        outcome="response_received",
        status_code=200,
    )
    event = json.loads(path.read_text())["event"]
    event["observed_at"] = timestamp

    with pytest.raises(ValueError, match="RFC 3339"):
        _validate_capture_event(event)

@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ("malformed", "has an invalid payload"),
        ({"collector_record": []}, "record is not an object"),
    ],
)
def test_embedded_capture_counts_malformed_observations_consistently(
    tmp_path, payload, expected
):
    from noca_evidence.collector import (
        normalize_capture_journal,
        verify_embedded_capture_events,
    )

    path = tmp_path / "malformed-observation.jsonl"
    journal = CaptureJournal(path, collector_id="malformed-observation-test")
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
    _, events, _ = normalize_capture_journal(path)
    events[1]["payload"] = payload

    status, errors = verify_embedded_capture_events(events)

    assert status == "invalid"
    assert any(expected in error for error in errors)
    assert not any("record_count does not match observations" in error for error in errors)


def test_embedded_capture_observation_after_malformed_header_is_orphaned(tmp_path):
    from noca_evidence.collector import (
        normalize_capture_journal,
        verify_embedded_capture_events,
    )

    path = tmp_path / "malformed-header.jsonl"
    journal = CaptureJournal(path, collector_id="malformed-header-test")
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
    _, events, _ = normalize_capture_journal(path)
    events[0]["payload"] = "malformed"

    status, errors = verify_embedded_capture_events(events)

    assert status == "invalid"
    assert any("without a group header" in error for error in errors)


def test_embedded_capture_journal_limit_reports_once_for_malformed_headers():
    from noca_evidence.collector import verify_embedded_capture_events
    from noca_evidence.limits import MAX_CAPTURE_JOURNALS

    events = [
        {
            "event": {
                "event_type": "host_capture_journal_header",
                "payload": "malformed",
            },
        }
        for _ in range(MAX_CAPTURE_JOURNALS + 1)
    ]

    status, errors = verify_embedded_capture_events(events)

    assert status == "invalid"
    limit_errors = [error for error in errors if "collector limit" in error]
    assert len(limit_errors) == 1


def test_embedded_capture_aggregate_limit_counts_malformed_observations():
    from noca_evidence.collector import verify_embedded_capture_events
    from noca_evidence.limits import MAX_CAPTURE_RECORDS

    collector_id = "aggregate-malformed-observations"
    events = [{
        "event": {
            "event_type": "host_capture_journal_header",
            "payload": {
                "journal_format": "noca-host-capture/0.1",
                "collector_id": collector_id,
                "record_count": MAX_CAPTURE_RECORDS + 1,
                "journal_final_hash": "0" * 64,
                "journal_integrity": "verified",
                "collector_authenticity": "not_established",
                "payload_retention": "digest_only",
            },
        },
    }]
    events.extend(
        {
            "event": {
                "event_type": "host_capture_observation",
                "payload": "malformed",
            },
        }
        for _ in range(MAX_CAPTURE_RECORDS + 1)
    )

    status, errors = verify_embedded_capture_events(events)

    assert status == "invalid"
    aggregate_errors = [error for error in errors if "aggregate limit" in error]
    assert len(aggregate_errors) == 1


def test_capture_integer_fields_match_go_signed_64_bit_range(tmp_path):
    from noca_evidence.collector import (
        BodyDigest,
        MAX_CAPTURE_INTEGER,
        _validate_capture_event,
    )

    path = tmp_path / "int64-capture.jsonl"
    journal = CaptureJournal(path, collector_id="int64-capture-test")
    record = journal.append_exchange(
        capture_type="controller_exchange",
        boundary="computer-controller",
        method="GET",
        path="/health",
        request_body=b"request",
        response_body=b"response",
        outcome="response_received",
        status_code=200,
    )
    event = dict(record["event"])

    assert BodyDigest("0" * 64, MAX_CAPTURE_INTEGER).byte_count == MAX_CAPTURE_INTEGER
    with pytest.raises(ValueError):
        BodyDigest("0" * 64, MAX_CAPTURE_INTEGER + 1)

    for field in ("request_bytes", "response_bytes", "elapsed_ns"):
        valid = dict(event)
        valid[field] = MAX_CAPTURE_INTEGER
        _validate_capture_event(valid)

        invalid = dict(event)
        invalid[field] = MAX_CAPTURE_INTEGER + 1
        with pytest.raises(ValueError):
            _validate_capture_event(invalid)


def test_capture_journal_reports_missing_file_as_invalid_result(tmp_path):
    path = tmp_path / "missing.jsonl"

    result = verify_capture_journal(path)

    assert result["valid"] is False
    assert result["record_count"] == 0
    assert result["errors"]
    assert "missing.jsonl" in result["errors"][0]

@pytest.mark.parametrize(
    ("mutation", "expected_fragment"),
    [
        ("empty_group", "contains no observations"),
        ("invalid_observation_payload", "invalid payload"),
        ("orphan_observation", "without a group header"),
    ],
)
def test_embedded_capture_rejects_malformed_group_boundaries(
    tmp_path, mutation, expected_fragment
):
    from noca_evidence.collector import (
        normalize_capture_journal,
        verify_embedded_capture_events,
    )

    path = tmp_path / f"{mutation}.jsonl"
    journal = CaptureJournal(path, collector_id=f"boundary-{mutation}")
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
    _, events, _ = normalize_capture_journal(path)
    wrapped = [{"event": event} for event in events]

    if mutation == "empty_group":
        wrapped = wrapped[:1]
    elif mutation == "invalid_observation_payload":
        wrapped[1]["event"]["payload"] = {"unexpected": True}
    else:
        wrapped = wrapped[1:]

    status, errors = verify_embedded_capture_events(wrapped)

    assert status == "invalid"
    assert any(expected_fragment in error for error in errors)



def test_capture_journal_reports_unreadable_directory_as_invalid_result(tmp_path):
    path = tmp_path / "not-a-file"
    path.mkdir()

    result = verify_capture_journal(path)

    assert result["valid"] is False
    assert result["record_count"] == 0
    assert result["errors"]


@pytest.mark.skipif(os.name != "nt", reason="Windows handle-level reparse-point check")
def test_windows_regular_file_open_rejects_symbolic_links(tmp_path):
    from noca_evidence.windows_acl import open_regular_file_fd

    source = tmp_path / "source.jsonl"
    source.write_bytes(b"capture data")
    link = tmp_path / "capture-link.jsonl"
    try:
        link.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links are unavailable on this Windows runner")

    with pytest.raises(ValueError, match="regular non-reparse file"):
        open_regular_file_fd(link)

@pytest.mark.skipif(os.name == "nt", reason="POSIX change-time validation")
def test_capture_journal_reader_rejects_change_time_drift(tmp_path, monkeypatch):
    import noca_evidence.collector as collector

    path = tmp_path / "change-time-drift.jsonl"
    journal = CaptureJournal(path, collector_id="change-time-drift-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="controller",
        method="GET",
        path="/health",
        request_body=None,
        response_body=b"ok",
        outcome="response_received",
        status_code=200,
    )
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

    monkeypatch.setattr(collector.os, "fstat", report_changed_change_time)
    result = verify_capture_journal(path)
    assert result["valid"] is False
    assert any("changed or was replaced" in error for error in result["errors"])
    assert calls == 2


@pytest.mark.skipif(os.name != "nt", reason="Windows handle change-time validation")
def test_capture_journal_reader_rejects_windows_change_time_drift(tmp_path, monkeypatch):
    import noca_evidence.windows_acl as windows_acl

    path = tmp_path / "windows-change-time-drift.jsonl"
    journal = CaptureJournal(path, collector_id="windows-change-time-drift-test")
    journal.append_exchange(
        capture_type="controller_exchange",
        boundary="controller",
        method="GET",
        path="/health",
        request_body=None,
        response_body=b"ok",
        outcome="response_received",
        status_code=200,
    )
    values = iter((100, 101))
    calls = []

    def drifting_change_time(descriptor):
        calls.append(descriptor)
        return next(values)

    monkeypatch.setattr(windows_acl, "get_file_change_time_fd", drifting_change_time)
    result = verify_capture_journal(path)
    assert result["valid"] is False
    assert any("changed or was replaced" in error for error in result["errors"])
    assert len(calls) == 2


@pytest.mark.skipif(os.name == "nt", reason="POSIX FIFO regression")
def test_capture_journal_reader_rejects_fifo_without_blocking(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO creation is unavailable")
    fifo = tmp_path / "capture.pipe"
    try:
        os.mkfifo(fifo, 0o600)
    except (OSError, NotImplementedError):
        pytest.skip("FIFO creation is unavailable")

    result = verify_capture_journal(fifo)
    assert result["valid"] is False
    assert any("regular file" in error for error in result["errors"])

@pytest.mark.skipif(os.name != "nt", reason="Windows owner/SYSTEM journal DACL validation")
def test_capture_journal_verifier_rejects_explicit_everyone_grant(tmp_path):
    import subprocess

    path = tmp_path / "everyone-readable-capture.jsonl"
    journal = CaptureJournal(path, collector_id="everyone-readable-journal-test")
    _append_test_exchange(journal)

    subprocess.run(
        ["icacls", str(path), "/grant", "*S-1-1-0:(F)"],
        check=True,
        capture_output=True,
        text=True,
    )

    result = verify_capture_journal(path)

    assert result["valid"] is False
    assert any("non-private" in error for error in result["errors"])


@pytest.mark.skipif(os.name != "nt", reason="Windows post-read DACL validation")
def test_capture_journal_verifier_rechecks_windows_dacl_after_read(
    tmp_path, monkeypatch
):
    import noca_evidence.windows_acl as windows_acl

    path = tmp_path / "post-read-dacl-capture.jsonl"
    journal = CaptureJournal(path, collector_id="post-read-dacl-journal-test")
    _append_test_exchange(journal)
    original_validate = windows_acl.validate_private_file_fd
    calls = 0

    def reject_after_read(descriptor):
        nonlocal calls
        calls += 1
        original_validate(descriptor)
        raise ValueError("simulated post-read DACL change")

    monkeypatch.setattr(
        windows_acl, "validate_private_file_fd", reject_after_read
    )

    result = verify_capture_journal(path)

    assert calls == 1
    assert result["valid"] is False
    assert any("simulated post-read DACL change" in error for error in result["errors"])


@pytest.mark.skipif(os.name == "nt", reason="POSIX owner-only journal permissions")
def test_capture_journal_verifier_rejects_broad_file_permissions(tmp_path):
    path = tmp_path / "broad-permissions.jsonl"
    journal = CaptureJournal(path, collector_id="broad-journal-permissions-test")
    _append_test_exchange(journal)
    path.chmod(0o640)

    result = verify_capture_journal(path)

    assert result["valid"] is False
    assert any(
        "permissions must not grant group or other access" in error
        for error in result["errors"]
    )

