import pytest
from noca_evidence.signing import generate_keypair
from noca_evidence.core import create_evidence, verify_evidence

@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_keypair(str(private), str(public))
    return str(private), str(public)

@pytest.fixture
def events():
    return [
        {"event_type": "run_started", "payload": {"task": "open calculator"}},
        {"event_type": "action_recorded", "payload": {"action": "launch", "app": "calculator"}},
        {"event_type": "run_completed", "payload": {"status": "success"}},
    ]

def test_round_trip(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    result = verify_evidence(package, public)
    assert result["valid"], result["errors"]
    assert result["event_count"] == 3
    assert result["capture_journal_status"] == "not_present"

def test_payload_tampering_detected(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["events"][1]["event"]["payload"]["action"] = "delete"
    result = verify_evidence(package, public)
    assert not result["valid"]
    assert any("event_hash mismatch" in e for e in result["errors"])

def test_event_removal_detected(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["events"].pop(1)
    assert not verify_evidence(package, public)["valid"]

def test_reordering_detected(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["events"][0], package["events"][1] = package["events"][1], package["events"][0]
    assert not verify_evidence(package, public)["valid"]

def test_wrong_key_detected(keys, events, tmp_path):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    other_private, other_public = tmp_path / "other-private.pem", tmp_path / "other-public.pem"
    generate_keypair(str(other_private), str(other_public))
    assert not verify_evidence(package, str(other_public))["valid"]

def test_empty_run(keys):
    private, public = keys
    package = create_evidence([], "empty-run", private)
    assert verify_evidence(package, public)["valid"]

def test_duplicate_sequence_detected(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["events"][2]["sequence"] = 1
    result = verify_evidence(package, public)
    assert not result["valid"]
    assert any("duplicate sequence" in e for e in result["errors"])

def test_manifest_substitution_detected(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["run_id"] = "other-run"
    assert not verify_evidence(package, public)["valid"]

def test_invalid_event_rejected(keys):
    private, _ = keys
    with pytest.raises(ValueError):
        create_evidence([{"payload": {}}], "bad-run", private)

def test_unicode_round_trip(keys):
    private, public = keys
    package = create_evidence([{"event_type": "observation", "payload": {"text": "Soshanguve — café ☕"}}], "unicode", private)
    assert verify_evidence(package, public)["valid"]

def test_manifest_signature_tampering_detected(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["manifest"]["run_id"] = "forged-run"
    result = verify_evidence(package, public)
    assert not result["valid"]
    assert any("signature invalid" in e for e in result["errors"])

def test_signature_malformed_detected(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["signature"] = "not-hex"
    result = verify_evidence(package, public)
    assert not result["valid"]
    assert any("signature invalid" in e for e in result["errors"])

def test_unknown_top_level_field_rejected(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["unsigned_note"] = "not covered by signature"
    result = verify_evidence(package, public)
    assert not result["valid"]
    assert any("unexpected top-level fields" in e for e in result["errors"])

def test_non_integer_or_boolean_chain_sequence_rejected(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["events"][1]["sequence"] = True
    result = verify_evidence(package, public)
    assert not result["valid"]
    assert any("invalid sequence type" in e for e in result["errors"])

def test_duplicate_json_keys_rejected(tmp_path):
    from noca_evidence.core import load_json
    path = tmp_path / "duplicate.json"
    path.write_text('{"task_id":"first","task_id":"second"}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        load_json(str(path))

def test_keygen_refuses_to_overwrite_existing_keys(tmp_path):
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_keypair(str(private), str(public))
    original_private = private.read_bytes()
    with pytest.raises(FileExistsError):
        generate_keypair(str(private), str(public))
    assert private.read_bytes() == original_private

def test_keygen_creates_private_key_with_restrictive_permissions(tmp_path):
    import os
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_keypair(str(private), str(public))
    if os.name == "posix":
        assert private.stat().st_mode & 0o777 == 0o600
    else:
        from noca_evidence.windows_acl import validate_private_file
        validate_private_file(private)

def test_noncanonical_signature_hex_rejected(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["signature"] = package["signature"].upper()
    result = verify_evidence(package, public)
    assert not result["valid"]
    assert any("signature invalid" in e for e in result["errors"])

@pytest.mark.parametrize("value", [
    {1: "integer key"}, {"outer": {False: "boolean key"}},
    ("tuple", "is not a JSON array"), {"value": object()},
    {"value": float("nan")}, {"value": float("inf")},
    {"value": "lone surrogate: \ud800"},
])
def test_canonical_json_rejects_non_json_values(value):
    from noca_evidence.canonical import canonical_json
    with pytest.raises(ValueError):
        canonical_json(value)

def test_canonical_json_is_stable_for_valid_nested_json():
    from noca_evidence.canonical import canonical_json
    value = {"z": [1, True, None], "a": {"café": "☕", "number": 1.25}}
    assert canonical_json(value) == '{"a":{"café":"☕","number":1.25},"z":[1,true,null]}'.encode("utf-8")

def test_canonical_json_rejects_circular_containers():
    from noca_evidence.canonical import canonical_json
    value = []
    value.append(value)
    with pytest.raises(ValueError, match="circular reference"):
        canonical_json(value)

@pytest.mark.parametrize("bad_sequence", [[1], {"not": "an integer"}, None, True])
def test_malformed_sequence_returns_invalid_instead_of_crashing(keys, events, bad_sequence):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["events"][1]["sequence"] = bad_sequence
    result = verify_evidence(package, public)
    assert result["valid"] is False
    assert any("invalid sequence type" in error for error in result["errors"])


@pytest.mark.parametrize("field,value,error_fragment", [
    ("event_count", True, "invalid manifest event_count"),
    ("event_count", -1, "invalid manifest event_count"),
    ("genesis_hash", [], "invalid manifest genesis_hash"),
    ("final_hash", "not-a-digest", "invalid manifest final_hash"),
])
def test_malformed_manifest_metadata_is_rejected(keys, events, field, value, error_fragment):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["manifest"][field] = value
    package[field] = value
    result = verify_evidence(package, public)
    assert result["valid"] is False
    assert any(error_fragment in error for error in result["errors"])


def test_verifier_rejects_invalid_unicode_run_id_without_crashing(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["manifest"]["run_id"] = "\ud800"
    package["run_id"] = "\ud800"
    result = verify_evidence(package, public)
    assert result["valid"] is False
    assert any("invalid run_id encoding" in error for error in result["errors"])


def test_canonical_json_rejects_excessive_nesting_without_leaking_recursion_error():
    from noca_evidence.canonical import canonical_json
    value = None
    for _ in range(2000):
        value = [value]
    with pytest.raises(ValueError, match="not canonicalisable JSON"):
        canonical_json(value)


def test_verifier_rejects_excessively_nested_event_without_crashing(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    deeply_nested = None
    for _ in range(2000):
        deeply_nested = [deeply_nested]
    package["events"][1]["event"]["payload"]["hostile"] = deeply_nested
    result = verify_evidence(package, public)
    assert result["valid"] is False
    assert any("invalid event" in error for error in result["errors"])


def test_verifier_rejects_non_string_top_level_key_without_crashing(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package[1] = "unexpected"
    result = verify_evidence(package, public)
    assert result["valid"] is False
    assert any("top-level object keys must be strings" in error for error in result["errors"])


def test_verifier_rejects_non_string_manifest_key_without_crashing(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["manifest"][1] = "unexpected"
    result = verify_evidence(package, public)
    assert result["valid"] is False
    assert any("manifest object keys must be strings" in error for error in result["errors"])


def test_verifier_rejects_non_string_event_record_key_without_crashing(keys, events):
    private, public = keys
    package = create_evidence(events, "test-run", private)
    package["events"][0][1] = "unexpected"
    result = verify_evidence(package, public)
    assert result["valid"] is False
    assert any("event record 0 keys must be strings" in error for error in result["errors"])


@pytest.mark.parametrize("expected,valid", [
    (None, True),
    ("0" * 64, False),
])
def test_verifier_supports_independent_trusted_fingerprint_pin(keys, events, expected, valid):
    from noca_evidence.signing import load_public, fingerprint
    private, public_path = keys
    package = create_evidence(events, "test-run", private)
    trusted = expected if expected is not None else fingerprint(load_public(public_path))
    result = verify_evidence(package, public_path, expected_fingerprint=trusted)
    assert result["valid"] is valid
    if not valid:
        assert any("trusted public key fingerprint mismatch" in error for error in result["errors"])


@pytest.mark.parametrize("bad_fingerprint", ["A" * 64, "not-a-fingerprint", "", 123])
def test_verifier_rejects_malformed_expected_fingerprint(keys, events, bad_fingerprint):
    private, public_path = keys
    package = create_evidence(events, "test-run", private)
    result = verify_evidence(package, public_path, expected_fingerprint=bad_fingerprint)
    assert result["valid"] is False
    assert any("expected public key fingerprint" in error for error in result["errors"])


def test_load_json_rejects_input_over_configured_byte_limit(tmp_path, monkeypatch):
    import noca_evidence.core as core
    path = tmp_path / "oversized.json"
    path.write_bytes(b'{"value":"' + b"x" * 32 + b'"}')
    monkeypatch.setattr(core, "MAX_JSON_INPUT_BYTES", 16)
    with pytest.raises(ValueError, match="exceeds the .*byte limit"):
        core.load_json(str(path))


def test_json_nesting_limit_accepts_1000_and_rejects_1001_levels():
    from noca_evidence.core import parse_json_text

    accepted = "[" * 1000 + "0" + "]" * 1000
    rejected = "[" * 1001 + "0" + "]" * 1001

    assert isinstance(parse_json_text(accepted), list)
    with pytest.raises(ValueError, match="exceeds 1000 levels"):
        parse_json_text(rejected)


def test_load_json_rejects_excessively_nested_json(tmp_path):
    from noca_evidence.core import load_json
    path = tmp_path / "deep.json"
    path.write_text("[" * 3000 + "0" + "]" * 3000, encoding="utf-8")
    with pytest.raises(ValueError, match="excessively nested JSON"):
        load_json(str(path))


def test_verification_reports_signed_source_metadata_without_claiming_authenticity(keys):
    private, public = keys
    header = {"event_type": "noca_export_header", "payload": {
        "source": "https://github.com/NVIDIA/NOCA",
        "task_id": "task-provenance",
        "capture_method": "sqlite-read-only-transaction",
        "completeness_claimed": True,
        "completeness_scope": "rows visible in one snapshot"}}
    package = create_evidence([header], "task-provenance", private)
    result = verify_evidence(package, public)
    assert result["valid"] is True
    assert result["source_metadata_status"] == "signed_and_chain_verified"
    assert result["source_metadata"]["task_id"] == "task-provenance"
    assert result["source_metadata"]["completeness_claimed"] is True
    assert result["source_authenticity"] == "not_established"


def test_invalid_package_does_not_report_source_metadata_as_verified(keys):
    private, public = keys
    header = {"event_type": "noca_export_header", "payload": {
        "task_id": "task-provenance", "completeness_claimed": False}}
    package = create_evidence([header], "task-provenance", private)
    package["events"][0]["event"]["payload"]["task_id"] = "forged"
    result = verify_evidence(package, public)
    assert result["valid"] is False
    assert result["source_metadata"] is None
    assert result["source_metadata_status"] == "not_verified"
    assert result["source_authenticity"] == "not_established"


def test_load_json_nesting_guard_ignores_delimiters_inside_strings(tmp_path):
    from noca_evidence.core import load_json
    path = tmp_path / "brackets-in-string.json"
    path.write_text('{"text":"[[[[{{{{]]]]}}}}","items":[1,2]}', encoding="utf-8")
    assert load_json(str(path)) == {"text": "[[[[{{{{]]]]}}}}", "items": [1, 2]}


def test_json_parser_preserves_escaped_surrogate_looking_text():
    from noca_evidence.core import parse_json_text

    assert parse_json_text(r'"\\ud800"') == r"\ud800"
    assert parse_json_text(r'"prefix \\udc00 suffix"') == r"prefix \udc00 suffix"


def test_load_json_rejects_unpaired_surrogates_and_float_overflow(tmp_path):
    from noca_evidence.core import load_json

    path = tmp_path / "invalid-unicode.json"
    path.write_text(r'"\ud800"', encoding="utf-8")
    with pytest.raises(ValueError, match="invalid Unicode surrogate"):
        load_json(str(path))

    path.write_text("1e309", encoding="utf-8")
    with pytest.raises(ValueError, match="outside the finite range"):
        load_json(str(path))



def test_create_evidence_rejects_packages_above_portable_file_limit(keys, monkeypatch):
    from noca_evidence import core

    private, _ = keys
    monkeypatch.setattr(core, "MAX_EVIDENCE_FILE_BYTES", 512)
    events = [{"event_type": "large", "payload": {"value": "x" * 2048}}]
    with pytest.raises(ValueError, match="portable package limit"):
        create_evidence(events, "oversized-run", private)


def test_create_evidence_rejects_excessive_event_count(keys, monkeypatch):
    from noca_evidence import core

    private, _ = keys
    monkeypatch.setattr(core, "MAX_EVIDENCE_EVENTS", 2)
    events = [
        {"event_type": "one", "payload": {}},
        {"event_type": "two", "payload": {}},
        {"event_type": "three", "payload": {}},
    ]
    with pytest.raises(ValueError, match="event count exceeds"):
        create_evidence(events, "too-many-events", private)


def test_verify_evidence_rejects_oversized_in_memory_package(keys, events, monkeypatch):
    from noca_evidence import core

    private, public = keys
    package = create_evidence(events, "oversized-verify-run", private)
    monkeypatch.setattr(core, "MAX_EVIDENCE_FILE_BYTES", 128)
    result = verify_evidence(package, public)
    assert result["valid"] is False
    assert any("portable package limit" in error for error in result["errors"])


def test_write_json_rejects_oversized_output(tmp_path, monkeypatch):
    from noca_evidence import core

    monkeypatch.setattr(core, "MAX_EVIDENCE_FILE_BYTES", 64)
    output = tmp_path / "oversized.json"
    with pytest.raises(ValueError, match="JSON output exceeds"):
        core.write_json(str(output), {"payload": "x" * 256})
    assert not output.exists()


def test_generated_private_key_is_owner_only(tmp_path):
    import os
    from noca_evidence.signing import generate_keypair

    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"
    generate_keypair(str(private), str(public))
    assert private.is_file()
    if os.name != "nt":
        assert private.stat().st_mode & 0o077 == 0




@pytest.mark.skipif(__import__("os").name != "nt", reason="Windows ACL test")
def test_private_key_loader_rejects_unprotected_inherited_dacl(tmp_path):
    from noca_evidence.signing import load_private

    private = tmp_path / "inherited-private.pem"
    private.write_text("synthetic private material", encoding="utf-8")
    with pytest.raises(
        ValueError,
        match="private file ACL must grant access only to its owner and SYSTEM",
    ):
        load_private(str(private))


@pytest.mark.skipif(__import__("os").name != "nt", reason="Windows ACL test")
def test_private_key_loader_rejects_explicit_everyone_acl(keys):
    import subprocess
    from noca_evidence.signing import load_private

    private, _ = keys
    subprocess.run(
        ["icacls", private, "/grant", "*S-1-1-0:(F)"],
        check=True,
        capture_output=True,
        text=True,
    )
    with pytest.raises(ValueError, match="owner and SYSTEM"):
        load_private(private)


@pytest.mark.skipif(__import__("os").name == "nt", reason="POSIX permission bits are not equivalent to Windows ACLs")
def test_private_key_loader_rejects_group_or_other_permissions(keys):
    import os
    from noca_evidence.signing import load_private

    private, _ = keys
    os.chmod(private, 0o644)
    with pytest.raises(ValueError, match="permissions must not grant group or other access"):
        load_private(private)


def test_private_key_loader_rejects_symbolic_links(keys, tmp_path):
    from noca_evidence.signing import load_private

    private, _ = keys
    link = tmp_path / "private-link.pem"
    try:
        link.symlink_to(private)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic link creation is unavailable")
    with pytest.raises(ValueError, match="symbolic link"):
        load_private(str(link))


def test_key_loader_rejects_fifo_without_blocking(tmp_path):
    import os
    from noca_evidence.signing import load_public

    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO creation is unavailable")
    fifo = tmp_path / "public-key.pipe"
    try:
        os.mkfifo(fifo, 0o600)
    except (OSError, NotImplementedError):
        pytest.skip("FIFO creation is unavailable")

    with pytest.raises(ValueError, match="regular file"):
        load_public(str(fifo))


@pytest.mark.parametrize("file_type", [0, 2, 3])
def test_windows_file_identity_rejects_non_disk_handles(file_type):
    from types import SimpleNamespace
    from noca_evidence.windows_acl import _file_identity

    kernel = SimpleNamespace(GetFileType=lambda _handle: file_type)

    with pytest.raises(ValueError, match="regular disk file"):
        _file_identity(kernel, 123)


def test_windows_file_identity_accepts_disk_handles():
    from types import SimpleNamespace
    from noca_evidence.windows_acl import _file_identity

    def file_information(_handle, pointer):
        info = pointer._obj
        info.dwFileAttributes = 0
        info.dwVolumeSerialNumber = 10
        info.nFileIndexHigh = 20
        info.nFileIndexLow = 30
        return 1

    kernel = SimpleNamespace(
        GetFileType=lambda _handle: 1,
        GetFileInformationByHandle=file_information,
    )

    assert _file_identity(kernel, 123) == (10, 20, 30)


def test_windows_file_change_time_reads_file_basic_info():
    import ctypes
    from types import SimpleNamespace
    from noca_evidence.windows_acl import _FILE_BASIC_INFO, _file_change_time

    expected = 132456789012345678

    def query_file_information(handle, information_class, output, size):
        assert handle == 123
        assert information_class == 0
        assert size == ctypes.sizeof(_FILE_BASIC_INFO)
        info = ctypes.cast(output, ctypes.POINTER(_FILE_BASIC_INFO)).contents
        info.ChangeTime = expected
        return 1

    kernel = SimpleNamespace(GetFileInformationByHandleEx=query_file_information)

    assert _file_change_time(kernel, 123) == expected


def test_windows_file_change_time_rejects_api_failure():
    from types import SimpleNamespace
    from noca_evidence.windows_acl import _file_change_time

    kernel = SimpleNamespace(GetFileInformationByHandleEx=lambda *_args: 0)

    with pytest.raises(ValueError, match="Windows file change time could not be checked"):
        _file_change_time(kernel, 123)


@pytest.mark.skipif(__import__("os").name == "nt", reason="POSIX permission-bit validation")
def test_private_key_loader_rejects_permissions_changed_during_read(keys, monkeypatch):
    import os
    import stat
    import noca_evidence.signing as signing
    from noca_evidence.signing import load_private

    private, _ = keys
    original_fstat = os.fstat
    calls = 0

    class BroadenedPermissions:
        def __init__(self, metadata):
            self._metadata = metadata
            self.st_mode = metadata.st_mode | stat.S_IRGRP

        def __getattr__(self, name):
            return getattr(self._metadata, name)

    def report_broadened_permissions(descriptor):
        nonlocal calls
        metadata = original_fstat(descriptor)
        calls += 1
        if calls == 2:
            return BroadenedPermissions(metadata)
        return metadata

    monkeypatch.setattr(signing.os, "fstat", report_broadened_permissions)
    with pytest.raises(ValueError, match="permissions changed during reading"):
        load_private(str(private))
    assert calls == 2


@pytest.mark.skipif(__import__("os").name == "nt", reason="Windows st_ctime is creation time, not change time")
def test_key_loader_rejects_change_time_drift_during_read(keys, monkeypatch):
    import os
    import noca_evidence.signing as signing
    from noca_evidence.signing import load_public

    _, public = keys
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

    monkeypatch.setattr(signing.os, "fstat", report_changed_change_time)
    with pytest.raises(ValueError, match="changed or was replaced"):
        load_public(str(public))


def test_key_loader_rejects_path_identity_change_during_read(keys, tmp_path, monkeypatch):
    import os
    from pathlib import Path
    import noca_evidence.signing as signing

    _, public = keys
    target = Path(public)
    replacement = tmp_path / "replacement-public.pem"
    replacement.write_bytes(target.read_bytes())
    replacement_metadata = os.stat(replacement)
    original_stat = os.stat

    def report_replaced_path(path, *args, **kwargs):
        if Path(path) == target and kwargs.get("follow_symlinks") is False:
            return replacement_metadata
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(signing.os, "stat", report_replaced_path)
    with pytest.raises(ValueError, match="changed or was replaced"):
        signing.load_public(str(target))


@pytest.mark.skipif(__import__("os").name != "nt", reason="Windows handle-level change-time integration")
def test_windows_public_key_loader_rejects_change_time_drift(keys, monkeypatch):
    import noca_evidence.windows_acl as windows_acl
    from noca_evidence.signing import load_public

    _, public = keys
    values = iter((100, 101))
    calls = []

    def drifting_change_time(descriptor):
        calls.append(descriptor)
        return next(values)

    monkeypatch.setattr(windows_acl, "get_file_change_time_fd", drifting_change_time)
    with pytest.raises(ValueError, match="changed or was replaced"):
        load_public(str(public))
    assert len(calls) == 2


@pytest.mark.skipif(__import__("os").name != "nt", reason="Windows handle-level open integration")
def test_public_key_loader_uses_handle_level_windows_open(keys, monkeypatch):
    import os
    import noca_evidence.signing as signing
    import noca_evidence.windows_acl as windows_acl

    _, public = keys
    calls = []

    def open_regular_file(path):
        calls.append(str(path))
        return os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))

    monkeypatch.setattr(signing.os, "name", "nt")
    monkeypatch.setattr(windows_acl, "open_regular_file_fd", open_regular_file)

    loaded = signing.load_public(str(public))

    assert loaded is not None
    assert calls == [str(public)]


def test_key_loader_rejects_oversized_key_files(tmp_path):
    from noca_evidence.signing import load_public

    oversized = tmp_path / "oversized-public.pem"
    oversized.write_bytes(b"x" * (64 * 1024 + 1))
    with pytest.raises(ValueError, match="exceeds the 65536-byte limit"):
        load_public(str(oversized))


def test_keypair_creation_removes_new_private_key_when_public_path_exists(tmp_path):
    from noca_evidence.signing import generate_keypair

    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"
    public.write_text("existing public material", encoding="utf-8")
    with pytest.raises(FileExistsError):
        generate_keypair(str(private), str(public))
    assert not private.exists()
    assert public.read_text(encoding="utf-8") == "existing public material"


def test_write_json_is_atomic_owner_only_and_replaces_existing_file(tmp_path):
    import os
    from noca_evidence.core import write_json, load_json

    output = tmp_path / "evidence.json"
    output.write_text("partial previous contents", encoding="utf-8")
    write_json(str(output), {"events": [{"event_type": "run_started", "payload": {}}]})
    assert load_json(str(output))["events"][0]["event_type"] == "run_started"
    if os.name != "nt":
        assert output.stat().st_mode & 0o077 == 0
    assert not list(tmp_path.glob(".evidence.json.*.tmp"))

@pytest.mark.skipif(__import__("os").name != "nt", reason="Windows private-file creation handle race")
def test_windows_private_file_creation_failure_does_not_unlink_replacement(
    tmp_path, monkeypatch
):
    import ctypes
    from pathlib import Path
    import noca_evidence.windows_acl as windows_acl

    target = tmp_path / "private-key.pem"
    replacement = tmp_path / "replacement.pem"
    replacement.write_bytes(b"unrelated replacement must survive")

    class FakeAdvapi:
        @staticmethod
        def ConvertStringSecurityDescriptorToSecurityDescriptorW(
            _descriptor, _revision, output_pointer, _size_pointer
        ):
            ctypes.cast(
                output_pointer, ctypes.POINTER(ctypes.c_void_p)
            ).contents.value = 123
            return 1

    class FakeKernel:
        @staticmethod
        def CreateFileW(path, *_args):
            Path(path).write_bytes(b"new private file")
            return 456

        @staticmethod
        def CloseHandle(_handle):
            return None

        @staticmethod
        def LocalFree(_descriptor):
            return None

    def replace_path_then_reject(_handle):
        target.unlink()
        replacement.rename(target)
        raise ValueError("simulated handle validation failure")

    monkeypatch.setattr(
        windows_acl, "_apis", lambda: (FakeAdvapi(), FakeKernel())
    )
    monkeypatch.setattr(
        windows_acl, "_check_regular_handle", replace_path_then_reject
    )

    with pytest.raises(ValueError, match="new private file could not be secured"):
        windows_acl.create_private_file_fd(target)

    assert target.read_bytes() == b"unrelated replacement must survive"

