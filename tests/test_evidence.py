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


def test_load_json_rejects_excessively_nested_json(tmp_path):
    from noca_evidence.core import load_json
    path = tmp_path / "deep.json"
    path.write_text("[" * 3000 + "0" + "]" * 3000, encoding="utf-8")
    with pytest.raises(ValueError, match="excessively nested JSON"):
        load_json(str(path))


def test_load_json_rejects_non_finite_float(tmp_path):
    from noca_evidence.core import load_json
    path = tmp_path / "non-finite.json"
    path.write_text('{"value":1e999}', encoding="utf-8")
    with pytest.raises(ValueError, match="outside the finite range"):
        load_json(str(path))


def test_load_json_rejects_unpaired_unicode_surrogate(tmp_path):
    from noca_evidence.core import load_json
    path = tmp_path / "surrogate.json"
    path.write_text(r'{"value":"\ud800"}', encoding="utf-8")
    with pytest.raises(ValueError, match="invalid Unicode surrogate"):
        load_json(str(path))


def test_load_json_preserves_escaped_literal_surrogate_text(tmp_path):
    from noca_evidence.core import load_json
    path = tmp_path / "literal-surrogate-text.json"
    path.write_text(r'{"value":"\\ud800"}', encoding="utf-8")
    assert load_json(str(path))["value"] == r"\ud800"


def test_load_json_accepts_exactly_one_thousand_nested_containers(tmp_path):
    from noca_evidence.core import load_json
    path = tmp_path / "boundary.json"
    path.write_text("[" * 1000 + "0" + "]" * 1000, encoding="utf-8")
    value = load_json(str(path))
    for _ in range(1000):
        value = value[0]
    assert value == 0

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
