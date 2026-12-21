"""Evidence package creation and strict verification."""
import hashlib
import json
import math
import os
import re
import tempfile
from pathlib import Path
from typing import Any
from cryptography.exceptions import InvalidSignature
from .canonical import canonical_json
from .chain import FORMAT, build_chain, genesis_hash, event_hash
from .signing import load_private, load_public, fingerprint, sign_manifest
from .limits import MAX_EVIDENCE_FILE_BYTES, MAX_EVIDENCE_EVENTS

MAX_JSON_INPUT_BYTES = MAX_EVIDENCE_FILE_BYTES
MAX_JSON_NESTING = 1000


TOP_LEVEL_KEYS = {"format", "run_id", "hash_algorithm", "signature_algorithm",
                  "event_count", "genesis_hash", "final_hash", "events",
                  "manifest", "public_key_fingerprint", "signature"}


def create_evidence(events: list[dict[str, Any]], run_id: str, private_key_path: str) -> dict:
    if not isinstance(run_id, str) or not run_id.strip():
        raise ValueError("run_id must be a non-empty string")
    if not isinstance(events, list):
        raise ValueError("events must be a list")
    if len(events) > MAX_EVIDENCE_EVENTS:
        raise ValueError(
            f"evidence event count exceeds the {MAX_EVIDENCE_EVENTS}-event limit"
        )
    from .collector import verify_embedded_capture_events
    capture_status, capture_errors = verify_embedded_capture_events(events)
    if capture_status == "invalid":
        raise ValueError(
            "embedded host capture evidence failed validation: " + "; ".join(capture_errors)
        )
    private = load_private(private_key_path)
    public = private.public_key()
    linked = build_chain(run_id, events)
    genesis = genesis_hash(run_id)
    final = linked[-1]["event_hash"] if linked else genesis
    manifest = {"format": FORMAT, "run_id": run_id, "hash_algorithm": "sha256",
                "signature_algorithm": "ed25519", "event_count": len(linked),
                "genesis_hash": genesis, "final_hash": final}
    package = {**manifest, "events": linked, "manifest": manifest,
               "public_key_fingerprint": fingerprint(public),
               "signature": sign_manifest(manifest, private)}
    package_size = len(canonical_json(package)) + 1
    if package_size > MAX_EVIDENCE_FILE_BYTES:
        raise ValueError(
            f"evidence package exceeds the {MAX_EVIDENCE_FILE_BYTES}-byte portable package limit"
        )
    return package


def verify_evidence(package: dict, public_key_path: str, expected_fingerprint: str | None = None) -> dict:
    errors: list[str] = []
    if not isinstance(package, dict):
        return {"valid": False, "errors": ["evidence package must be a JSON object"]}
    supplied_events = package.get("events")
    if isinstance(supplied_events, list) and len(supplied_events) > MAX_EVIDENCE_EVENTS:
        return {
            "valid": False,
            "errors": [f"evidence event count exceeds the {MAX_EVIDENCE_EVENTS}-event limit"],
        }
    # Check object keys and structural fields before estimating canonical size.
    # This preserves precise validation errors for malformed in-memory objects
    # rather than collapsing them into a generic encoding failure.
    if any(not isinstance(key, str) for key in package):
        return {"valid": False, "errors": ["top-level object keys must be strings"]}
    required = TOP_LEVEL_KEYS
    missing = sorted(required - set(package))
    if missing:
        return {"valid": False, "errors": [f"missing top-level fields: {', '.join(missing)}"]}
    extra = sorted(set(package) - required)
    if extra:
        return {"valid": False, "errors": [f"unexpected top-level fields: {', '.join(extra)}"]}
    manifest = package.get("manifest")
    if not isinstance(manifest, dict):
        return {"valid": False, "errors": ["manifest must be an object"]}
    if any(not isinstance(key, str) for key in manifest):
        return {"valid": False, "errors": ["manifest object keys must be strings"]}
    expected = {"format", "run_id", "hash_algorithm", "signature_algorithm",
                "event_count", "genesis_hash", "final_hash"}
    if set(manifest) != expected:
        errors.append("manifest fields do not match v0.1 specification")
    for field in expected:
        if package.get(field) != manifest.get(field):
            errors.append(f"top-level {field} does not match signed manifest")
    if manifest.get("format") != FORMAT:
        errors.append("unsupported format version")
    if manifest.get("hash_algorithm") != "sha256" or manifest.get("signature_algorithm") != "ed25519":
        errors.append("unsupported cryptographic algorithm")
    event_count = manifest.get("event_count")
    if isinstance(event_count, bool) or not isinstance(event_count, int) or event_count < 0:
        errors.append("invalid manifest event_count")
    for digest_field in ("genesis_hash", "final_hash"):
        digest = manifest.get(digest_field)
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            errors.append(f"invalid manifest {digest_field}")
    run_id = manifest.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        errors.append("invalid run_id")
        run_id = ""
    else:
        try:
            run_id.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            errors.append("invalid run_id encoding")
            run_id = ""
    events = package.get("events")
    if not isinstance(events, list):
        errors.append("events must be an array")
        events = []
    if isinstance(event_count, int) and not isinstance(event_count, bool) and event_count != len(events):
        errors.append("event_count does not match events array")
    previous = genesis_hash(run_id)
    if manifest.get("genesis_hash") != previous:
        errors.append("genesis_hash mismatch")
    seen = set()
    for expected_sequence, record in enumerate(events):
        if not isinstance(record, dict):
            errors.append(f"event record {expected_sequence} must be an object")
            continue
        if any(not isinstance(key, str) for key in record):
            errors.append(f"event record {expected_sequence} keys must be strings")
            continue
        if set(record) != {"sequence", "previous_hash", "event", "event_hash"}:
            errors.append(f"event record {expected_sequence} fields do not match v0.1 specification")
        sequence = record.get("sequence")
        sequence_is_integer = isinstance(sequence, int) and not isinstance(sequence, bool)
        if not sequence_is_integer:
            errors.append(f"invalid sequence type at event index {expected_sequence}")
        else:
            if sequence in seen:
                errors.append(f"duplicate sequence number: {sequence}")
            seen.add(sequence)
            if sequence != expected_sequence:
                errors.append(f"event sequence mismatch at index {expected_sequence}")
        if record.get("previous_hash") != previous:
            errors.append(f"previous_hash mismatch at sequence {expected_sequence}")
        event = record.get("event")
        if not isinstance(event, dict):
            errors.append(f"event payload at sequence {expected_sequence} must be an object")
            continue
        try:
            calculated = event_hash(run_id, expected_sequence, previous, event)
        except ValueError as exc:
            errors.append(f"invalid event at sequence {expected_sequence}: {exc}")
            continue
        if record.get("event_hash") != calculated:
            errors.append(f"event_hash mismatch at sequence {expected_sequence}")
        previous = calculated
    if manifest.get("final_hash") != previous:
        errors.append("final_hash mismatch")
    try:
        public = load_public(public_key_path)
        actual_fingerprint = fingerprint(public)
        if expected_fingerprint is not None:
            if not isinstance(expected_fingerprint, str) or re.fullmatch(r"[0-9a-f]{64}", expected_fingerprint) is None:
                errors.append("expected public key fingerprint must be 64 lowercase hexadecimal characters")
            elif expected_fingerprint != actual_fingerprint:
                errors.append("trusted public key fingerprint mismatch")
        supplied_fingerprint = package.get("public_key_fingerprint")
        if not isinstance(supplied_fingerprint, str) or re.fullmatch(r"[0-9a-f]{64}", supplied_fingerprint) is None:
            errors.append("invalid public key fingerprint")
        elif supplied_fingerprint != actual_fingerprint:
            errors.append("public key fingerprint mismatch")
        try:
            signature = package.get("signature")
            if not isinstance(signature, str) or re.fullmatch(r"[0-9a-f]{128}", signature) is None:
                raise ValueError("signature must be 64-byte lowercase hexadecimal")
            public.verify(bytes.fromhex(signature), canonical_json(manifest))
        except (InvalidSignature, ValueError, TypeError):
            errors.append("manifest signature invalid")
    except (OSError, ValueError, TypeError) as exc:
        errors.append(f"could not load verification key: {exc}")
        actual_fingerprint = None
    from .collector import verify_embedded_capture_events
    capture_journal_status, capture_errors = verify_embedded_capture_events(events)
    errors.extend(
        f"embedded host capture journal: {capture_error}"
        for capture_error in capture_errors
    )
    package_sha256 = None
    if not errors:
        try:
            canonical_package = canonical_json(package)
        except (TypeError, ValueError, RecursionError):
            errors.append("evidence package cannot be canonically encoded")
        else:
            package_size = len(canonical_package) + 1
            if package_size > MAX_EVIDENCE_FILE_BYTES:
                errors.append(
                    f"evidence package exceeds the {MAX_EVIDENCE_FILE_BYTES}-byte portable package limit"
                )
            else:
                package_sha256 = hashlib.sha256(canonical_package).hexdigest()
    valid = not errors
    source_metadata = None
    source_metadata_status = "not_verified" if not valid else "not_present"
    if valid and events:
        first = events[0]
        if isinstance(first, dict) and isinstance(first.get("event"), dict):
            header = first["event"]
            payload = header.get("payload")
            if header.get("event_type") in ("noca_export_header", "noca_lite_export_header") and isinstance(payload, dict):
                fields = (
                    "source", "adapter", "adapter_format", "task_id", "session_id",
                    "capture_method", "database", "database_schema_version",
                    "session_status_at_export", "session_started_at", "session_ended_at",
                    "session_replaced_by", "request_count", "error_count", "first_request_seq", "last_request_seq",
                    "response_bodies_in_source_store", "source_authenticity",
                    "task_status_at_export", "task_revision_at_export",
                    "page_count", "source_event_count", "first_source_seq",
                    "last_source_seq", "completeness_claimed",
                    "completeness_scope", "scope")
                source_metadata = {key: payload[key] for key in fields if key in payload}
                source_metadata_status = "signed_and_chain_verified"
    return {"valid": valid, "errors": errors, "run_id": run_id,
            "event_count": len(events), "final_hash": manifest.get("final_hash"),
            "public_key_fingerprint": actual_fingerprint,
            "package_sha256": package_sha256,
            "source_metadata": source_metadata,
            "source_metadata_status": source_metadata_status,
            "source_authenticity": "not_established",
            "capture_journal_status": capture_journal_status}


def _check_json_nesting(text: str, max_depth: int = MAX_JSON_NESTING) -> None:
    """Reject excessive container nesting independently of Python runtime limits."""
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > max_depth:
                raise ValueError(
                    f"excessively nested JSON input exceeds {max_depth} levels"
                )
        elif char in "]}":
            depth -= 1



def _parse_json_iterative(value: str, parse_finite_float) -> Any:
    """Decode JSON with an explicit container stack rather than Python recursion."""
    length = len(value)
    position = 0
    stack: list[dict[str, Any]] = []
    root: Any = None
    root_set = False
    number_pattern = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")

    def skip_whitespace() -> None:
        nonlocal position
        while position < length and value[position] in " \\t\\r\\n":
            position += 1

    def fail() -> None:
        raise ValueError(f"invalid JSON text at character {position}")

    def parse_string() -> str:
        nonlocal position
        start = position
        position += 1
        while position < length:
            char = value[position]
            if char == '"':
                position += 1
                try:
                    result = json.loads(value[start:position])
                except (json.JSONDecodeError, ValueError) as exc:
                    raise ValueError(f"invalid JSON string at character {start}: {exc}") from exc
                if not isinstance(result, str):
                    fail()
                return result
            if char == "\\\\":
                position += 2
            else:
                position += 1
        fail()

    def parse_value() -> tuple[Any, dict[str, Any] | None]:
        nonlocal position
        skip_whitespace()
        if position >= length:
            fail()
        char = value[position]
        if char == "[":
            position += 1
            item: list[Any] = []
            return item, {"kind": "array", "value": item, "state": "first"}
        if char == "{":
            position += 1
            item_dict: dict[str, Any] = {}
            return item_dict, {"kind": "object", "value": item_dict, "state": "first"}
        if char == '"':
            return parse_string(), None
        for literal, parsed in (("true", True), ("false", False), ("null", None)):
            if value.startswith(literal, position):
                position += len(literal)
                return parsed, None
        match = number_pattern.match(value, position)
        if match is not None:
            token = match.group(0)
            position = match.end()
            if any(marker in token for marker in ".eE"):
                return parse_finite_float(token), None
            return int(token), None
        fail()

    def attach(item: Any) -> None:
        nonlocal root, root_set
        if not stack:
            if root_set:
                fail()
            root = item
            root_set = True
            return
        frame = stack[-1]
        if frame["kind"] == "array" and frame["state"] in {"first", "value"}:
            frame["value"].append(item)
            frame["state"] = "comma"
            return
        if frame["kind"] == "object" and frame["state"] == "value":
            frame["value"][frame["key"]] = item
            frame.pop("key")
            frame["state"] = "comma"
            return
        fail()

    while True:
        if not stack:
            if root_set:
                break
            item, child = parse_value()
            attach(item)
            if child is not None:
                stack.append(child)
            continue

        frame = stack[-1]
        skip_whitespace()
        if frame["kind"] == "array":
            state = frame["state"]
            if state in {"first", "value"}:
                if position < length and value[position] == "]" and state == "first":
                    position += 1
                    stack.pop()
                    continue
                item, child = parse_value()
                attach(item)
                if child is not None:
                    stack.append(child)
                continue
            if position < length and value[position] == ",":
                position += 1
                frame["state"] = "value"
                continue
            if position < length and value[position] == "]":
                position += 1
                stack.pop()
                continue
            fail()

        state = frame["state"]
        if state in {"first", "key"}:
            if position < length and value[position] == "}" and state == "first":
                position += 1
                stack.pop()
                continue
            if position >= length or value[position] != '"':
                fail()
            key = parse_string()
            if key in frame["value"]:
                raise ValueError(f"duplicate JSON object key: {key}")
            frame["key"] = key
            frame["state"] = "colon"
            continue
        if state == "colon":
            if position >= length or value[position] != ":":
                fail()
            position += 1
            frame["state"] = "value"
            continue
        if state == "value":
            item, child = parse_value()
            attach(item)
            if child is not None:
                stack.append(child)
            continue
        if position < length and value[position] == ",":
            position += 1
            frame["state"] = "key"
            continue
        if position < length and value[position] == "}":
            position += 1
            stack.pop()
            continue
        fail()

    skip_whitespace()
    if position != length:
        fail()
    return root


def parse_json_text(value: str) -> Any:
    """Parse untrusted JSON text with duplicate-key, constant and depth checks."""
    if not isinstance(value, str):
        raise ValueError("JSON text must be a string")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"JSON text contains invalid Unicode: {exc}") from exc
    if len(encoded) > MAX_JSON_INPUT_BYTES:
        raise ValueError(
            f"JSON input exceeds the {MAX_JSON_INPUT_BYTES}-byte limit"
        )
    _check_json_nesting(value)

    def parse_finite_float(token):
        number = float(token)
        if not math.isfinite(number):
            raise ValueError("JSON floating-point value is outside the finite range")
        return number

    def validate_unicode(value):
        pending = [value]
        while pending:
            item = pending.pop()
            if isinstance(item, str):
                try:
                    item.encode("utf-8", errors="strict")
                except UnicodeEncodeError as exc:
                    raise ValueError("JSON contains an invalid Unicode surrogate") from exc
            elif isinstance(item, dict):
                pending.extend(item.keys())
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)

    parsed = _parse_json_iterative(value, parse_finite_float)
    validate_unicode(parsed)
    return parsed


def load_json_bounded(path: str, max_bytes: int) -> tuple[Any, int]:
    """Load strict JSON while enforcing a caller-supplied raw-byte budget.

    The returned byte count is the number of bytes read from the opened file.
    The stream is bounded during the read, so a file replaced or enlarged
    after a metadata check cannot exceed the remaining aggregate budget.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")
    limit = min(MAX_JSON_INPUT_BYTES, max_bytes)
    with Path(path).open("rb") as source:
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"JSON input exceeds the {limit}-byte limit")
    try:
        decoded = raw.decode("utf-8", errors="strict")
        return parse_json_text(decoded), len(raw)
    except (UnicodeDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid or excessively nested JSON input: {exc}") from exc


def load_json(path: str) -> Any:
    """Load strict JSON with the standard standalone file-size limit."""
    return load_json_bounded(path, MAX_JSON_INPUT_BYTES)[0]


def write_json(path: str, value: Any) -> None:
    """Atomically write a bounded evidence file with owner-only permissions."""
    encoded = canonical_json(value) + b"\n"
    if len(encoded) > MAX_EVIDENCE_FILE_BYTES:
        raise ValueError(
            f"JSON output exceeds the {MAX_EVIDENCE_FILE_BYTES}-byte portable file limit"
        )

    target = Path(path)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=str(target.parent),
    )
    temporary = Path(temporary_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            descriptor = -1
            written = stream.write(encoded)
            if written != len(encoded):
                raise OSError("short write while creating evidence output")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        if os.name != "nt":
            directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            directory_fd = os.open(target.parent, directory_flags)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except OSError:
            pass
        raise
