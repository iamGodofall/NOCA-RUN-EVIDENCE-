"""Host-side, digest-only capture journal.

This module records byte-level observations made by the collector process.
It deliberately does not proxy traffic, store payloads, or claim that the
collector host itself is trustworthy.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .canonical import canonical_json
from .limits import (
    MAX_CAPTURE_JOURNAL_BYTES,
    MAX_CAPTURE_TOTAL_BYTES,
    MAX_CAPTURE_RECORDS,
    MAX_CAPTURE_JOURNALS,
    MAX_EVIDENCE_EVENTS,
)

JOURNAL_FORMAT = "noca-host-capture/0.1"
GENESIS_DOMAIN = b"NOCA-HOST-CAPTURE-GENESIS\x00v0.1\x00"
EVENT_DOMAIN = b"NOCA-HOST-CAPTURE-EVENT\x00v0.1\x00"
MAX_LINE_BYTES = 1024 * 1024
MAX_CAPTURE_INTEGER = (1 << 63) - 1
_ALLOWED_OUTCOMES = {"response_received", "response_incomplete", "transport_error", "not_attempted"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class BodyDigest:
    sha256: str
    byte_count: int

    def __post_init__(self) -> None:
        if not isinstance(self.sha256, str) or re.fullmatch(r'[0-9a-f]{64}', self.sha256) is None:
            raise ValueError('sha256 must be lowercase SHA-256 hex')
        if isinstance(self.byte_count, bool) or not isinstance(self.byte_count, int) or not 0 <= self.byte_count <= MAX_CAPTURE_INTEGER:
            raise ValueError('byte_count must be a non-negative integer')


class StreamingBodyDigest:
    """Hash chunks as they pass through a stream; never retain body bytes."""

    def __init__(self) -> None:
        self._hasher = hashlib.sha256()
        self._byte_count = 0
        self._finished: BodyDigest | None = None

    def update(self, chunk: bytes) -> None:
        if self._finished is not None:
            raise RuntimeError('cannot update a finished body digest')
        if not isinstance(chunk, bytes):
            raise TypeError('stream chunks must be bytes')
        if self._byte_count + len(chunk) > MAX_CAPTURE_INTEGER:
            raise ValueError("stream byte count exceeds the signed 64-bit limit")
        self._hasher.update(chunk)
        self._byte_count += len(chunk)

    def finish(self) -> BodyDigest:
        if self._finished is None:
            self._finished = BodyDigest(self._hasher.hexdigest(), self._byte_count)
        return self._finished


def _body_digest(value: bytes | BodyDigest | None) -> tuple[str | None, int | None]:
    if value is None:
        return None, None
    if isinstance(value, BodyDigest):
        return value.sha256, value.byte_count
    if isinstance(value, bytes):
        return hashlib.sha256(value).hexdigest(), len(value)
    raise TypeError('body must be bytes, a finished BodyDigest, or None')


def _safe_text(value: str, field: str, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ValueError(f"{field} must be a non-empty string of at most {maximum} characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"{field} must not contain control characters")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{field} contains invalid Unicode") from exc
    return value


def _event_hash(collector_id: str, sequence: int, previous_hash: str, event: dict[str, Any]) -> str:
    body = {
        "format": JOURNAL_FORMAT,
        "collector_id": collector_id,
        "sequence": sequence,
        "previous_hash": previous_hash,
        "event": event,
    }
    return hashlib.sha256(EVENT_DOMAIN + canonical_json(body)).hexdigest()


def _genesis_hash(collector_id: str) -> str:
    return hashlib.sha256(GENESIS_DOMAIN + collector_id.encode("utf-8")).hexdigest()


class _CaptureJournalPathError(ValueError):
    """Raised when a capture journal path no longer identifies its created file."""


def _fsync_file_descriptor(descriptor: int) -> None:
    """Flush file data and metadata, requesting a media barrier on macOS."""
    if sys.platform == "darwin":
        import errno
        import fcntl

        full_sync = getattr(fcntl, "F_FULLFSYNC", 51)
        try:
            fcntl.fcntl(descriptor, full_sync)
            return
        except OSError as exc:
            unsupported = {
                errno.EINVAL,
                getattr(errno, "ENOTSUP", errno.EINVAL),
                getattr(errno, "ENOTTY", errno.EINVAL),
            }
            if exc.errno not in unsupported:
                raise
    os.fsync(descriptor)


def _fsync_parent_directory(directory: Path) -> None:
    """Persist a newly created journal's directory entry on POSIX filesystems."""
    if os.name == "nt":
        return

    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    descriptor = os.open(directory, flags)
    try:
        if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise OSError("capture journal parent is not a directory")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _capture_journal_identity(metadata: os.stat_result) -> tuple[int, int, int]:
    return (
        int(metadata.st_dev),
        int(metadata.st_ino),
        int(metadata.st_mode),
    )


def _validate_capture_journal_file(
    path: Path,
    descriptor: int,
    expected_identity: tuple[int, int, int],
    expected_size: int,
) -> os.stat_result:
    try:
        descriptor_metadata = os.fstat(descriptor)
        path_metadata = os.stat(path, follow_symlinks=False)
    except OSError:
        raise _CaptureJournalPathError(
            "capture journal path became unavailable or changed"
        ) from None

    if (
        not stat.S_ISREG(descriptor_metadata.st_mode)
        or not stat.S_ISREG(path_metadata.st_mode)
    ):
        raise _CaptureJournalPathError(
            "capture journal must remain the original regular file"
        )
    if (
        _capture_journal_identity(descriptor_metadata) != expected_identity
        or _capture_journal_identity(path_metadata) != expected_identity
    ):
        raise _CaptureJournalPathError(
            "capture journal file identity changed or was replaced"
        )
    if descriptor_metadata.st_size != expected_size or path_metadata.st_size != expected_size:
        raise _CaptureJournalPathError(
            "capture journal size changed outside this writer"
        )
    if os.name != "nt" and descriptor_metadata.st_mode & 0o077:
        raise _CaptureJournalPathError(
            "capture journal permissions must not grant group or other access"
        )
    if os.name == "nt":
        try:
            from .windows_acl import validate_private_file_fd

            validate_private_file_fd(descriptor)
        except ValueError:
            raise _CaptureJournalPathError(
                "capture journal must retain an owner/SYSTEM-only Windows DACL"
            ) from None
    return descriptor_metadata


class CaptureJournal:
    """Append-only digest journal for observations at a host-controlled boundary.

    A journal instance serializes concurrent threads in this process. It does
    not coordinate multiple processes writing the same file; use one writer
    process per journal path. Each append is flushed and fsynced before return.
    """

    def __init__(self, path: str | os.PathLike[str], collector_id: str | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.collector_id = collector_id or str(uuid.uuid4())
        _safe_text(self.collector_id, "collector_id", 128)
        self._sequence = 0
        self._previous_hash = _genesis_hash(self.collector_id)
        self._failed = False
        if self.path.exists() and self.path.stat().st_size:
            raise FileExistsError("capture journal already exists; refusing to append without verified recovery")
        from .windows_acl import create_private_file_fd

        fd = create_private_file_fd(self.path)
        try:
            metadata = os.fstat(fd)
            path_metadata = os.stat(self.path, follow_symlinks=False)
            if not stat.S_ISREG(metadata.st_mode) or not stat.S_ISREG(path_metadata.st_mode):
                raise _CaptureJournalPathError(
                    "capture journal must be created as a regular non-symlink file"
                )
            self._file_identity = _capture_journal_identity(metadata)
            if _capture_journal_identity(path_metadata) != self._file_identity:
                raise _CaptureJournalPathError(
                    "capture journal path changed during creation"
                )
            if os.name != "nt" and metadata.st_mode & 0o077:
                raise _CaptureJournalPathError(
                    "capture journal permissions must not grant group or other access"
                )
            if metadata.st_size != 0 or path_metadata.st_size != 0:
                raise _CaptureJournalPathError(
                    "new capture journal was modified during creation"
                )
            self._expected_size = 0
            # Flush the empty file and its creation metadata before the writer
            # reports ready. POSIX also needs the parent directory fsynced to
            # persist the new directory entry across a crash.
            _fsync_file_descriptor(fd)
        finally:
            os.close(fd)

        _fsync_parent_directory(self.path.parent)

    def append_exchange(
        self,
        *,
        capture_type: str,
        boundary: str,
        method: str,
        path: str,
        request_body: bytes | BodyDigest | None,
        response_body: bytes | BodyDigest | None,
        outcome: str,
        status_code: int | None = None,
        correlation_id: str | None = None,
        action_id: str | None = None,
        target_label: str | None = None,
        elapsed_ns: int | None = None,
    ) -> dict[str, Any]:
        """Append a digest-only observation; raw request/response bytes are never persisted."""
        if not isinstance(capture_type, str) or capture_type not in {"controller_exchange", "model_exchange"}:
            raise ValueError("capture_type must be controller_exchange or model_exchange")
        boundary = _safe_text(boundary, "boundary", 128)
        method = _safe_text(method, "method", 16).upper()
        if not method.isascii() or not method.isalpha():
            raise ValueError("method must contain ASCII letters only")
        path = _safe_text(path, "path", 4096).split("?", 1)[0].split("#", 1)[0]
        path = _safe_text(path, "path", 2048)
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("path must be an origin-relative path without query or fragment")
        if not isinstance(outcome, str) or outcome not in _ALLOWED_OUTCOMES:
            raise ValueError("unsupported capture outcome")
        if outcome in {"response_received", "response_incomplete"}:
            if isinstance(status_code, bool) or not isinstance(status_code, int) or not 100 <= status_code <= 599:
                raise ValueError(f"{outcome} requires an HTTP status code from 100 to 599")
            if response_body is None:
                raise ValueError(f"{outcome} requires response_body bytes or a finished digest")
        elif status_code is not None:
            raise ValueError("status_code must be null unless a response was received")
        if outcome == "transport_error" and response_body is not None:
            raise ValueError("transport_error cannot include a received response body")
        if outcome == "not_attempted" and (request_body is not None or response_body is not None):
            raise ValueError("not_attempted cannot include transmitted request or response bytes")
        request_sha256, request_bytes = _body_digest(request_body)
        response_sha256, response_bytes = _body_digest(response_body)
        if elapsed_ns is not None and (isinstance(elapsed_ns, bool) or not isinstance(elapsed_ns, int) or not 0 <= elapsed_ns <= MAX_CAPTURE_INTEGER):
            raise ValueError("elapsed_ns must be a non-negative integer or null")
        if correlation_id is not None:
            correlation_id = _safe_text(correlation_id, "correlation_id", 256)
        if action_id is not None:
            action_id = _safe_text(action_id, "action_id", 256)
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", action_id) is None:
                raise ValueError("action_id must use the bounded opaque identifier alphabet")
        if target_label is not None:
            target_label = _safe_text(target_label, "target_label", 128)

        event = {
            "schema": JOURNAL_FORMAT,
            "capture_type": capture_type,
            "provenance": "observed",
            "boundary": boundary,
            "method": method,
            "path": path,
            "request_sha256": request_sha256,
            "request_bytes": request_bytes,
            "response_sha256": response_sha256,
            "response_bytes": response_bytes,
            "http_status": status_code,
            "outcome": outcome,
            "correlation_id": correlation_id,
            "action_id": action_id,
            "target_label": target_label,
            "observed_at": _utc_now(),
            "elapsed_ns": elapsed_ns,
        }
        with self._lock:
            if self._failed:
                raise RuntimeError("journal writer is poisoned after a previous write failure")
            record = {
                "collector_id": self.collector_id,
                "sequence": self._sequence,
                "previous_hash": self._previous_hash,
                "event": event,
            }
            record["record_hash"] = _event_hash(
                self.collector_id, self._sequence, self._previous_hash, event
            )
            encoded = canonical_json(record) + b"\n"
            if len(encoded) > MAX_LINE_BYTES:
                raise ValueError("capture record exceeds the one-megabyte journal line limit")
            try:
                from .windows_acl import open_private_file_append_fd

                fd = open_private_file_append_fd(self.path)
            except (OSError, ValueError):
                self._failed = True
                raise _CaptureJournalPathError(
                    "capture journal path or Windows security descriptor became unavailable or changed"
                ) from None

            try:
                try:
                    metadata_before = _validate_capture_journal_file(
                        self.path,
                        fd,
                        self._file_identity,
                        self._expected_size,
                    )
                except _CaptureJournalPathError:
                    self._failed = True
                    raise
                current_size = metadata_before.st_size
                if current_size + len(encoded) > MAX_CAPTURE_JOURNAL_BYTES:
                    raise ValueError(
                        f"capture journal exceeds the {MAX_CAPTURE_JOURNAL_BYTES}-byte limit"
                    )
                with os.fdopen(fd, "ab", closefd=True) as stream:
                    fd = -1
                    try:
                        written = stream.write(encoded)
                        if written != len(encoded):
                            raise OSError("short write while appending capture record")
                        stream.flush()
                        _fsync_file_descriptor(stream.fileno())
                        metadata_after = _validate_capture_journal_file(
                            self.path,
                            stream.fileno(),
                            self._file_identity,
                            current_size + len(encoded),
                        )
                        self._expected_size = metadata_after.st_size
                    except Exception:
                        # A partial append or path replacement may have occurred.
                        # Never continue this writer instance after such a failure.
                        self._failed = True
                        raise
            finally:
                if fd >= 0:
                    os.close(fd)
            self._sequence += 1
            self._previous_hash = record["record_hash"]
            return record


def _verify_capture_bytes(raw: bytes) -> dict[str, Any]:
    """Verify one immutable byte snapshot, avoiding verify/read TOCTOU gaps."""
    if len(raw) > MAX_CAPTURE_JOURNAL_BYTES:
        return {
            "valid": False,
            "errors": [f"journal exceeds the {MAX_CAPTURE_JOURNAL_BYTES}-byte verification limit"],
            "record_count": 0,
        }
    if not raw:
        return {"valid": False, "errors": ["journal is empty"], "record_count": 0}
    errors: list[str] = []
    if b"\r" in raw:
        errors.append("journal must use LF-only line endings")
    lines = raw[:-1].split(b"\n") if raw.endswith(b"\n") else raw.split(b"\n")
    if not raw.endswith(b"\n"):
        errors.append("journal has an incomplete final line")
    if len(lines) > MAX_CAPTURE_RECORDS:
        return {
            "valid": False,
            "errors": [f"journal exceeds the {MAX_CAPTURE_RECORDS}-record limit"],
            "record_count": len(lines),
        }
    collector_id: str | None = None
    previous: str | None = None
    for index, line in enumerate(lines):
        if len(line) > MAX_LINE_BYTES:
            errors.append(f"record {index} exceeds the one-megabyte line limit")
            continue
        try:
            record = json.loads(
                line.decode("utf-8", errors="strict"),
                object_pairs_hook=_unique_object,
                parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid JSON constant: {value}")),
            )
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            errors.append(f"record {index} is invalid JSON: {exc}")
            continue
        if not isinstance(record, dict) or set(record) != {"collector_id", "sequence", "previous_hash", "event", "record_hash"}:
            errors.append(f"record {index} has an invalid field set")
            continue
        current_id = record.get("collector_id")
        try:
            _safe_text(current_id, "collector_id", 128)
        except ValueError:
            errors.append(f"record {index} has an invalid collector_id")
            continue
        if collector_id is None:
            collector_id = current_id
            previous = _genesis_hash(collector_id)
        if current_id != collector_id:
            errors.append(f"record {index} changes collector_id")
            continue
        sequence = record.get("sequence")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence != index:
            errors.append(f"record {index} has an invalid sequence")
        if record.get("previous_hash") != previous:
            errors.append(f"record {index} previous_hash mismatch")
        event = record.get("event")
        if not isinstance(event, dict):
            errors.append(f"record {index} event is not an object")
            continue
        try:
            _validate_capture_event(event)
        except (TypeError, ValueError, RecursionError) as exc:
            errors.append(f"record {index} has an invalid capture event: {exc}")
        try:
            expected = _event_hash(collector_id, index, previous, event)
        except (TypeError, ValueError, RecursionError) as exc:
            errors.append(f"record {index} cannot be canonically hashed: {exc}")
            continue
        if record.get("record_hash") != expected:
            errors.append(f"record {index} hash mismatch")
        previous = expected
    return {
        "valid": not errors,
        "errors": errors,
        "collector_id": collector_id,
        "record_count": len(lines),
        "final_hash": previous,
        "collector_authenticity": "not_established",
    }


def _validate_capture_event(event: dict[str, Any]) -> None:
    expected = {
        "schema", "capture_type", "provenance", "boundary", "method", "path",
        "request_sha256", "request_bytes", "response_sha256", "response_bytes",
        "http_status", "outcome", "correlation_id", "target_label", "observed_at",
        "elapsed_ns",
    }
    # Accept v0.1 journals written before action_id was introduced, while
    # requiring the field on all newly written records.
    legacy_fields = expected
    expected = expected | {"action_id"}
    if set(event) not in (legacy_fields, expected):
        raise ValueError("capture event has an invalid field set")
    if event["schema"] != JOURNAL_FORMAT or event["provenance"] != "observed":
        raise ValueError("capture event schema or provenance is invalid")
    if event["capture_type"] not in {"controller_exchange", "model_exchange"}:
        raise ValueError("capture event type is invalid")
    _safe_text(event["boundary"], "boundary", 128)
    method = _safe_text(event["method"], "method", 16)
    if method != method.upper() or not method.isascii() or not method.isalpha():
        raise ValueError("capture event method is invalid")
    path = _safe_text(event["path"], "path", 2048)
    if not path.startswith("/") or path.startswith("//") or "?" in path or "#" in path:
        raise ValueError("capture event path is invalid")
    for digest_field, size_field in (
        ("request_sha256", "request_bytes"),
        ("response_sha256", "response_bytes"),
    ):
        digest = event[digest_field]
        size = event[size_field]
        if (digest is None) != (size is None):
            raise ValueError(f"{digest_field} and {size_field} must both be null or both be present")
        if digest is not None and (not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
            raise ValueError(f"{digest_field} must be lowercase SHA-256 hex or null")
        if size is not None and (isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_CAPTURE_INTEGER):
            raise ValueError(f"{size_field} must be a non-negative integer or null")
    outcome = event["outcome"]
    status = event["http_status"]
    if outcome not in _ALLOWED_OUTCOMES:
        raise ValueError("capture event outcome is invalid")
    if outcome in {"response_received", "response_incomplete"}:
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise ValueError(f"{outcome} requires a valid HTTP status")
        if event["response_sha256"] is None:
            raise ValueError(f"{outcome} requires a response digest")
    elif status is not None:
        raise ValueError("status must be null without a received response")
    if outcome == "transport_error" and event["response_sha256"] is not None:
        raise ValueError("transport_error cannot contain a received response digest")
    if outcome == "not_attempted" and (
        event["request_sha256"] is not None or event["response_sha256"] is not None
    ):
        raise ValueError("not_attempted cannot contain transmitted request or response digests")
    for field, maximum in (("correlation_id", 256), ("target_label", 128)):
        value = event[field]
        if value is not None:
            _safe_text(value, field, maximum)
    if "action_id" in event and event["action_id"] is not None:
        action_id = _safe_text(event["action_id"], "action_id", 256)
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", action_id) is None:
            raise ValueError("action_id must use the bounded opaque identifier alphabet")
    timestamp = _safe_text(event["observed_at"], "observed_at", 64)
    if re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})",
        timestamp,
    ) is None:
        raise ValueError("observed_at must be an RFC 3339 timestamp with timezone")
    # Python 3.10 accepts at most six fractional digits, while RFC 3339
    # permits an arbitrary number. Preserve the source value and truncate only
    # the validation copy to the precision supported by datetime.
    parseable_timestamp = timestamp
    fraction = re.search(r"\.([0-9]+)", parseable_timestamp)
    if fraction and len(fraction.group(1)) > 6:
        parseable_timestamp = (
            parseable_timestamp[:fraction.start(1)]
            + fraction.group(1)[:6]
            + parseable_timestamp[fraction.end(1):]
        )
    # RFC 3339 permits year 0000. Python datetime starts at year 1, so
    # validate year 0000 against year 2000, which shares its Gregorian leap rules.
    if parseable_timestamp.startswith("0000-"):
        parseable_timestamp = "2000" + parseable_timestamp[4:]
    try:
        parsed_timestamp = datetime.fromisoformat(parseable_timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("observed_at must be a valid RFC 3339 timestamp with timezone") from exc
    if parsed_timestamp.tzinfo is None:
        raise ValueError("observed_at must include a timezone")
    elapsed = event["elapsed_ns"]
    if elapsed is not None and (isinstance(elapsed, bool) or not isinstance(elapsed, int) or not 0 <= elapsed <= MAX_CAPTURE_INTEGER):
        raise ValueError("elapsed_ns must be a non-negative integer or null")


def _read_capture_bytes(path: str | os.PathLike[str]) -> bytes:
    """Read one private, bounded regular-file snapshot without a final symlink."""
    target = Path(path)
    if target.is_symlink():
        raise ValueError("capture journal path is a symbolic link")
    try:
        if os.name == "nt":
            from .windows_acl import open_private_file_fd
            descriptor = open_private_file_fd(target)
        else:
            flags = (
                os.O_RDONLY
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            descriptor = os.open(target, flags)
    except (OSError, ValueError):
        raise ValueError(
            f"capture journal {target.name!r} is unavailable, non-private or is a symbolic link"
        ) from None

    try:
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            descriptor = -1
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("capture journal must be a regular file")
            if os.name != "nt" and before.st_mode & 0o077:
                raise ValueError(
                    "capture journal permissions must not grant group or other access"
                )

            change_time_before = None
            if os.name == "nt":
                from .windows_acl import get_file_change_time_fd
                change_time_before = get_file_change_time_fd(stream.fileno())

            raw = stream.read(MAX_CAPTURE_JOURNAL_BYTES + 1)
            if len(raw) > MAX_CAPTURE_JOURNAL_BYTES:
                raise ValueError(
                    f"capture journal exceeds the {MAX_CAPTURE_JOURNAL_BYTES}-byte limit"
                )
            after = os.fstat(stream.fileno())
            if os.name != "nt" and after.st_mode & 0o077:
                raise ValueError("capture journal permissions changed during reading")
            if os.name == "nt":
                from .windows_acl import validate_private_file_fd
                validate_private_file_fd(stream.fileno())

            try:
                path_after = os.stat(target, follow_symlinks=False)
            except OSError:
                raise ValueError(
                    "capture journal changed or became unavailable during reading"
                ) from None
            if stat.S_ISLNK(path_after.st_mode) or not stat.S_ISREG(path_after.st_mode):
                raise ValueError("capture journal path changed to a non-regular file")
            if os.name != "nt" and path_after.st_mode & 0o077:
                raise ValueError(
                    "capture journal path permissions must not grant group or other access"
                )

            change_time_after = None
            if os.name == "nt":
                from .windows_acl import get_file_change_time_fd
                change_time_after = get_file_change_time_fd(stream.fileno())

        def identity(metadata: os.stat_result) -> tuple[int, int, int, int, int, int | None]:
            # Windows st_ctime_ns is creation time. Use the handle-level value instead.
            change_time = metadata.st_ctime_ns if os.name != "nt" else None
            return (
                metadata.st_dev,
                metadata.st_ino,
                metadata.st_mode,
                metadata.st_size,
                metadata.st_mtime_ns,
                change_time,
            )

        if (
            identity(before) != identity(after)
            or identity(after) != identity(path_after)
            or len(raw) != after.st_size
            or (os.name == "nt" and change_time_before != change_time_after)
        ):
            raise ValueError("capture journal changed or was replaced while being read")
        return raw
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def verify_capture_journal(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Verify framing, sequence and hash chain; does not authenticate the collector.

    Filesystem read failures are reported as invalid verification results so
    callers never mistake an unreadable journal for a verified empty capture.
    """
    try:
        return _verify_capture_bytes(_read_capture_bytes(path))
    except (OSError, ValueError) as exc:
        return {"valid": False, "errors": [str(exc)], "record_count": 0}


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate object key: {key}")
        result[key] = value
    return result


def verify_embedded_capture_events(events: list[dict[str, Any]]) -> tuple[str, list[str]]:
    """Revalidate one or more contiguous host capture groups inside an evidence package."""
    errors: list[str] = []
    seen_collectors: set[str] = set()
    group_header: dict[str, Any] | None = None
    group_observations: list[dict[str, Any]] = []
    group_observation_count = 0
    saw_capture = False
    group_index = 0
    group_count = 0
    group_bytes = 0
    total_capture_bytes = 0
    total_capture_records = 0
    group_limit_reported = False
    capture_group_limit_reported = False
    total_bytes_limit_reported = False
    total_records_limit_reported = False

    def finish_group() -> None:
        nonlocal group_header, group_observations, group_observation_count, group_index, group_bytes
        if group_header is None:
            return

        label = f"host capture group {group_index}"
        expected_header_fields = {
            "journal_format", "collector_id", "record_count", "journal_final_hash",
            "journal_integrity", "collector_authenticity", "payload_retention",
        }
        if set(group_header) != expected_header_fields:
            errors.append(f"{label} header has an invalid field set")
        if group_header.get("journal_format") != JOURNAL_FORMAT:
            errors.append(f"{label} has an unsupported journal format")

        collector_id = group_header.get("collector_id")
        try:
            _safe_text(collector_id, "collector_id", 128)
        except ValueError:
            errors.append(f"{label} has an invalid collector_id")
            collector_id = None

        if isinstance(collector_id, str):
            if collector_id in seen_collectors:
                errors.append(f"{label} reuses a collector_id from another group")
            seen_collectors.add(collector_id)

        record_count = group_header.get("record_count")
        if (
            isinstance(record_count, bool) or not isinstance(record_count, int)
            or record_count < 1
        ):
            errors.append(f"{label} has an invalid record_count")

        final_hash = group_header.get("journal_final_hash")
        if not isinstance(final_hash, str) or re.fullmatch(r"[0-9a-f]{64}", final_hash) is None:
            errors.append(f"{label} has an invalid final hash")

        if (
            group_header.get("journal_integrity") != "verified"
            or group_header.get("collector_authenticity") != "not_established"
            or group_header.get("payload_retention") != "digest_only"
        ):
            errors.append(f"{label} assurance fields are invalid")

        try:
            raw = b"".join(canonical_json(record) + b"\n" for record in group_observations)
            result = _verify_capture_bytes(raw)
        except (TypeError, ValueError, RecursionError) as exc:
            errors.append(f"{label} records cannot be canonicalised: {exc}")
            result = {"valid": False, "collector_id": None, "record_count": 0, "final_hash": None}

        if not result["valid"]:
            errors.extend(f"{label}: {error}" for error in result.get("errors", []))
        if result.get("collector_id") != collector_id:
            errors.append(f"{label} collector_id does not match its records")
        if group_observation_count < 1:
            errors.append(f"{label} contains no observations")
        if record_count != group_observation_count:
            errors.append(f"{label} record_count does not match observations")
        if result.get("final_hash") != final_hash:
            errors.append(f"{label} final hash does not match observations")

        group_index += 1
        group_header = None
        group_observations = []
        group_observation_count = 0
        group_bytes = 0

    for event_index, record in enumerate(events):
        if not isinstance(record, dict):
            finish_group()
            continue
        event = record.get("event")
        if not isinstance(event, dict):
            # Package builders call this verifier before the outer event
            # chain exists. Accept the raw event shape there, and the linked
            # wrapper shape when validating a completed package.
            event = record if isinstance(record.get("event_type"), str) else None
        if not isinstance(event, dict):
            finish_group()
            continue
        event_type = event.get("event_type")
        payload = event.get("payload")

        if event_type == "host_capture_journal_header":
            saw_capture = True
            group_count += 1
            if group_count > MAX_CAPTURE_JOURNALS and not capture_group_limit_reported:
                errors.append(
                    f"embedded host capture journals exceed collector limit: {MAX_CAPTURE_JOURNALS}-group limit"
                )
                capture_group_limit_reported = True
            finish_group()
            if not isinstance(payload, dict):
                errors.append(f"host capture group {group_index} header payload is invalid")
                continue
            group_header = payload
            declared_count = payload.get("record_count")
            if (
                isinstance(declared_count, int)
                and not isinstance(declared_count, bool)
                and declared_count > MAX_CAPTURE_RECORDS
            ):
                errors.append(
                    f"host capture group {group_index} exceeds the {MAX_CAPTURE_RECORDS}-record limit"
                )
        elif event_type == "host_capture_observation":
            saw_capture = True
            if group_header is None:
                errors.append(f"host capture observation {event_index} appears without a group header")
                continue
            # Count declared observations even when payload validation fails.
            # This matches Go's count semantics without charging malformed
            # records to the canonical-byte budget.
            group_observation_count += 1
            total_capture_records += 1
            if total_capture_records > MAX_CAPTURE_RECORDS and not total_records_limit_reported:
                errors.append(
                    f"embedded capture journals exceed the {MAX_CAPTURE_RECORDS}-record aggregate limit"
                )
                total_records_limit_reported = True
            if len(events) > MAX_EVIDENCE_EVENTS:
                errors.append(
                    f"evidence event count exceeds the {MAX_EVIDENCE_EVENTS}-event limit"
                )
                return "invalid", errors
            if not isinstance(payload, dict) or set(payload) != {"collector_record"}:
                errors.append(f"host capture observation {event_index} has an invalid payload")
                continue
            collector_record = payload.get("collector_record")
            if not isinstance(collector_record, dict):
                errors.append(f"host capture observation {event_index} record is not an object")
                continue
            try:
                encoded_record = canonical_json(collector_record) + b"\n"
            except (TypeError, ValueError, RecursionError) as exc:
                errors.append(f"host capture observation {event_index} cannot be canonicalised: {exc}")
                continue
            group_bytes += len(encoded_record)
            total_capture_bytes += len(encoded_record)
            if group_bytes > MAX_CAPTURE_JOURNAL_BYTES and not group_limit_reported:
                errors.append(
                    f"host capture group {group_index} exceeds the {MAX_CAPTURE_JOURNAL_BYTES}-byte limit"
                )
                group_limit_reported = True
            if total_capture_bytes > MAX_CAPTURE_TOTAL_BYTES and not total_bytes_limit_reported:
                errors.append(
                    f"embedded capture journals exceed the {MAX_CAPTURE_TOTAL_BYTES}-byte aggregate limit"
                )
                total_bytes_limit_reported = True
            group_observations.append(collector_record)
        else:
            # Groups are contiguous blocks. This makes ownership of each
            # observation unambiguous when event streams from several hosts
            # are combined into one signed run.
            finish_group()

    finish_group()
    if not saw_capture:
        return "not_present", []
    return ("invalid", errors) if errors else ("verified", [])




def normalize_capture_journals(
    paths: list[str | os.PathLike[str]],
    run_id: str | None = None,
) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    """Package several independently verified host journals into one run.

    Each journal remains a distinct, contiguous collector group. Multiple
    journals require an explicit NOCA task/run ID so they share one identity.
    """
    if not isinstance(paths, list) or not paths:
        raise ValueError("at least one capture journal path is required")
    if len(paths) > MAX_CAPTURE_JOURNALS:
        raise ValueError(f"at most {MAX_CAPTURE_JOURNALS} capture journals are supported in one package")
    if len(paths) > 1:
        if run_id is None:
            raise ValueError("run_id is required when combining multiple capture journals")
        run_id = _safe_text(run_id, "run_id", 1024)

    combined_events: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []
    collector_ids: set[str] = set()
    total_journal_bytes = 0
    total_capture_records = 0

    for index, path in enumerate(paths):
        raw = _read_capture_bytes(path)
        total_journal_bytes += len(raw)
        if total_journal_bytes > MAX_CAPTURE_TOTAL_BYTES:
            raise ValueError(
                f"combined capture journals exceed the {MAX_CAPTURE_TOTAL_BYTES}-byte aggregate limit"
            )
        result = _verify_capture_bytes(raw)
        if not result["valid"]:
            raise ValueError(
                f"capture journal {index} verification failed: " + "; ".join(result["errors"])
            )
        total_capture_records += result["record_count"]
        if total_capture_records > MAX_CAPTURE_RECORDS:
            raise ValueError(
                f"combined capture journals exceed the {MAX_CAPTURE_RECORDS}-record aggregate limit"
            )
        collector_id = result.get("collector_id")
        if not isinstance(collector_id, str) or not collector_id:
            raise ValueError(f"capture journal {index} has no valid collector_id")
        if collector_id in collector_ids:
            raise ValueError("capture journals must have distinct collector_id values")
        collector_ids.add(collector_id)

        records = [
            json.loads(line.decode("utf-8", errors="strict"), object_pairs_hook=_unique_object)
            for line in raw[:-1].split(b"\n")
        ]
        combined_events.append({
            "event_type": "host_capture_journal_header",
            "payload": {
                "journal_format": JOURNAL_FORMAT,
                "collector_id": collector_id,
                "record_count": result["record_count"],
                "journal_final_hash": result["final_hash"],
                "journal_integrity": "verified",
                "collector_authenticity": "not_established",
                "payload_retention": "digest_only",
            },
        })
        for record in records:
            combined_events.append({
                "event_type": "host_capture_observation",
                "payload": {"collector_record": record},
            })
        summaries.append({
            "collector_id": collector_id,
            "capture_record_count": result["record_count"],
            "journal_final_hash": result["final_hash"],
            "collector_authenticity": "not_established",
        })

    if run_id is None:
        run_id = "host-capture-" + summaries[0]["collector_id"]
    source_info = {
        "source": "host_capture_journals",
        "journal_count": len(summaries),
        "capture_record_count": sum(item["capture_record_count"] for item in summaries),
        "collectors": summaries,
        "collector_authenticity": "not_established",
        "journal_grouping": "contiguous_collector_groups",
    }
    return run_id, combined_events, source_info


def normalize_capture_journal(
    path: str | os.PathLike[str],
    run_id: str | None = None,
) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    """Convert one verified host journal into signed evidence events."""
    return normalize_capture_journals([path], run_id=run_id)
