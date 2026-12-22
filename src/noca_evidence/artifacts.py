"""Artifact byte-digest observations and handoff drift checks.

These helpers bind file-byte digests into the existing signed evidence chain.
They do not prove that a file was the one an agent actually observed unless a
trusted collector controls both the observation and signing boundary.
"""
import hashlib
import os
import re
import stat
from pathlib import Path
from typing import Any

from .core import create_evidence, verify_evidence
from .signing import fingerprint, load_private

_CHUNK_SIZE = 1024 * 1024
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
_ARTIFACT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}")


def _validate_artifact_id(artifact_id: str) -> str:
    if not isinstance(artifact_id, str) or _ARTIFACT_ID_RE.fullmatch(artifact_id) is None:
        raise ValueError(
            "artifact_id must be a safe identifier of at most 256 characters "
            "(ASCII letters, digits, dot, underscore, colon or hyphen)"
        )
    return artifact_id


def _file_snapshot(path: str | os.PathLike[str]) -> dict[str, Any]:
    target = Path(path)
    if target.is_symlink():
        raise ValueError("artifact path is a symbolic link")
    digest = hashlib.sha256()
    byte_count = 0
    try:
        if os.name == "nt":
            from .windows_acl import open_regular_file_fd
            descriptor = open_regular_file_fd(target)
        else:
            flags = (
                os.O_RDONLY
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            descriptor = os.open(target, flags)
    except FileNotFoundError:
        raise
    except (OSError, ValueError):
        raise ValueError("artifact path is unavailable or is a symbolic link") from None

    try:
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("artifact path must refer to a regular file")
            change_time_before = None
            if os.name == "nt":
                from .windows_acl import get_file_change_time_fd
                change_time_before = get_file_change_time_fd(stream.fileno())

            while True:
                chunk = stream.read(_CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                byte_count += len(chunk)
            after = os.fstat(stream.fileno())

            try:
                path_after = os.stat(target, follow_symlinks=False)
            except FileNotFoundError:
                raise
            except OSError:
                raise ValueError("artifact path changed or became unavailable during hashing") from None
            if stat.S_ISLNK(path_after.st_mode):
                raise ValueError("artifact path was replaced by a symbolic link")
            if not stat.S_ISREG(path_after.st_mode):
                raise ValueError("artifact path was replaced by a non-regular file")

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
            or byte_count != after.st_size
            or (os.name == "nt" and change_time_before != change_time_after)
        ):
            raise ValueError("artifact changed or was replaced while its digest was being calculated")

        name = target.name
        if not name or len(name) > 256 or any(ord(char) < 32 or ord(char) == 127 for char in name):
            raise ValueError("artifact name is empty, too long or contains control characters")
        return {
            "sha256": digest.hexdigest(),
            "size_bytes": byte_count,
            "artifact_name": name,
            "read_consistency": "file-identity-size-mtime-change-time-stable-during-read",
        }
    except FileNotFoundError:
        raise
    except OSError:
        raise ValueError("artifact could not be read consistently") from None

def make_artifact_observation(path: str | os.PathLike[str], artifact_id: str) -> dict:
    """Create an event describing the bytes observed before handoff."""
    artifact_id = _validate_artifact_id(artifact_id)
    snapshot = _file_snapshot(path)
    return {
        "event_type": "artifact_observed",
        "payload": {
            "artifact_id": artifact_id,
            "stage": "pre_handoff",
            "digest_algorithm": "sha256",
            "digest": snapshot["sha256"],
            "size_bytes": snapshot["size_bytes"],
            "artifact_name": snapshot["artifact_name"],
            "read_consistency": snapshot["read_consistency"],
        },
    }


def compare_artifact(path: str | os.PathLike[str], expected_digest: str) -> dict:
    """Compare current file bytes to a previously recorded digest."""
    if not isinstance(expected_digest, str) or _DIGEST_RE.fullmatch(expected_digest) is None:
        return {"status": "unknown", "error": "baseline digest is not 64 lowercase hexadecimal characters"}
    try:
        current = _file_snapshot(path)
    except FileNotFoundError:
        return {"status": "missing"}
    except (OSError, ValueError) as exc:
        return {
            "status": "unknown",
            "error_code": f"artifact_snapshot_failed:{type(exc).__name__}",
        }
    return {
        "status": "unchanged" if current["sha256"] == expected_digest else "changed",
        "observed_digest": current["sha256"],
        "observed_size_bytes": current["size_bytes"],
        "artifact_name": current["artifact_name"],
        "read_consistency": current["read_consistency"],
    }


def append_artifact_observation(
    package: dict,
    path: str | os.PathLike[str],
    artifact_id: str,
    public_key_path: str,
    private_key_path: str,
    expected_fingerprint: str | None = None,
) -> tuple[dict, dict]:
    """Verify an existing run package and append an artifact observation."""
    verified = verify_evidence(package, public_key_path, expected_fingerprint=expected_fingerprint)
    if not verified.get("valid"):
        raise ValueError("input evidence package failed verification: " + "; ".join(verified.get("errors", [])))
    private = load_private(private_key_path)
    if fingerprint(private.public_key()) != verified.get("public_key_fingerprint"):
        raise ValueError("artifact signing key does not match the evidence package signing key")
    event = make_artifact_observation(path, artifact_id)
    original_events = [record["event"] for record in package["events"]]
    updated = create_evidence(
        [*original_events, event],
        package["run_id"],
        private_key_path,
    )
    return updated, event["payload"]


def append_artifact_handoff_check(
    package: dict,
    path: str | os.PathLike[str],
    artifact_id: str,
    public_key_path: str,
    private_key_path: str,
    expected_fingerprint: str | None = None,
) -> tuple[dict, dict]:
    """Verify a signed package, compare one artifact, and append a signed result."""
    artifact_id = _validate_artifact_id(artifact_id)
    verified = verify_evidence(package, public_key_path, expected_fingerprint=expected_fingerprint)
    if not verified.get("valid"):
        raise ValueError("input evidence package failed verification: " + "; ".join(verified.get("errors", [])))
    private = load_private(private_key_path)
    if fingerprint(private.public_key()) != verified.get("public_key_fingerprint"):
        raise ValueError("handoff signing key does not match the evidence package signing key")

    observations = []
    for record in package["events"]:
        event = record.get("event", {})
        payload = event.get("payload") if isinstance(event, dict) else None
        if (isinstance(event, dict) and event.get("event_type") == "artifact_observed"
                and isinstance(payload, dict) and payload.get("artifact_id") == artifact_id):
            observations.append(payload)

    if len(observations) != 1:
        result = {
            "artifact_id": artifact_id,
            "stage": "handoff",
            "status": "unknown",
            "error": "expected exactly one matching pre-handoff artifact observation",
        }
    else:
        baseline = observations[0].get("digest")
        result = {
            "artifact_id": artifact_id,
            "stage": "handoff",
            "baseline_digest": baseline if isinstance(baseline, str) else None,
            **compare_artifact(path, baseline),
        }

    handoff_event = {
        "event_type": "artifact_handoff_check",
        "payload": result,
    }
    original_events = [record["event"] for record in package["events"]]
    updated = create_evidence(
        [*original_events, handoff_event],
        package["run_id"],
        private_key_path,
    )
    return updated, result
