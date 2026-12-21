"""Strict, deterministic JSON encoding for the v0.1 evidence format.

This is the project's documented Python JSON profile, not RFC 8785/JCS.
"""
import json
import math
from typing import Any


def _validate_json_value(value: Any, path: str = "$", active: set[int] | None = None) -> None:
    """Reject Python values that JSON would silently coerce or omit."""
    if active is None:
        active = set()
    if value is None or isinstance(value, (str, bool, int)):
        if isinstance(value, str):
            try:
                value.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(f"{path} contains an invalid Unicode surrogate") from exc
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{path} contains a non-finite number")
        return
    if isinstance(value, list):
        identity = id(value)
        if identity in active:
            raise ValueError(f"{path} contains a circular reference")
        active.add(identity)
        try:
            for index, item in enumerate(value):
                _validate_json_value(item, f"{path}[{index}]", active)
        finally:
            active.remove(identity)
        return
    if isinstance(value, dict):
        identity = id(value)
        if identity in active:
            raise ValueError(f"{path} contains a circular reference")
        active.add(identity)
        try:
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ValueError(f"{path} contains a non-string object key")
                _validate_json_value(key, f"{path}.<key>", active)
                _validate_json_value(item, f"{path}.{key}", active)
        finally:
            active.remove(identity)
        return
    raise ValueError(f"{path} contains a non-JSON Python value: {type(value).__name__}")


def canonical_json(value: Any) -> bytes:
    """Encode strict JSON deterministically; reject coercions and invalid values."""
    try:
        _validate_json_value(value)
        text = json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
        return text.encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise ValueError(f"value is not canonicalisable JSON: {exc}") from exc
