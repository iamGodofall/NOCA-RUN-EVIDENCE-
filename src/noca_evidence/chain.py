"""Domain-separated SHA-256 event hash chain."""
import hashlib
from typing import Any
from .canonical import canonical_json

FORMAT = "noca-evidence/0.1"
EVENT_DOMAIN = b"NOCA-EVIDENCE-EVENT\\x00v0.1\\x00"
GENESIS_DOMAIN = b"NOCA-EVIDENCE-GENESIS\\x00v0.1\\x00"


def genesis_hash(run_id: str) -> str:
    return hashlib.sha256(GENESIS_DOMAIN + run_id.encode("utf-8")).hexdigest()


def event_hash(run_id: str, sequence: int, previous_hash: str, event: dict[str, Any]) -> str:
    body = {"format": FORMAT, "run_id": run_id, "sequence": sequence,
            "previous_hash": previous_hash, "event": event}
    return hashlib.sha256(EVENT_DOMAIN + canonical_json(body)).hexdigest()


def build_chain(run_id: str, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    previous = genesis_hash(run_id)
    linked = []
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(f"event {index} must be a JSON object")
        if not isinstance(event.get("event_type"), str) or not event["event_type"].strip():
            raise ValueError(f"event {index} must have a non-empty event_type")
        record = {"sequence": index, "previous_hash": previous, "event": event}
        current = event_hash(run_id, index, previous, event)
        record["event_hash"] = current
        linked.append(record)
        previous = current
    return linked
