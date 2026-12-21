import hashlib
import json
from pathlib import Path

from noca_evidence.canonical import canonical_json
from noca_evidence.chain import EVENT_DOMAIN, GENESIS_DOMAIN, event_hash, genesis_hash


def test_published_hash_chain_vectors_match_preimages_and_digests():
    vector_path = Path(__file__).parent.parent / "vectors" / "hash-chain-v0.1.json"
    document = json.loads(vector_path.read_text(encoding="utf-8"))
    run_id = document["run_id"]

    genesis_preimage = GENESIS_DOMAIN + run_id.encode("utf-8")
    assert genesis_preimage.hex() == document["genesis_preimage_hex"]
    assert genesis_hash(run_id) == document["genesis_hash"]
    assert hashlib.sha256(genesis_preimage).hexdigest() == document["genesis_hash"]

    previous_hash = document["genesis_hash"]
    for vector in document["events"]:
        sequence = vector["sequence"]
        body = {
            "format": "noca-evidence/0.1",
            "run_id": run_id,
            "sequence": sequence,
            "previous_hash": previous_hash,
            "event": vector["event"],
        }
        canonical = canonical_json(body)
        assert canonical.decode("utf-8") == vector["canonical_record_utf8"]
        preimage = EVENT_DOMAIN + canonical
        assert preimage.hex() == vector["hash_preimage_hex"]
        calculated = hashlib.sha256(preimage).hexdigest()
        assert calculated == vector["event_hash"]
        assert event_hash(run_id, sequence, previous_hash, vector["event"]) == calculated
        previous_hash = calculated

    assert previous_hash == document["final_hash"]
