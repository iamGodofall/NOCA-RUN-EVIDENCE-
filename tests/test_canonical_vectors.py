import hashlib
import json
from pathlib import Path

from noca_evidence.canonical import canonical_json


def test_published_canonicalization_vectors_match_exact_bytes_and_digests():
    vector_path = Path(__file__).parent.parent / "vectors" / "canonical-json-v1.json"
    document = json.loads(vector_path.read_text(encoding="utf-8"))
    assert document["profile"] == "noca-python-json-v1"
    assert "not RFC 8785/JCS" in document["note"]
    assert len(document["vectors"]) >= 4

    for vector in document["vectors"]:
        encoded = canonical_json(vector["value"])
        assert encoded == vector["canonical_utf8"].encode("utf-8"), vector["name"]
        assert hashlib.sha256(encoded).hexdigest() == vector["sha256"], vector["name"]
