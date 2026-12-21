#!/usr/bin/env bash
# End-to-end NOCA Run Evidence demonstration.
# Requires an installed noca-evidence command and Python 3.
set -eu

if ! command -v noca-evidence >/dev/null 2>&1; then
  echo "noca-evidence is not installed. Run: python -m pip install -e ." >&2
  exit 1
fi

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

PRIVATE_KEY="$WORK_DIR/demo-private.pem"
PUBLIC_KEY="$WORK_DIR/demo-public.pem"
EVIDENCE="$WORK_DIR/run-evidence.json"
TAMPERED="$WORK_DIR/run-evidence-tampered.json"

echo "1/5 Generate a temporary demonstration keypair"
noca-evidence keygen --private-key "$PRIVATE_KEY" --public-key "$PUBLIC_KEY"

echo
echo "2/5 Import the synthetic NOCA event fixture and sign its evidence"
noca-evidence create-noca \
  --input "$ROOT_DIR/examples/noca-events-response.json" \
  --output "$EVIDENCE" \
  --private-key "$PRIVATE_KEY"

echo
echo "3/5 Display the public-key fingerprint"
FINGERPRINT="$(noca-evidence fingerprint --public-key "$PUBLIC_KEY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key_fingerprint"])')"
echo "$FINGERPRINT"

echo
echo "4/5 Verify the untampered package with the fingerprint pin"
noca-evidence verify --input "$EVIDENCE" --public-key "$PUBLIC_KEY" \
  --expected-fingerprint "$FINGERPRINT"

echo
echo "5/5 Change an event and confirm verification rejects it"
cp "$EVIDENCE" "$TAMPERED"
python3 - "$TAMPERED" <<'PY'
import json
import sys
from pathlib import Path
path = Path(sys.argv[1])
package = json.loads(path.read_text(encoding="utf-8"))
package["events"][1]["event"]["payload"]["data"]["mode"] = "tampered-after-signing"
path.write_text(json.dumps(package), encoding="utf-8")
PY

if noca-evidence verify --input "$TAMPERED" --public-key "$PUBLIC_KEY" \
  --expected-fingerprint "$FINGERPRINT" >"$WORK_DIR/tampered-verification.txt" 2>&1; then
  echo "ERROR: tampered evidence unexpectedly verified" >&2
  exit 1
fi
if ! grep -q "event_hash mismatch" "$WORK_DIR/tampered-verification.txt"; then
  echo "ERROR: verification failed for an unexpected reason:" >&2
  cat "$WORK_DIR/tampered-verification.txt" >&2
  exit 1
fi
echo "Expected result: the changed event hash was detected."

echo
echo "Demonstration complete. Temporary keys and evidence were removed."
echo "This fixture is synthetic; it is not a live NOCA integration test."
