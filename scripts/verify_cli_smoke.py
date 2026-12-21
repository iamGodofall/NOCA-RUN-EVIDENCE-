#!/usr/bin/env python3
"""Smoke-test the compiled NOCA Go verifier through its public CLI."""

from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "go-verifier" / "cmd" / "noca-evidence-verify" / "testdata" / "python-signed-float-package.json"
PUBLIC_KEY = ROOT / "go-verifier" / "cmd" / "noca-evidence-verify" / "testdata" / "python-public.pem"
TRUSTED_FINGERPRINT = "1bbb292782ca3c2ad44711ee1b05ab0b680eb3ed6007bb6d4e2817111e0ece14"
EXPECTED_RUN_ID = "cross-language-float-fixture"


def invoke(
    binary: Path,
    package: Path,
    expected_fingerprint: str,
    *,
    expected_valid: bool,
) -> dict[str, Any]:
    command = [
        str(binary),
        "--input",
        str(package),
        "--public-key",
        str(PUBLIC_KEY),
        "--expected-fingerprint",
        expected_fingerprint,
    ]
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    try:
        result = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "Verifier did not emit valid JSON. "
            f"Exit={completed.returncode}; stderr={completed.stderr!r}; "
            f"stdout={completed.stdout!r}"
        ) from exc

    expected_exit = 0 if expected_valid else 1
    if completed.returncode != expected_exit:
        raise RuntimeError(
            "Verifier returned an unexpected exit status. "
            f"Expected {expected_exit}, got {completed.returncode}. "
            f"Result={result!r}; stderr={completed.stderr!r}"
        )
    if result.get("valid") is not expected_valid:
        raise RuntimeError(f"Verifier validity result mismatch: {result!r}")
    if not isinstance(result.get("errors"), list):
        raise RuntimeError(f"Verifier errors field is not a list: {result!r}")

    if expected_valid:
        expected = {
            "run_id": EXPECTED_RUN_ID,
            "event_count": 2,
            "verifier": "noca-evidence-go/0.1",
            "source_authenticity": "not_established",
        }
        for key, value in expected.items():
            if result.get(key) != value:
                raise RuntimeError(
                    f"Unexpected verifier field {key!r}: "
                    f"{result.get(key)!r}, expected {value!r}"
                )
        if result["errors"]:
            raise RuntimeError(f"Valid fixture returned errors: {result['errors']!r}")
    elif not result["errors"]:
        raise RuntimeError(f"Invalid evidence was rejected without diagnostics: {result!r}")

    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--binary",
        required=True,
        type=Path,
        help="path to the already-built native noca-evidence-verify executable",
    )
    args = parser.parse_args()
    binary = args.binary.resolve()

    for required in (binary, PACKAGE, PUBLIC_KEY):
        if not required.is_file():
            raise FileNotFoundError(f"Required smoke-test file does not exist: {required}")

    invoke(binary, PACKAGE, TRUSTED_FINGERPRINT, expected_valid=True)

    wrong_pin_result = invoke(
        binary,
        PACKAGE,
        "0" * 64,
        expected_valid=False,
    )
    if not any(
        "trusted public key fingerprint mismatch" in error
        for error in wrong_pin_result["errors"]
    ):
        raise RuntimeError(
            "Wrong fingerprint was rejected for an unexpected reason: "
            f"{wrong_pin_result['errors']!r}"
        )

    package_data = json.loads(PACKAGE.read_text(encoding="utf-8"))
    package_data["run_id"] = "tampered-native-cli-smoke"
    with tempfile.TemporaryDirectory(prefix="noca-verifier-smoke-") as temporary:
        tampered_path = Path(temporary) / "tampered-package.json"
        tampered_path.write_text(
            json.dumps(package_data, ensure_ascii=False, separators=(",", ":")),
            encoding="utf-8",
        )
        tampered_result = invoke(
            binary,
            tampered_path.resolve(),
            TRUSTED_FINGERPRINT,
            expected_valid=False,
        )
        if not tampered_result["errors"]:
            raise RuntimeError("Tampered package was rejected without an explanation")

    print(
        "PASS: native verifier accepted the signed Python fixture and rejected "
        "a wrong fingerprint and a tampered package."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
