"""Command-line interface."""
import argparse
import json
import sys
from .core import create_evidence, verify_evidence, load_json, write_json
from .signing import generate_keypair, load_public, fingerprint
from .noca import normalize_noca_pages, normalize_noca_sqlite


def main() -> None:
    parser = argparse.ArgumentParser(prog="noca-evidence")
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen")
    keygen.add_argument("--private-key", required=True)
    keygen.add_argument("--public-key", required=True)
    fingerprint_cmd = sub.add_parser("fingerprint", help="Print a public key SHA-256 trust fingerprint")
    fingerprint_cmd.add_argument("--public-key", required=True)
    create = sub.add_parser("create")
    create.add_argument("--input", required=True)
    create.add_argument("--output", required=True)
    create.add_argument("--private-key", required=True)
    create.add_argument("--run-id", default=None)
    create_noca = sub.add_parser("create-noca")
    create_noca.add_argument("--input", required=True, nargs="+", help="One or more NOCA events response JSON files")
    create_noca.add_argument("--output", required=True)
    create_noca.add_argument("--private-key", required=True)
    create_noca_db = sub.add_parser("create-noca-db")
    create_noca_db.add_argument("--state-dir", required=True, help="NOCA agent state directory containing tasks.sqlite3")
    create_noca_db.add_argument("--task-id", required=True)
    create_noca_db.add_argument("--output", required=True)
    create_noca_db.add_argument("--private-key", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--input", required=True)
    verify.add_argument("--public-key", required=True)
    verify.add_argument("--expected-fingerprint", default=None,
                        help="Independently trusted SHA-256 fingerprint of the Ed25519 public key")
    inspect = sub.add_parser("inspect")
    inspect.add_argument("--input", required=True)
    args = parser.parse_args()
    try:
        if args.command == "keygen":
            generate_keypair(args.private_key, args.public_key)
            print(json.dumps({"created": True, "private_key": args.private_key, "public_key": args.public_key}))
        elif args.command == "fingerprint":
            print(json.dumps({"algorithm": "sha256", "public_key_fingerprint": fingerprint(load_public(args.public_key))}))
        elif args.command == "create":
            raw = load_json(args.input)
            if isinstance(raw, dict) and "events" in raw:
                events = raw["events"]
                run_id = args.run_id or raw.get("run_id")
            else:
                events, run_id = raw, args.run_id
            if not run_id:
                parser.error("provide --run-id or include run_id in input object")
            if not isinstance(events, list):
                raise ValueError("input must be an event array or object containing an events array")
            package = create_evidence(events, run_id, args.private_key)
            write_json(args.output, package)
            print(json.dumps({"created": True, "output": args.output, "event_count": len(events)}))
        elif args.command == "create-noca":
            raw_pages = [load_json(path) for path in args.input]
            raw = raw_pages[0] if len(raw_pages) == 1 else raw_pages
            run_id, events, source_info = normalize_noca_pages(raw)
            package = create_evidence(events, run_id, args.private_key)
            write_json(args.output, package)
            print(json.dumps({"created": True, "output": args.output, **source_info}))
        elif args.command == "create-noca-db":
            run_id, events, source_info = normalize_noca_sqlite(args.state_dir, args.task_id)
            package = create_evidence(events, run_id, args.private_key)
            write_json(args.output, package)
            print(json.dumps({"created": True, "output": args.output, **source_info}))
        elif args.command == "verify":
            result = verify_evidence(load_json(args.input), args.public_key,
                                     expected_fingerprint=args.expected_fingerprint)
            print(json.dumps(result, indent=2))
            if not result["valid"]:
                sys.exit(2)
        elif args.command == "inspect":
            package = load_json(args.input)
            print(json.dumps({key: package.get(key) for key in (
                "format", "run_id", "event_count", "hash_algorithm", "signature_algorithm",
                "final_hash", "public_key_fingerprint")}, indent=2))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
