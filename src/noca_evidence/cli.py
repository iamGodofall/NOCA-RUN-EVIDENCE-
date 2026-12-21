"""Command-line interface."""
import argparse
import json
import sys
from pathlib import Path
from .core import create_evidence, verify_evidence, load_json, load_json_bounded, write_json
from .signing import generate_keypair, load_public, fingerprint
from .noca import normalize_noca_pages, normalize_noca_sqlite
from .lite import normalize_noca_lite_sqlite
from .artifacts import make_artifact_observation, append_artifact_observation, append_artifact_handoff_check
from .collector import normalize_capture_journals
from .limits import MAX_SOURCE_EXPORT_BYTES, MAX_SOURCE_EVENT_PAGES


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
    create_noca_full = sub.add_parser(
        "create-noca-evidence",
        help="Combine a Native/Codex task snapshot with independently captured host journals",
    )
    create_noca_full.add_argument("--state-dir", required=True)
    create_noca_full.add_argument("--task-id", required=True)
    create_noca_full.add_argument(
        "--capture-journal", required=True, nargs="+",
        help="One or more host capture JSONL journals from model/router and target hosts",
    )
    create_noca_full.add_argument("--output", required=True)
    create_noca_full.add_argument("--private-key", required=True)
    create_noca_lite = sub.add_parser("create-noca-lite", help="Import a NOCA Lite session from lite.sqlite3")
    create_noca_lite.add_argument("--state-dir", required=True, help="NOCA agent state directory containing lite.sqlite3")
    create_noca_lite.add_argument("--session-id", required=True)
    create_noca_lite.add_argument("--output", required=True)
    create_noca_lite.add_argument("--private-key", required=True)
    create_noca_lite_full = sub.add_parser(
        "create-noca-lite-evidence",
        help="Combine a NOCA Lite session snapshot with independent host capture journals",
    )
    create_noca_lite_full.add_argument("--state-dir", required=True)
    create_noca_lite_full.add_argument("--session-id", required=True)
    create_noca_lite_full.add_argument(
        "--capture-journal", required=True, nargs="+",
        help="One or more digest-only host capture journals",
    )
    create_noca_lite_full.add_argument("--output", required=True)
    create_noca_lite_full.add_argument("--private-key", required=True)
    create_capture = sub.add_parser("create-capture", help="Verify a host capture journal and package it as signed evidence")
    create_capture.add_argument("--input", required=True, nargs="+", help="One or more digest-only host capture JSONL journals")
    create_capture.add_argument("--output", required=True)
    create_capture.add_argument("--private-key", required=True)
    create_capture.add_argument("--run-id", default=None, help="Optional NOCA task/run correlation ID")
    proxy = sub.add_parser("proxy", help="Run a bounded digest-only HTTP capture gateway")
    proxy.add_argument("--config", required=True, help="Strict JSON proxy route configuration")
    proxy.add_argument("--journal", required=True, help="New or empty capture journal JSONL path")
    proxy.add_argument("--collector-id", default=None)
    proxy.add_argument("--check-config", action="store_true", help="Validate and print non-secret listener/route metadata without starting")
    verify = sub.add_parser("verify")
    verify.add_argument("--input", required=True)
    verify.add_argument("--public-key", required=True)
    verify.add_argument("--expected-fingerprint", default=None,
                        help="Independently trusted SHA-256 fingerprint of the Ed25519 public key")
    artifact_capture = sub.add_parser("artifact-capture", help="Create signed evidence for an artifact byte digest")
    artifact_capture.add_argument("--path", required=True)
    artifact_capture.add_argument("--artifact-id", required=True)
    artifact_capture.add_argument("--run-id", default=None)
    artifact_capture.add_argument("--input", default=None, help="Existing signed run evidence to extend")
    artifact_capture.add_argument("--public-key", default=None, help="Required with --input to verify the existing package")
    artifact_capture.add_argument("--expected-fingerprint", default=None)
    artifact_capture.add_argument("--output", required=True)
    artifact_capture.add_argument("--private-key", required=True)
    artifact_handoff = sub.add_parser("artifact-handoff-check", help="Rehash an artifact and append a signed handoff result")
    artifact_handoff.add_argument("--input", required=True)
    artifact_handoff.add_argument("--path", required=True)
    artifact_handoff.add_argument("--artifact-id", required=True)
    artifact_handoff.add_argument("--public-key", required=True)
    artifact_handoff.add_argument("--private-key", required=True)
    artifact_handoff.add_argument("--expected-fingerprint", default=None)
    artifact_handoff.add_argument("--output", required=True)
    reconcile = sub.add_parser(
        "reconcile",
        help="Compare NOCA task records with independently captured host observations",
    )
    reconcile.add_argument("--input", required=True)
    reconcile.add_argument("--public-key", required=True)
    reconcile.add_argument("--expected-fingerprint", default=None)
    reconcile.add_argument("--output", default=None, help="Optional JSON report output path")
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
            if len(args.input) > MAX_SOURCE_EVENT_PAGES:
                raise ValueError(
                    f"NOCA event import exceeds the {MAX_SOURCE_EVENT_PAGES}-page limit"
                )
            total_input_bytes = 0
            raw_pages = []
            for source_path in args.input:
                remaining_bytes = MAX_SOURCE_EXPORT_BYTES - total_input_bytes
                try:
                    page, bytes_read = load_json_bounded(
                        source_path,
                        max_bytes=remaining_bytes,
                    )
                except ValueError as exc:
                    if "JSON input exceeds" in str(exc):
                        raise ValueError(
                            f"NOCA event files exceed the {MAX_SOURCE_EXPORT_BYTES}-byte "
                            f"aggregate source limit (remaining budget: {remaining_bytes} bytes)"
                        ) from None
                    raise
                total_input_bytes += bytes_read
                raw_pages.append(page)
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
        elif args.command == "create-noca-evidence":
            run_id, events, task_info = normalize_noca_sqlite(args.state_dir, args.task_id)
            capture_run_id, capture_events, capture_info = normalize_capture_journals(
                args.capture_journal, run_id=run_id
            )
            if capture_run_id != run_id:
                raise ValueError("host capture journals did not bind to the requested NOCA task ID")
            events.extend(capture_events)
            package = create_evidence(events, run_id, args.private_key)
            write_json(args.output, package)
            print(json.dumps({
                "created": True,
                "output": args.output,
                "run_id": run_id,
                "task": task_info,
                "capture": capture_info,
                "combined_event_count": len(events),
            }))
        elif args.command == "artifact-capture":
            if args.input:
                if not args.public_key:
                    raise ValueError("--public-key is required when --input is supplied")
                if args.run_id:
                    raise ValueError("--run-id cannot be combined with --input")
                package, artifact_info = append_artifact_observation(
                    load_json(args.input), args.path, args.artifact_id,
                    args.public_key, args.private_key,
                    expected_fingerprint=args.expected_fingerprint)
            else:
                if not args.run_id:
                    raise ValueError("--run-id is required when --input is not supplied")
                event = make_artifact_observation(args.path, args.artifact_id)
                artifact_info = event["payload"]
                package = create_evidence([event], args.run_id, args.private_key)
            write_json(args.output, package)
            print(json.dumps({"created": True, "output": args.output, "artifact_id": args.artifact_id,
                              "sha256": artifact_info["digest"], "size_bytes": artifact_info["size_bytes"]}))
        elif args.command == "artifact-handoff-check":
            package = load_json(args.input)
            updated, result = append_artifact_handoff_check(
                package, args.path, args.artifact_id, args.public_key, args.private_key,
                expected_fingerprint=args.expected_fingerprint)
            write_json(args.output, updated)
            print(json.dumps({"created": True, "output": args.output, **result}, indent=2))
        elif args.command == "create-noca-lite":
            run_id, events, source_info = normalize_noca_lite_sqlite(args.state_dir, args.session_id)
            package = create_evidence(events, run_id, args.private_key)
            write_json(args.output, package)
            print(json.dumps({"created": True, "output": args.output, **source_info}))
        elif args.command == "create-noca-lite-evidence":
            run_id, events, session_info = normalize_noca_lite_sqlite(args.state_dir, args.session_id)
            capture_run_id, capture_events, capture_info = normalize_capture_journals(
                args.capture_journal, run_id=run_id
            )
            if capture_run_id != run_id:
                raise ValueError("host capture journals did not bind to the requested NOCA Lite session ID")
            events.extend(capture_events)
            package = create_evidence(events, run_id, args.private_key)
            write_json(args.output, package)
            print(json.dumps({
                "created": True,
                "output": args.output,
                "run_id": run_id,
                "session": session_info,
                "capture": capture_info,
                "combined_event_count": len(events),
            }))
        elif args.command == "create-capture":
            run_id, events, source_info = normalize_capture_journals(args.input, run_id=args.run_id)
            package = create_evidence(events, run_id, args.private_key)
            write_json(args.output, package)
            print(json.dumps({"created": True, "output": args.output, **source_info}))
        elif args.command == "proxy":
            from .gateway import CaptureProxyConfig, serve_capture_proxy
            config = CaptureProxyConfig.load(args.config)
            if args.check_config:
                config.validate_runtime()
                print(json.dumps({
                    "valid": True,
                    "listen_host": config.listen_host,
                    "listen_port": config.listen_port,
                    "tls": config.tls_certificate is not None,
                    "route_names": [route.name for route in config.routes],
                    "capture_types": [route.capture_type for route in config.routes],
                }, indent=2))
            else:
                serve_capture_proxy(config, args.journal, collector_id=args.collector_id)
        elif args.command == "verify":
            result = verify_evidence(load_json(args.input), args.public_key,
                                     expected_fingerprint=args.expected_fingerprint)
            print(json.dumps(result, indent=2))
            if not result["valid"]:
                sys.exit(2)
        elif args.command == "reconcile":
            from .reconcile import reconcile_evidence
            package = load_json(args.input)
            verification = verify_evidence(
                package,
                args.public_key,
                expected_fingerprint=args.expected_fingerprint,
            )
            report = reconcile_evidence(package, verification)
            if args.output:
                write_json(args.output, report)
            print(json.dumps(report, indent=2))
            if not verification["valid"]:
                sys.exit(2)
            exit_codes = {"inconsistent": 3, "incomplete": 4, "unknown": 5}
            if report["status"] in exit_codes:
                sys.exit(exit_codes[report["status"]])
        elif args.command == "inspect":
            package = load_json(args.input)
            if not isinstance(package, dict):
                raise ValueError("evidence package must be a JSON object")
            summary = {key: package.get(key) for key in (
                "format", "run_id", "event_count", "hash_algorithm", "signature_algorithm",
                "final_hash", "public_key_fingerprint")}
            summary["integrity_status"] = "not_verified"
            summary["verification_performed"] = False
            summary["source_summary"] = None
            events = package.get("events")
            if isinstance(events, list) and events:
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
                        summary["source_summary"] = {
                            key: payload[key] for key in fields if key in payload
                        }
            print(json.dumps(summary, indent=2))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
