"""Command line entry point: listen, diagnose, replay, demo."""

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .capture import load_capture, serve
from .differ import diagnose
from .replay import replay
from .reporter import curl_command, render_diagnosis, render_replay

# shortcut: demo data is found next to the source tree, so it works from a checkout or an editable install only
DEMO_DIR = Path(__file__).resolve().parent.parent / "demo"
# Public test key that the demo captures are signed with. It protects nothing.
DEMO_SIGNING_KEY = "demo-signing-key"


def _use_color(fmt):
    if fmt != "text" or "NO_COLOR" in os.environ or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        os.system("")  # switches the Windows console into ANSI mode
    return True


def _capture_files(path):
    path = Path(path)
    files = sorted(path.glob("*.json")) if path.is_dir() else [path]
    if not files:
        raise ValueError(f"no .json captures in {path}")
    return files


def _load_contract(path):
    with open(path, encoding="utf-8") as f:
        contract = json.load(f)
    if not isinstance(contract, dict):
        raise ValueError(f"{path}: contract must be a JSON object")
    return contract


def _parse_headers(values):
    headers = {}
    for value in values or []:
        key, sep, val = value.partition(":")
        if not sep or not key.strip():
            raise ValueError(f"--header must look like 'Name: value', got {value!r}")
        headers[key.strip()] = val.strip()
    return headers


def run_diagnose(capture_path, contract_path, fmt, target, secret=None):
    contract = _load_contract(contract_path)
    if secret is None:
        secret = os.environ.get(contract.get("signature", {}).get("secret_env", "WEBHOOK_SECRET"))
    items = []
    for file in _capture_files(capture_path):
        capture = load_capture(file)
        url = target or f"http://localhost:8787{capture.get('path') or '/'}"
        items.append({
            "name": file.name,
            "capture": capture,
            "findings": diagnose(capture, contract, secret),
            "curl": curl_command(capture, url),
        })
    print(render_diagnosis(items, contract.get("name", Path(contract_path).name), fmt, _use_color(fmt)))
    return items


def cmd_listen(args):
    serve(args.host, args.port, args.save)
    return 0


def cmd_diagnose(args):
    items = run_diagnose(args.capture, args.contract, args.format, args.target)
    return 1 if any(f.severity == "error" for it in items for f in it["findings"]) else 0


def cmd_replay(args):
    capture = load_capture(args.capture)
    result = replay(capture, args.target, args.retries, args.backoff, args.timeout,
                    _parse_headers(args.header), args.dry_run)
    print(render_replay(capture, result, args.format, _use_color(args.format)))
    if args.dry_run:
        return 0
    status = result["attempts"][-1]["status"]
    return 0 if status is not None and 200 <= status < 300 else 1


def cmd_demo(args):
    """Offline run over the bundled captures. Exit 1 if the demo stops detecting what it should."""
    items = run_diagnose(DEMO_DIR / "captures", DEMO_DIR / "order_contract.json", args.format,
                         "http://localhost:8000/webhook", DEMO_SIGNING_KEY)
    for it in items:
        has_errors = any(f.severity == "error" for f in it["findings"])
        if has_errors != (not it["name"].startswith("01_healthy")):
            print(f"demo self-check failed for {it['name']}", file=sys.stderr)
            return 1
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="webhook-doctor", description="Capture, diagnose and replay webhooks.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("listen", help="run a local receiver that saves every request")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 to accept non-local traffic")
    p.add_argument("--save", default="captures", help="directory for capture files")
    p.set_defaults(func=cmd_listen)

    fmt = {"choices": ["text", "md"], "default": "text"}
    p = sub.add_parser("diagnose", help="check captures against a contract")
    p.add_argument("--capture", required=True, help="capture file or directory of captures")
    p.add_argument("--contract", required=True)
    p.add_argument("--target", help="URL used in the curl reproducer (default: the local listener)")
    p.add_argument("--format", **fmt)
    p.set_defaults(func=cmd_diagnose)

    p = sub.add_parser("replay", help="resend a capture with retries and backoff")
    p.add_argument("--capture", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--retries", type=int, default=3)
    p.add_argument("--backoff", type=float, default=0.5, help="base delay in seconds, doubled per retry")
    p.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds")
    p.add_argument("--header", action="append", help="add or replace a header, e.g. 'Authorization: Bearer x'")
    p.add_argument("--dry-run", action="store_true", help="show what would be sent without sending")
    p.add_argument("--format", **fmt)
    p.set_defaults(func=cmd_replay)

    p = sub.add_parser("demo", help="diagnose the bundled sample captures (offline)")
    p.add_argument("--format", **fmt)
    p.set_defaults(func=cmd_demo)
    return parser


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    except KeyError as err:
        print(f"error: contract is missing key {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
