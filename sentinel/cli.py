import argparse
import json
import os
import sys

from . import __version__
from .checks import run_all
from .integrity import create, verify
from .report import build, write_html, write_json
from .report import plan
from .dashboard import serve
from .signing import generate as generate_key, sign as sign_report, verify as verify_signature
from .profiles import load as load_profile
from .plugins import discover
from .history import append as append_history, load as load_history
from .notify import telegram
from .pdf import write_pdf
from .safeio import atomic_write


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="safestack-sentinel")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="Run read-only host checks")
    audit.add_argument("--json")
    audit.add_argument("--html")
    audit.add_argument("--pdf")
    audit.add_argument("--plugins-dir")
    audit.add_argument("--history")
    audit.add_argument("--telegram", action="store_true")
    base = sub.add_parser("baseline", help="Manage SHA-256 baselines")
    base_sub = base.add_subparsers(dest="action", required=True)
    create_p = base_sub.add_parser("create")
    create_p.add_argument("output")
    create_p.add_argument("paths", nargs="+")
    verify_p = base_sub.add_parser("verify")
    verify_p.add_argument("baseline")
    sign_p = sub.add_parser("sign")
    sign_p.add_argument("report")
    sign_p.add_argument("signature")
    sign_p.add_argument("private_key")
    key_p = sub.add_parser("keygen")
    key_p.add_argument("private_key")
    key_p.add_argument("public_key")
    sig_p = sub.add_parser("verify-signature")
    sig_p.add_argument("report")
    sig_p.add_argument("signature")
    sig_p.add_argument("public_key")
    plan_p = sub.add_parser("plan", help="Create a non-mutating remediation plan")
    plan_p.add_argument("--json", default="sentinel-plan.json")
    plan_p.add_argument("--profile", default="default")
    fix_p = sub.add_parser("fix", help="Show remediation only; mutation is never performed")
    fix_p.add_argument("--dry-run", action="store_true")
    fix_p.add_argument("--json", default="sentinel-fix-plan.json")
    history_p = sub.add_parser("history", help="Show audit history")
    history_p.add_argument("--path", default="~/.safestack-sentinel/history.jsonl")
    dash_p = sub.add_parser("dashboard", help="Serve reports on localhost")
    dash_p.add_argument("directory", nargs="?", default=".")
    dash_p.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    if args.command == "audit":
        findings = run_all() + (discover(args.plugins_dir) if args.plugins_dir else [])
        report = build(findings)
        try:
            if args.json:
                write_json(report, args.json)
            if args.html:
                write_html(report, args.html)
            if args.pdf:
                write_pdf(report, args.pdf)
            if args.history:
                append_history(report, args.history)
        except (OSError, ValueError) as exc:
            print(f"Audit output failed: {exc}", file=sys.stderr)
            return 2
        if args.telegram:
            has_credentials = bool(os.getenv("SENTINEL_TELEGRAM_BOT_TOKEN") and os.getenv("SENTINEL_TELEGRAM_CHAT_ID"))
            if not has_credentials:
                print("Telegram notification skipped (credentials missing)")
            else:
                try:
                    sent = telegram(report)
                except (OSError, ValueError) as exc:
                    print(f"Telegram notification failed: {exc}", file=sys.stderr)
                    return 2
                if sent:
                    print("Telegram notification sent")
                else:
                    print("Telegram notification failed (non-2xx response)", file=sys.stderr)
                    return 2
        print(json.dumps(report, indent=2) if not args.json else f"Assessment: {report['assessment']}; score: {report['score']} (report written to {args.json})")
        return 0
    if args.command == "plan":
        try:
            profile = load_profile(args.profile)
        except ValueError as exc:
            parser.error(str(exc))
        report = build(run_all(profile["checks"]))
        try:
            atomic_write(args.json, (json.dumps(plan(report, profile), indent=2) + "\n").encode("utf-8"))
        except (OSError, ValueError) as exc:
            print(f"Plan output failed: {exc}", file=sys.stderr)
            return 2
        print(f"Read-only plan written to {args.json}")
        return 0
    if args.command == "fix":
        if not args.dry_run:
            print("Only --dry-run is supported; no system changes were made.", file=sys.stderr)
            return 2
        report = build(run_all())
        try:
            atomic_write(args.json, (json.dumps(plan(report), indent=2) + "\n").encode("utf-8"))
        except (OSError, ValueError) as exc:
            print(f"Fix plan output failed: {exc}", file=sys.stderr)
            return 2
        print(f"Dry-run fix plan written to {args.json}")
        return 0
    if args.command == "history":
        try:
            rows = load_history(args.path)
        except (OSError, ValueError) as exc:
            print(f"History read failed: {exc}", file=sys.stderr)
            return 2
        for row in rows:
            print(f"{row.get('generated_at', '?')} score={row.get('score', '?')}")
        return 0
    if args.command == "dashboard":
        try:
            serve(args.directory, port=args.port)
        except (OSError, ValueError) as exc:
            print(f"Dashboard failed: {exc}", file=sys.stderr)
            return 2
        return 0
    if args.command == "keygen":
        try:
            generate_key(args.private_key, args.public_key)
        except (OSError, ValueError) as exc:
            print(f"Key generation failed: {exc}", file=sys.stderr)
            return 2
        return 0
    if args.command == "sign":
        try:
            sign_report(args.report, args.signature, args.private_key)
        except (OSError, ValueError) as exc:
            print(f"Signing failed: {exc}", file=sys.stderr)
            return 2
        return 0
    if args.command == "verify-signature":
        return 0 if verify_signature(args.report, args.signature, args.public_key) else 2
    if args.action == "create":
        try:
            create(args.paths, args.output)
        except (OSError, ValueError) as exc:
            print(f"Baseline creation failed: {exc}", file=sys.stderr)
            return 2
        print(f"Baseline written to {args.output}")
        return 0
    try:
        results = verify(args.baseline)
    except (OSError, ValueError) as exc:
        print(f"Baseline verification failed: {exc}", file=sys.stderr)
        return 2
    for path, ok in results:
        print(("OK   " if ok else "FAIL ") + path)
    return 0 if all(ok for _, ok in results) else 2
