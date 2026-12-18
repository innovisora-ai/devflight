"""Command-line interface with offline checks and explicitly requested model advice."""

import argparse
import json
import math
import sys
from pathlib import Path

from devflight import __version__
from devflight.advisor import MODEL, AdvisorError, advise, ai_payload
from devflight.audit import audit
from devflight.demo import demo_report
from devflight.diff import ReportError, compare, load, render_diff
from devflight.diff import exit_code as diff_exit_code
from devflight.gate import GateError
from devflight.git_gate import failure, inspect_change
from devflight.render import render
from devflight.rules import render_rules
from devflight.scanner import scan
from devflight.tower import tower


def parser():
    root = argparse.ArgumentParser(
        prog="devflight", description="Check developer setup drift and review upgrade plans."
    )
    root.add_argument("--version", action="version", version=__version__)
    commands = root.add_subparsers(
        dest="command", required=True, metavar="{gate,check,plan,demo,audit,diff,rules}"
    )
    gate = commands.add_parser("gate", help="Review an explicit committed Git change.")
    gate.add_argument("--path", type=Path, default=Path.cwd())
    gate.add_argument("--base", required=True, help="Full trusted base commit SHA.")
    gate.add_argument("--head", help="Full head SHA; defaults to checked-out HEAD.")
    gate.add_argument("--format", choices=("text", "json"), default="text")
    gate.add_argument("--draft", action="store_true", help="Print an unapproved JSON review draft.")
    rules = commands.add_parser("rules", help="List every audit check and the threat it answers.")
    rules.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    diff = commands.add_parser(
        "diff", help="Compare two saved audit JSON reports, such as a PR's base and head."
    )
    diff.add_argument("--base", type=Path, required=True, help="Base report (audit --format json).")
    diff.add_argument("--head", type=Path, required=True, help="Head report (audit --format json).")
    diff.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    diff.add_argument("--fail-on", choices=("fail", "warn"), default="fail")
    commands.add_parser("tower")
    for command in ("check", "plan", "demo", "audit"):
        sub = commands.add_parser(command)
        formats = (
            ("text", "json", "markdown", "sarif", "badge", "boarding-pass")
            if command in {"check", "audit"}
            else ("text", "json", "markdown")
        )
        sub.add_argument("--format", choices=formats, default="text")
        if command == "demo":
            sub.add_argument("--offline", action="store_true", help="Demo is always offline.")
            continue
        sub.add_argument("--path", type=Path, default=Path.cwd())
        sub.add_argument("--fail-on", choices=("fail", "warn"), default="fail")
        if command == "audit":
            sub.add_argument(
                "--scan-instructions",
                action="store_true",
                help="Also read agent instruction files to flag hidden Unicode (text never shown).",
            )
            continue
        sub.add_argument("--min-free-gb", type=float, default=2)
        modes = sub.add_mutually_exclusive_group()
        modes.add_argument(
            "--probe-tools", action="store_true", help="Execute trusted tool versions."
        )
        modes.add_argument("--no-probes", action="store_true", help="Static mode (the default).")
        sub.add_argument(
            "--trust-project-tools",
            action="store_true",
            help="Also trust version binaries inside the inspected root.",
        )
        if command == "plan":
            sub.add_argument("--ai", action="store_true", help="Add optional Bedrock Ergo advice.")
            sub.add_argument(
                "--send-report", action="store_true", help="Consent to send AI payload."
            )
            sub.add_argument(
                "--preview-ai", action="store_true", help="Print exact payload; no network."
            )
            sub.add_argument("--region", default="us-east-1")
            sub.add_argument("--model", choices=(MODEL, "global.amazon.ergo-1.0"), default=MODEL)
            sub.add_argument("--profile")
            sub.add_argument("--max-tokens", type=int, default=12000)
    return root


def main(argv=None) -> int:
    arguments = parser()
    args = arguments.parse_args(argv)
    if args.command == "gate":
        try:
            data, code = inspect_change(args.path, args.base, head=args.head, draft=args.draft)
        except (GateError, OSError, ValueError, RuntimeError):
            data, code = failure(), 2
        if args.format == "json" or args.draft:
            print(json.dumps(data, indent=2, ensure_ascii=True))
        else:
            print("DEVFLIGHT SECURITY REVIEW GATE | " + data["status"].upper())
            print("Required categories: " + ", ".join(data.get("required_categories", [])))
            for item in data.get("findings", []):
                print(item["id"] + ": " + item["message"])
            print("Evidence presence and hashes do not prove tests ran or an app is secure.")
        return code
    if args.command == "rules":
        print(render_rules(args.format))
        return 0
    if args.command == "diff":
        try:
            changes = compare(load(args.base), load(args.head))
        except ReportError as error:
            print(f"devflight: {error}.", file=sys.stderr)
            return 2
        print(render_diff(changes, args.format))
        return diff_exit_code(changes, args.fail_on)
    if args.command == "tower":
        print(tower())
        return 0
    if args.command == "demo":
        print(render(demo_report(), format=args.format, plan=True))
        return 0
    if args.command == "audit":
        try:
            report = audit(args.path, scan_instructions=args.scan_instructions)
        except (OSError, ValueError):
            print("devflight: Could not audit the selected project root.", file=sys.stderr)
            return 2
        print(render(report, format=args.format, plan=True))
        return report.exit_code(args.fail_on)
    if args.trust_project_tools and not args.probe_tools:
        arguments.error("--trust-project-tools requires --probe-tools")
    if not math.isfinite(args.min_free_gb) or args.min_free_gb < 0:
        arguments.error("--min-free-gb must be a finite nonnegative number")
    if args.command == "plan":
        if args.ai and not args.send_report and not args.preview_ai:
            arguments.error(
                "AI sends minimal findings to your AWS account. Preview with "
                "--preview-ai, then explicitly use --ai --send-report."
            )
        if args.send_report and not args.ai:
            arguments.error("--send-report requires --ai")
    try:
        report = scan(
            args.path,
            min_free_gb=args.min_free_gb,
            probe_tools=args.probe_tools,
            trust_project_tools=args.trust_project_tools,
        )
    except (OSError, ValueError):
        print("devflight: Could not inspect the selected project root.", file=sys.stderr)
        return 2
    if args.command == "plan" and args.preview_ai:
        print(json.dumps(ai_payload(report), indent=2, ensure_ascii=True))
        return report.exit_code(args.fail_on)
    advice = None
    error = None
    if args.command == "plan" and args.ai:
        try:
            advice = advise(
                report,
                region=args.region,
                model=args.model,
                profile=args.profile,
                max_tokens=args.max_tokens,
                project_root=args.path,
            )
        except AdvisorError as exc:
            error = str(exc)
    print(
        render(
            report, format=args.format, plan=args.command == "plan", advice=advice, ai_error=error
        )
    )
    code = report.exit_code(args.fail_on)
    return code or (2 if error else 0)
