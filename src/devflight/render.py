"""Inert terminal and Markdown rendering of untrusted evidence and AI text."""

import html
import json
import unicodedata

from devflight.models import Report
from devflight.sarif import render_sarif
from devflight.share import render_badge, render_boarding_pass


def clean(value: str) -> str:
    return "".join(
        char
        if unicodedata.category(char) not in {"Cc", "Cf"}
        else (" " if char in "\n\r\t" else "?")
        for char in value
    )


def inert_markdown(value: str) -> str:
    value = html.escape(clean(value), quote=False)
    for char in "\\`*_{}[]()#+-.!|":
        value = value.replace(char, "\\" + char)
    return value


def render(report: Report, *, format="text", plan=False, advice=None, ai_error=None) -> str:
    if format == "sarif":
        return render_sarif(report)
    if format == "badge":
        return render_badge(report)
    if format == "boarding-pass":
        return render_boarding_pass(report)
    if format == "json":
        data = report.to_dict()
        if advice:
            data["advice"] = advice
        if ai_error:
            data["ai_error"] = ai_error
        return json.dumps(data, indent=2, ensure_ascii=True)
    md = format == "markdown"
    esc = inert_markdown if md else clean
    lines = ["# Devflight report" if md else "DEVFLIGHT | developer environment preflight"]
    if report.scope == "fictional-demo":
        lines.append("Fictional offline demo. No host inspection or model request.")
    lines.append(
        f"{esc(report.platform)} / {esc(report.architecture)} | scope: {esc(report.scope)}"
    )
    lines.append(f"Probe policy: {esc(report.probe_policy)}")
    counts = {
        status: sum(f.status == status for f in report.findings)
        for status in ("pass", "fail", "warn", "unknown", "info")
    }
    lines.append(" | ".join(f"{count} {status}" for status, count in counts.items()))
    lines.append("")
    for finding in report.findings:
        prefix = "- " if md else ""
        lines.append(f"{prefix}[{finding.status.upper()}] {esc(finding.title)}")
        lines.append(f"  Evidence: {esc(finding.evidence)}")
        lines.append(f"  ID: {esc(finding.id)}")
        if plan and finding.status not in {"pass", "info"}:
            for label, text in [
                ("Review", finding.recommendation),
                ("Validate", finding.validation),
                ("Rollback", finding.rollback),
            ]:
                lines.append(f"  {label}: {esc(text or 'Not established; review locally.')}")
        lines.append("")
    if report.tools:
        lines.append("## Observed executables" if md else "OBSERVED EXECUTABLES")
        for tool in report.tools:
            lines.append(
                f"- {esc(tool.name)}: {esc(tool.version or tool.status)} "
                f"({esc(tool.executable or 'not resolved')})"
            )
        lines.append("")
    if advice:
        lines.append("## Ergo advisory plan" if md else "ERGO ADVISORY PLAN")
        lines += [
            "Human review required. No steps are executable by Devflight.",
            esc(advice["summary"]),
        ]
        for item in advice["plans"]:
            lines.append(f"- {esc(item['summary'])} (risk: {esc(item['risk'])})")
            lines.append(
                "  Findings: " + ", ".join(esc(identifier) for identifier in item["finding_ids"])
            )
            for field in ("preconditions", "manual_steps", "validation", "rollback"):
                values = item[field] or ["Not established; review locally."]
                lines.append(
                    "  "
                    + field.replace("_", " ").title()
                    + ": "
                    + " ".join(esc(value) for value in values)
                )
    if ai_error:
        lines += ["", "AI advice unavailable: " + esc(ai_error)]
    if not md and report.scope != "fictional-demo":
        review = counts["fail"] + counts["warn"] + counts["unknown"]
        lines.append(
            f"Holding short: {review} finding{'s' if review != 1 else ''} to review before takeoff."
            if review
            else "Cleared for takeoff: nothing to review in the files checked."
        )
    lines += [
        "",
        "This is a scoped assessment, not proof that a system is secure or current. "
        "No upgrades or cleanup were performed.",
    ]
    return "\n".join(lines)
