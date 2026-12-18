"""Shareable summaries of a report: a shields.io badge and a boarding pass.

Both carry counts and a verdict only. No paths, finding evidence, names or values.
"""

from __future__ import annotations

import datetime
import json

from devflight import __version__
from devflight.models import Report

WIDTH = 50


def counts(report: Report) -> dict[str, int]:
    return {
        status: sum(f.status == status for f in report.findings)
        for status in ("pass", "fail", "warn", "unknown", "info")
    }


def to_review(report: Report) -> int:
    c = counts(report)
    return c["fail"] + c["warn"] + c["unknown"]


def render_badge(report: Report) -> str:
    """JSON for https://img.shields.io/endpoint."""
    c = counts(report)
    review = to_review(report)
    if not review:
        message, color = "cleared for takeoff", "brightgreen"
    else:
        message = f"{review} to review"
        color = "red" if c["fail"] else "orange" if c["warn"] else "yellow"
    return json.dumps(
        {"schemaVersion": 1, "label": "devflight", "message": message, "color": color},
        indent=2,
    )


def _row(left: str, right: str = "") -> str:
    inner = WIDTH - 4
    text = left + " " * max(1, inner - len(left) - len(right)) + right
    return "| " + text[:inner] + " |"


def render_boarding_pass(report: Report, today: datetime.date | None = None) -> str:
    today = today or datetime.date.today()
    c = counts(report)
    review = to_review(report)
    status = "CLEARED FOR TAKEOFF" if not review else "HOLDING SHORT"
    border = "+" + "-" * (WIDTH - 2) + "+"
    tear = "+" + "- " * ((WIDTH - 2) // 2) + "+"
    lines = [
        border,
        _row("DEVFLIGHT BOARDING PASS", f"v{__version__}"),
        _row("FROM  CLONED REPO", "TO  YOUR AGENT"),
        _row(f"DATE  {today.isoformat()}", f"CLASS  {report.probe_policy.upper()}"),
        tear,
        _row(f"FAIL {c['fail']}   WARN {c['warn']}   UNKNOWN {c['unknown']}   INFO {c['info']}"),
        _row(f"STATUS  {status}"),
        _row(
            "Nothing was run. No paths or values shown."
            if not review
            else f"{review} to review before takeoff."
        ),
        border,
        "  Scanned with https://github.com/innovisora-ai/devflight",
    ]
    return "\n".join(lines)
