"""Compare two `devflight audit --format json` reports, for example a PR's base and head.

Reads the two report files only. Nothing in either checkout is opened or run.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from devflight.render import clean, inert_markdown

MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_FINDINGS = 10_000
RANK = {"pass": 0, "info": 1, "unknown": 2, "warn": 3, "fail": 4}
IGNORED = {"security.coverage"}


class ReportError(ValueError):
    pass


@dataclass(frozen=True)
class Item:
    id: str
    status: str
    title: str
    evidence: str
    file: str | None


@dataclass(frozen=True)
class Change:
    kind: str  # new, worse, resolved, better, changed
    item: Item
    before: str | None = None


def load(path: Path) -> dict[str, Item]:
    try:
        if path.stat().st_size > MAX_REPORT_BYTES:
            raise ReportError("report is too large")
        data = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        raise ReportError("report could not be read as JSON") from None
    findings = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ReportError("report has no findings list")
    items: dict[str, Item] = {}
    for raw in findings:
        if not isinstance(raw, dict):
            raise ReportError("finding is not an object")
        fields = [raw.get(key) for key in ("id", "status", "title", "evidence")]
        if not all(isinstance(value, str) for value in fields) or fields[1] not in RANK:
            raise ReportError("finding has unsupported fields")
        file = raw.get("file")
        if file is not None and not isinstance(file, str):
            raise ReportError("finding has unsupported fields")
        item = Item(*fields, file)
        if item.id not in IGNORED:
            items[item.id] = item
    return items


def compare(base: dict[str, Item], head: dict[str, Item]) -> list[Change]:
    changes: list[Change] = []
    for key, item in head.items():
        old = base.get(key)
        if old is None:
            if item.status != "pass":
                changes.append(Change("new", item))
        elif RANK[item.status] > RANK[old.status]:
            changes.append(Change("worse", item, old.status))
        elif RANK[item.status] < RANK[old.status]:
            changes.append(Change("better", item, old.status))
        elif item.evidence != old.evidence and item.status != "pass":
            changes.append(Change("changed", item, old.status))
    for key, old in base.items():
        if key not in head and old.status != "pass":
            changes.append(Change("resolved", old))
    order = {"new": 0, "worse": 1, "changed": 2, "better": 3, "resolved": 4}
    return sorted(changes, key=lambda c: (order[c.kind], -RANK[c.item.status], c.item.id))


def exit_code(changes: list[Change], fail_on: str = "fail") -> int:
    threshold = RANK["warn"] if fail_on == "warn" else RANK["fail"]
    return int(
        any(c.kind in {"new", "worse"} and RANK[c.item.status] >= threshold for c in changes)
    )


LABELS = {
    "new": "NEW",
    "worse": "WORSE",
    "changed": "CHANGED",
    "better": "BETTER",
    "resolved": "RESOLVED",
}


def render_diff(changes: list[Change], format: str = "text") -> str:
    if format == "json":
        return json.dumps(
            [
                {
                    "change": c.kind,
                    "id": c.item.id,
                    "status": c.item.status,
                    "before": c.before,
                    "title": c.item.title,
                    "evidence": c.item.evidence,
                    "file": c.item.file,
                }
                for c in changes
            ],
            indent=2,
            ensure_ascii=True,
        )
    md = format == "markdown"
    esc = inert_markdown if md else clean
    added = sum(c.kind in {"new", "worse"} for c in changes)
    removed = sum(c.kind in {"resolved", "better"} for c in changes)
    changed = sum(c.kind == "changed" for c in changes)
    lines = [
        "# Devflight diff" if md else "DEVFLIGHT DIFF | base report -> head report",
        f"{added} new or worse | {changed} changed | {removed} resolved or better",
        "",
    ]
    if not changes:
        lines.append("No change in what an agent can run.")
    for change in changes:
        item = change.item
        label = LABELS[change.kind]
        status = item.status.upper()
        if change.before and change.kind != "changed":
            status = f"{change.before.upper()} -> {status}"
        where = f" ({esc(item.file)})" if item.file else ""
        prefix = "- " if md else ""
        lines.append(f"{prefix}[{label} {status}] {esc(item.title)}{where}")
        if change.kind != "resolved":
            lines.append(f"  Evidence: {esc(item.evidence)}")
    lines += [
        "",
        "Compared two saved reports. Nothing from either checkout was opened or run.",
    ]
    return "\n".join(lines)
