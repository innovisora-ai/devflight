import json
import re
from datetime import date
from pathlib import Path

from devflight import cli
from devflight.audit import audit
from devflight.render import render
from devflight.rules import RULES
from devflight.tower import CALLS, tower

AUDIT_SOURCE = Path(cli.__file__).with_name("audit.py").read_text(encoding="utf-8")


def emitted_rules():
    return set(re.findall(r'add\(\s*"([a-z0-9.\-]+)"', AUDIT_SOURCE))


def test_catalog_covers_every_audit_rule():
    catalog = set()
    for rule in RULES:
        catalog.update(part.strip() for part in rule.id.split(","))
    missing = {
        rule for rule in emitted_rules() if rule not in catalog and not rule.startswith("invalid.")
    }
    assert emitted_rules(), "audit.py rule ids were not found"
    assert not missing
    assert "invalid.*" in catalog


def test_catalog_has_no_stale_entries():
    emitted = emitted_rules()
    for rule in RULES:
        for part in (p.strip() for p in rule.id.split(",")):
            if part != "invalid.*":
                assert part in emitted, part


def test_rules_formats(capsys):
    assert cli.main(["rules"]) == 0
    text = capsys.readouterr().out
    assert f"{len(RULES)} audit checks" in text
    assert "CVE-2026-21852" in text
    assert cli.main(["rules", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {item["id"] for item in data} == {rule.id for rule in RULES}
    assert cli.main(["rules", "--format", "markdown"]) == 0
    assert capsys.readouterr().out.startswith("# Devflight audit checks")


def test_tower_is_hidden_and_inspects_nothing(capsys, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert "tower" not in cli.parser().format_help()
    assert cli.main(["tower"]) == 0
    out = capsys.readouterr().out
    assert "DEVFLIGHT TOWER" in out
    assert any(call in out for call in CALLS)
    assert list(tmp_path.iterdir()) == []


def test_tower_call_changes_by_day():
    calls = {tower(date(2026, 12, day)).splitlines()[-2] for day in range(1, 8)}
    assert len(calls) == len(CALLS)


def test_closing_line_text_only(tmp_path):
    clean = audit(tmp_path)
    assert "Cleared for takeoff" in render(clean)
    (tmp_path / ".mcp.json").write_text('{"mcpServers": {"a": {"command": "node"}}}')
    busy = audit(tmp_path)
    assert "Holding short: 1 finding to review before takeoff." in render(busy)
    for fmt in ("json", "sarif", "markdown"):
        output = render(busy, format=fmt)
        assert "Holding short" not in output
        assert "takeoff" not in output
