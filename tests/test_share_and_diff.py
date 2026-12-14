import json
from datetime import date

import pytest

from devflight.audit import audit
from devflight.cli import main
from devflight.diff import ReportError, compare, exit_code, load, render_diff
from devflight.render import render
from devflight.share import render_badge, render_boarding_pass

CANARY = "sk-canary-0123456789abcdef"


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def risky_repo(root):
    write(
        root,
        ".mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "x": {"command": "node", "args": ["-e", CANARY], "env": {"TOKEN": CANARY}}
                }
            }
        ),
    )


def test_badge_is_green_for_a_clean_repo(tmp_path):
    badge = json.loads(render_badge(audit(tmp_path)))
    assert badge == {
        "schemaVersion": 1,
        "label": "devflight",
        "message": "cleared for takeoff",
        "color": "brightgreen",
    }


def test_badge_counts_findings_without_values(tmp_path):
    risky_repo(tmp_path)
    text = render_badge(audit(tmp_path))
    badge = json.loads(text)
    assert badge["color"] == "red"
    assert badge["message"].endswith("to review")
    assert CANARY not in text


def test_boarding_pass_shape_and_no_leaks(tmp_path):
    risky_repo(tmp_path)
    card = render_boarding_pass(audit(tmp_path), today=date(2026, 12, 14))
    assert "DEVFLIGHT BOARDING PASS" in card
    assert "2026-12-14" in card
    assert "HOLDING SHORT" in card
    assert CANARY not in card
    assert str(tmp_path) not in card


def test_boarding_pass_clean_repo(tmp_path):
    card = render_boarding_pass(audit(tmp_path), today=date(2026, 12, 14))
    assert "CLEARED FOR TAKEOFF" in card
    assert "Nothing was run" in card


@pytest.mark.parametrize("fmt", ["badge", "boarding-pass"])
def test_cli_share_formats(tmp_path, capsys, fmt):
    risky_repo(tmp_path)
    main(["audit", "--path", str(tmp_path), "--format", fmt])
    out = capsys.readouterr().out
    assert out.strip()
    assert CANARY not in out


def report_file(root, name, repo):
    path = root / name
    path.write_text(render(audit(repo), format="json"), encoding="utf-8")
    return path


def test_diff_reports_new_and_resolved(tmp_path):
    base_repo = tmp_path / "base"
    head_repo = tmp_path / "head"
    base_repo.mkdir()
    head_repo.mkdir()
    risky_repo(head_repo)
    base = report_file(tmp_path, "base.json", base_repo)
    head = report_file(tmp_path, "head.json", head_repo)

    changes = compare(load(base), load(head))
    assert any(c.kind == "new" and c.item.status == "fail" for c in changes)
    assert exit_code(changes) == 1
    text = render_diff(changes)
    assert "[NEW FAIL]" in text
    assert CANARY not in text

    back = compare(load(head), load(base))
    assert back and all(c.kind in {"resolved", "better", "changed"} for c in back)
    assert exit_code(back, "warn") == 0
    assert "[RESOLVED FAIL]" in render_diff(back, "markdown")


def test_diff_same_report_is_quiet(tmp_path, capsys):
    risky_repo(tmp_path)
    report = report_file(tmp_path, "r.json", tmp_path)
    assert main(["diff", "--base", str(report), "--head", str(report)]) == 0
    assert "No change" in capsys.readouterr().out


def test_diff_fail_on_warn(tmp_path):
    base = {"findings": []}
    head = {
        "findings": [
            {"id": "security.x", "status": "warn", "title": "T", "evidence": "E", "file": None}
        ]
    }
    (tmp_path / "b.json").write_text(json.dumps(base))
    (tmp_path / "h.json").write_text(json.dumps(head))
    changes = compare(load(tmp_path / "b.json"), load(tmp_path / "h.json"))
    assert exit_code(changes) == 0
    assert exit_code(changes, "warn") == 1


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        '{"findings": {}}',
        '{"findings": [{"id": 1, "status": "warn", "title": "t", "evidence": "e"}]}',
        '{"findings": [{"id": "a", "status": "boom", "title": "t", "evidence": "e"}]}',
    ],
)
def test_diff_rejects_bad_reports(tmp_path, capsys, content):
    bad = tmp_path / "bad.json"
    bad.write_text(content)
    with pytest.raises(ReportError):
        load(bad)
    assert main(["diff", "--base", str(bad), "--head", str(bad)]) == 2
    assert content not in capsys.readouterr().err


def test_diff_escapes_hostile_titles(tmp_path):
    head = {
        "findings": [
            {
                "id": "security.x",
                "status": "fail",
                "title": "[click](https://evil.example) \x1b[31m",
                "evidence": "<img src=x>",
            }
        ]
    }
    (tmp_path / "b.json").write_text('{"findings": []}')
    (tmp_path / "h.json").write_text(json.dumps(head))
    changes = compare(load(tmp_path / "b.json"), load(tmp_path / "h.json"))
    markdown = render_diff(changes, "markdown")
    assert "](https://" not in markdown
    assert "<img" not in markdown
    assert "\x1b" not in render_diff(changes, "text")
