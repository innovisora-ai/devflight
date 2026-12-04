import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from devflight.advisor import AdvisorError, advise, validate_advice
from devflight.cli import main
from devflight.demo import demo_report
from devflight.models import Finding, Report
from devflight.render import render


def valid_advice():
    return {
        "summary": "Review the declared Python runtime.",
        "plans": [
            {
                "finding_ids": ["tool.pnpm"],
                "summary": "Install the declared manager",
                "preconditions": ["Confirm the team workflow"],
                "manual_steps": ["Select the manager"],
                "validation": ["Rerun the checks and project tests"],
                "rollback": [],
                "risk": "unknown",
            }
        ],
    }


def test_only_known_nonpass_findings_are_accepted():
    value = valid_advice()
    validate_advice(value, {"tool.pnpm"})
    value["plans"][0]["finding_ids"] = ["invented.check"]
    with pytest.raises(AdvisorError):
        validate_advice(value, {"tool.pnpm"})


@pytest.mark.parametrize(
    "field,value", [("risk", []), ("manual_steps", []), ("summary", "\x1b]52;clipboard")]
)
def test_invalid_advice_is_rejected(field, value):
    data = valid_advice()
    data["plans"][0][field] = value
    with pytest.raises(AdvisorError):
        validate_advice(data, {"tool.pnpm"})


def test_bedrock_request_is_minimal_pinned_and_temporary(monkeypatch):
    monkeypatch.setattr("devflight.advisor.shutil.which", lambda _: "/trusted/aws")
    paths = []

    def invoke(argv, **kwargs):
        uri = argv[argv.index("--cli-input-json") + 1]
        # AWS CLI file:// parameters use native paths, not URL decoding.
        path = Path(uri.removeprefix("file://"))
        paths.append(path)
        request = json.loads(path.read_text())
        assert "private-canary" not in json.dumps(request)
        assert request["outputConfig"]["effort"] == "low"
        assert "--no-cli-pager" in argv
        assert "https://bedrock-runtime.us-east-1.amazonaws.com" in argv
        assert kwargs["timeout"] == 180
        return SimpleNamespace(
            returncode=0,
            stderr="",
            stdout=json.dumps(
                {
                    "output": {"message": {"content": [{"text": json.dumps(valid_advice())}]}},
                    "stopReason": "end_turn",
                    "usage": {"inputTokens": 100, "outputTokens": 200},
                }
            ),
        )

    report = demo_report()
    report.findings[0].evidence = "private-canary"
    result = advise(report, invoke=invoke)
    assert result["execution"] == "not_supported"
    assert result["usage"]["outputTokens"] == 200
    assert len(result["input_sha256"]) == 64
    assert not paths[0].exists()


def test_truncated_answer_is_not_used_or_retried(monkeypatch):
    monkeypatch.setattr("devflight.advisor.shutil.which", lambda _: "/trusted/aws")
    calls = []

    def invoke(*args, **kwargs):
        calls.append(1)
        return SimpleNamespace(returncode=0, stdout='{"stopReason":"max_tokens"}', stderr="")

    with pytest.raises(AdvisorError, match="stopped before completing"):
        advise(demo_report(), invoke=invoke)
    assert len(calls) == 1


def test_cloud_error_does_not_leak_raw_diagnostics(monkeypatch):
    monkeypatch.setattr("devflight.advisor.shutil.which", lambda _: "/trusted/aws")
    result = SimpleNamespace(
        returncode=1, stdout="", stderr="(AccessDeniedException) private-canary"
    )
    with pytest.raises(AdvisorError) as exc:
        advise(demo_report(), invoke=lambda *a, **k: result)
    assert "AccessDeniedException" in str(exc.value)
    assert "private-canary" not in str(exc.value)


def test_cloud_timeout_is_reported(monkeypatch):
    monkeypatch.setattr("devflight.advisor.shutil.which", lambda _: "/trusted/aws")

    def fail(*a, **k):
        raise subprocess.TimeoutExpired("aws", 180)

    with pytest.raises(AdvisorError, match="timed out"):
        advise(demo_report(), invoke=fail)


def test_demo_is_host_independent_and_successful(monkeypatch, capsys):
    monkeypatch.setattr("devflight.cli.scan", lambda *a, **k: pytest.fail("host inspected"))
    monkeypatch.setattr("devflight.cli.advise", lambda *a, **k: pytest.fail("AWS invoked"))
    assert main(["demo", "--offline", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["scope"] == "fictional-demo"


def test_ai_consent_precedes_scan(monkeypatch):
    monkeypatch.setattr("devflight.cli.scan", lambda *a, **k: pytest.fail("host inspected"))
    with pytest.raises(SystemExit) as exc:
        main(["plan", "--ai"])
    assert exc.value.code == 2


def test_ai_failure_keeps_failed_deterministic_verdict(monkeypatch, capsys):
    monkeypatch.setattr("devflight.cli.scan", lambda *a, **k: demo_report())

    def fail(*a, **k):
        raise AdvisorError("offline")

    monkeypatch.setattr("devflight.cli.advise", fail)
    assert main(["plan", "--ai", "--send-report", "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ai_error"] == "offline"
    assert any(f["status"] == "fail" for f in data["findings"])


def test_renderer_neutralizes_terminal_and_markdown_injection():
    report = Report(
        "Linux",
        "x86_64",
        [
            Finding(
                "parse.x",
                "unknown",
                "unsafe",
                "\x1b[31m<script>alert(1)</script> [click](https://example.com)\u202e",
            )
        ],
    )
    assert "\x1b" not in render(report)
    md = render(report, format="markdown")
    assert "<script>" not in md
    assert "[click](" not in md
    assert "\u202e" not in md
