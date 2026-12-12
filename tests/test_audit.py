import json
import os

import pytest

from devflight.audit import audit
from devflight.cli import main
from devflight.render import render
from devflight.sarif import render_sarif


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_static_audit_flags_configured_full_access_without_executing(tmp_path, monkeypatch):
    write(
        tmp_path, ".codex/config.toml", 'sandbox_mode="danger-full-access"\napproval_policy="never"'
    )
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: pytest.fail("child process started"))
    report = audit(tmp_path)
    assert any(f.status == "fail" and f.file == ".codex/config.toml" for f in report.findings)
    assert report.exit_code() == 1
    assert report.probe_policy == "static"


def test_never_policy_does_not_mean_sandbox_disabled(tmp_path):
    write(tmp_path, ".codex/config.toml", 'sandbox_mode="workspace-write"\napproval_policy="never"')
    assert not any(f.status in {"fail", "warn", "unknown"} for f in audit(tmp_path).findings)


def test_mcp_and_hooks_are_reported_without_commands_or_credentials(tmp_path):
    secret = "SYNTHETIC_PRIVATE_CANARY"
    write(
        tmp_path,
        ".mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    secret: {"command": secret, "args": [secret], "env": {"TOKEN": secret}}
                }
            }
        ),
    )
    write(tmp_path, ".claude/settings.json", json.dumps({"hooks": {secret: [secret]}}))
    report = audit(tmp_path)
    assert sum(f.status == "warn" for f in report.findings) >= 2
    assert secret not in json.dumps(report.to_dict())


@pytest.mark.parametrize(
    ("name", "key"),
    [
        (".cursor/mcp.json", "mcpServers"),
        (".roo/mcp.json", "mcpServers"),
        (".vscode/mcp.json", "servers"),
        (".vscode/mcp.json", "mcpServers"),
        (".gemini/settings.json", "mcpServers"),
        (".kiro/settings/mcp.json", "mcpServers"),
    ],
)
def test_other_agent_clients_mcp_configs_are_reviewed_without_values(tmp_path, name, key):
    server, command, value = ("SYNTHETIC_SERVER", "SYNTHETIC_COMMAND", "SYNTHETIC_ENV_VALUE")
    write(
        tmp_path,
        name,
        json.dumps({key: {server: {"command": command, "env": {"TOKEN": value}}}}),
    )
    report = audit(tmp_path)
    mcp = [f for f in report.findings if f.id.startswith("security.mcp.") and f.file == name]
    assert len(mcp) == 1 and mcp[0].status == "warn"
    assert "1 specify local commands" in mcp[0].evidence
    for format in ("text", "markdown", "json", "sarif"):
        output = render(report, format=format)
        assert all(canary not in output for canary in (server, command, value))


@pytest.mark.parametrize("key", ["autoApprove", "alwaysAllow"])
def test_preapproved_mcp_tools_warn_with_counts_only(tmp_path, key):
    secret = "SYNTHETIC_PRIVATE_CANARY"
    servers = {
        secret + "1": {"command": secret, key: [secret + "_tool"]},
        secret + "2": {"url": "https://" + secret + ".invalid", key: ["*"]},
        secret + "3": {"command": secret, key: []},
    }
    write(tmp_path, ".kiro/settings/mcp.json", json.dumps({"mcpServers": servers}))
    report = audit(tmp_path)
    found = [f for f in report.findings if f.id.startswith("security.mcp-preapproved.")]
    assert len(found) == 1 and found[0].status == "warn"
    assert found[0].evidence.startswith("2 server entries pre-approve tools")
    assert report.exit_code() == 0
    assert report.exit_code("warn") == 1
    dumped = json.dumps(report.to_dict()) + render_sarif(report)
    assert secret not in dumped


def test_mcp_without_preapproval_has_no_preapproval_warning(tmp_path):
    write(tmp_path, ".mcp.json", json.dumps({"mcpServers": {"a": {"command": "x"}}}))
    report = audit(tmp_path)
    assert not [f for f in report.findings if "mcp-preapproved" in f.id]


def test_agent_instruction_files_are_listed_by_path_only(tmp_path):
    secret = "SYNTHETIC_PRIVATE_CANARY"
    write(tmp_path, "AGENTS.md", secret)
    write(tmp_path, ".cursor/rules/style.mdc", secret)
    write(tmp_path, ".github/copilot-instructions.md", secret)
    report = audit(tmp_path)
    found = [f for f in report.findings if f.id == "security.agent-instructions"]
    assert len(found) == 1 and found[0].status == "info"
    for name in ("AGENTS.md", ".cursor/rules", ".github/copilot-instructions.md"):
        assert name in found[0].evidence
    assert "CLAUDE.md" not in found[0].evidence
    assert secret not in json.dumps(report.to_dict()) + render_sarif(report)
    assert report.exit_code("warn") == 0


def test_no_agent_instruction_finding_without_files(tmp_path):
    report = audit(tmp_path)
    assert not [f for f in report.findings if f.id == "security.agent-instructions"]


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unavailable")
def test_agent_instruction_symlink_is_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "target.md").write_text("SYNTHETIC_PRIVATE_CANARY")
    project = tmp_path / "project"
    project.mkdir()
    try:
        os.symlink(outside / "target.md", project / "CLAUDE.md")
    except OSError:
        pytest.skip("symlink creation not permitted")
    report = audit(project)
    found = [f for f in report.findings if f.id == "security.agent-instructions"]
    assert len(found) == 1 and "CLAUDE.md" in found[0].evidence
    assert "SYNTHETIC_PRIVATE_CANARY" not in json.dumps(report.to_dict())


def test_install_and_build_hooks_are_static_review_signals(tmp_path):
    write(tmp_path, "package.json", '{"scripts":{"postinstall":"private-command"}}')
    write(tmp_path, "pyproject.toml", '[build-system]\nbackend-path=["private-path"]')
    report = audit(tmp_path)
    assert {f.id.split(".")[1] for f in report.findings} >= {"npm", "python"}
    assert "private-command" not in json.dumps(report.to_dict())
    assert "private-path" not in json.dumps(report.to_dict())


@pytest.mark.parametrize(
    "contents", ["[]", "{broken", '{"sandbox":null}', '{"sandbox":{"enabled":false},"sandbox":{}}']
)
def test_ambiguous_or_invalid_controls_are_incomplete(tmp_path, contents):
    write(tmp_path, ".claude/settings.json", contents)
    assert audit(tmp_path).exit_code() == 2


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode-bit interpretation")
def test_dotenv_permissions_use_metadata_without_contents(tmp_path):
    secret = tmp_path / ".env.production-private"
    secret.write_text("THIS_CONTENT_MUST_NOT_BE_READ")
    secret.chmod(0o644)
    report = audit(tmp_path)
    assert any(f.id == "security.dotenv-mode" for f in report.findings)
    encoded = json.dumps(report.to_dict())
    assert "production-private" not in encoded
    assert "THIS_CONTENT" not in encoded


def test_sarif_has_stable_rules_and_safe_relative_locations(tmp_path):
    write(tmp_path, ".codex/config.toml", 'sandbox_mode="danger-full-access"')
    report = audit(tmp_path)
    data = json.loads(render_sarif(report))
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    result = next(r for r in run["results"] if r["level"] == "error")
    assert (
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == ".codex/config.toml"
    )
    assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
    assert str(tmp_path) not in render_sarif(report)


def test_static_audit_cli_is_useful_without_probes(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: pytest.fail("child process started"))
    assert main(["audit", "--path", str(tmp_path), "--format", "json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["scope"] == "local-security"
    assert result["tools"] == []


def test_audit_does_not_accept_an_execution_flag():
    with pytest.raises(SystemExit):
        main(["audit", "--probe-tools"])
