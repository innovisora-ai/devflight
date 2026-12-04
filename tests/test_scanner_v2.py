import json

import pytest

from devflight.cli import main
from devflight.models import Tool
from devflight.scanner import scan


def test_default_checks_never_execute_tool_probes(tmp_path, monkeypatch):
    (tmp_path / "pyproject.toml").write_text('[project]\nrequires-python=">=3.12"')
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: pytest.fail("tool executed"))
    report = scan(tmp_path, probe_fn=lambda _: pytest.fail("probe called"))
    assert report.probe_policy == "static"
    assert all(t.version is None for t in report.tools)
    assert any(f.status == "unknown" for f in report.findings)


def test_static_conflicting_declarations_fail_even_without_a_runtime(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nrequires-python=">=3.13"')
    (tmp_path / ".python-version").write_text("3.12")
    report = scan(tmp_path)
    assert next(f for f in report.findings if f.id == "consistency.python").status == "fail"
    assert report.exit_code() == 1


def test_partial_pin_is_not_wrongly_treated_as_patch_zero(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nrequires-python=">=3.12.5"')
    (tmp_path / ".python-version").write_text("3.12")
    report = scan(tmp_path)
    assert next(f for f in report.findings if f.id == "consistency.python").status == "pass"


def test_stale_yarn_lock_does_not_require_yarn_for_a_declared_pnpm_project(tmp_path, installed):
    (tmp_path / "package.json").write_text(
        json.dumps({"packageManager": "pnpm@9.15.0", "engines": {"node": ">=22"}})
    )
    (tmp_path / "pnpm-lock.yaml").touch()
    (tmp_path / "yarn.lock").touch()

    def tools(name):
        return Tool(name, "missing") if name == "yarn" else installed(name)

    report = scan(tmp_path, probe_tools=True, probe_fn=tools)
    assert "yarn" not in {t.name for t in report.tools}
    assert report.exit_code() == 0
    assert any(f.id == "lockfiles.multiple" and f.status == "warn" for f in report.findings)


@pytest.mark.parametrize("policy,status", [("error", "fail"), ("warn", "warn")])
def test_contributor_runtime_requirements_are_evaluated(tmp_path, installed, policy, status):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {"devEngines": {"runtime": {"name": "node", "version": ">=24", "onFail": policy}}}
        )
    )
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    finding = next(f for f in report.findings if f.id.endswith("package.json#devEngines.runtime"))
    assert finding.status == status
    assert not any(f.id == "pin.node" for f in report.findings)


def test_ignored_developer_requirement_does_not_execute_its_tool(tmp_path, installed):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "engines": {"node": ">=22"},
                "devEngines": {"packageManager": {"name": "yarn", "onFail": "ignore"}},
            }
        )
    )
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    assert "yarn" not in {t.name for t in report.tools}
    assert any(f.status == "info" and f.id.endswith(".ignored") for f in report.findings)


def test_project_tool_trust_requires_probe_optin():
    with pytest.raises(SystemExit) as exc:
        main(["check", "--trust-project-tools"])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "first,second,status",
    [("20", "22", "fail"), ("22", "22.14", "pass"), ("lts/*", "22", "unknown")],
)
def test_node_pin_files_are_compared_without_an_installed_runtime(tmp_path, first, second, status):
    (tmp_path / ".nvmrc").write_text(first)
    (tmp_path / ".node-version").write_text(second)
    report = scan(tmp_path)
    assert next(f for f in report.findings if f.id == "consistency.node-pins").status == status
