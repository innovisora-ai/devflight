import json

import pytest

from devflight.models import Tool
from devflight.scanner import scan


@pytest.mark.parametrize("policy,status", [("error", "fail"), ("warn", "warn")])
def test_manager_version_conflict_is_found_without_executing_a_tool(tmp_path, policy, status):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "engines": {"node": ">=22"},
                "packageManager": "npm@10.0.0",
                "devEngines": {
                    "packageManager": {"name": "npm", "version": ">=11", "onFail": policy}
                },
            }
        )
    )
    report = scan(tmp_path)
    finding = next(f for f in report.findings if f.id == "consistency.devengines.packageManager")
    assert finding.status == status
    assert "independently" in finding.evidence


@pytest.mark.parametrize(
    "pin_name,suffix", [(".nvmrc", "nvmrc"), (".node-version", "node-version")]
)
@pytest.mark.parametrize("policy,status", [("error", "fail"), ("warn", "warn")])
def test_node_pin_devengines_conflict_is_independent(tmp_path, pin_name, suffix, policy, status):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {"devEngines": {"runtime": {"name": "node", "version": ">=24", "onFail": policy}}}
        )
    )
    (tmp_path / pin_name).write_text("22")
    report = scan(tmp_path)
    finding = next(f for f in report.findings if f.id == "consistency.devengines.runtime." + suffix)
    assert finding.status == status


def test_partial_node_pin_does_not_invent_a_patch_zero_conflict(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"devEngines": {"runtime": {"name": "node", "version": ">=22.14.5 <23"}}})
    )
    (tmp_path / ".node-version").write_text("22.14")
    report = scan(tmp_path)
    finding = next(
        f for f in report.findings if f.id == "consistency.devengines.runtime.node-version"
    )
    assert finding.status == "pass"


def test_manager_name_disagreement_honors_contributor_warning_policy(tmp_path, installed):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "engines": {"node": ">=22"},
                "packageManager": "pnpm@9.15.0",
                "devEngines": {"packageManager": {"name": "npm", "onFail": "warn"}},
            }
        )
    )
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    assert next(f for f in report.findings if f.id == "consistency.manager").status == "warn"
    assert report.exit_code() == 0


def test_missing_optional_versioned_manager_is_a_known_warning(tmp_path, installed):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "engines": {"node": ">=22"},
                "devEngines": {
                    "packageManager": {"name": "yarn", "version": ">=4", "onFail": "warn"}
                },
            }
        )
    )

    def missing_yarn(name):
        return Tool(name, "missing") if name == "yarn" else installed(name)

    report = scan(tmp_path, probe_tools=True, probe_fn=missing_yarn)
    tool_finding = next(f for f in report.findings if f.id == "tool.yarn")
    assert tool_finding.status == "warn"
    assert "No executable" in tool_finding.evidence
    assert (
        next(
            f
            for f in report.findings
            if f.id == "requirement.package.json#devEngines.packageManager"
        ).status
        == "warn"
    )
    assert report.exit_code() == 0


def test_existing_but_unprobed_optional_manager_stays_unknown(tmp_path, installed):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "engines": {"node": ">=22"},
                "devEngines": {
                    "packageManager": {"name": "yarn", "version": ">=4", "onFail": "warn"}
                },
            }
        )
    )

    def unknown_yarn(name):
        return Tool(name, "unknown", reason="not probed") if name == "yarn" else installed(name)

    report = scan(tmp_path, probe_tools=True, probe_fn=unknown_yarn)
    assert (
        next(
            f
            for f in report.findings
            if f.id == "requirement.package.json#devEngines.packageManager"
        ).status
        == "unknown"
    )
    assert report.exit_code() == 2
