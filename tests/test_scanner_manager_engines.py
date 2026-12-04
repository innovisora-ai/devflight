import json

import pytest

from devflight.advisor import ai_payload, known_id
from devflight.models import Tool
from devflight.scanner import LOCKFILES, scan


def write_package(root, **values):
    (root / "package.json").write_text(json.dumps({"engines": {"node": ">=22"}, **values}))


def installed(name):
    return Tool(name, "installed", "22.14.0" if name == "node" else "1.0.0")


@pytest.mark.parametrize("manager", ["npm", "pnpm", "yarn", "bun"])
@pytest.mark.parametrize("selection", ["packageManager", "lockfile", "devEngines"])
def test_selected_manager_engine_mismatch_is_checked(tmp_path, manager, selection):
    package = {"engines": {"node": ">=22", manager: ">= 2"}}
    if selection == "packageManager":
        package["packageManager"] = manager + "@1.0.0"
    elif selection == "lockfile":
        (tmp_path / LOCKFILES[manager][0]).touch()
    else:
        package["devEngines"] = {"packageManager": {"name": manager}}
    write_package(tmp_path, **package)
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    finding = next(
        f for f in report.findings if f.id == "requirement.package.json#engines." + manager
    )
    assert finding.status == "fail"
    assert manager in {tool.name for tool in report.tools}
    assert report.exit_code() == 1


def test_incidental_engine_fields_do_not_require_unused_managers(tmp_path):
    write_package(
        tmp_path,
        engines={"node": ">=22", "npm": ">=99", "pnpm": ">=99", "yarn": ">=99", "bun": ">=99"},
    )
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    assert {tool.name for tool in report.tools} == {"git", "node"}
    assert not any(
        f.id.startswith("requirement.package.json#engines.")
        and f.id != "requirement.package.json#engines.node"
        for f in report.findings
    )
    assert report.exit_code() == 0


def test_stale_lockfile_does_not_select_an_incidental_manager_engine(tmp_path):
    write_package(
        tmp_path,
        packageManager="pnpm@1.0.0",
        engines={"node": ">=22", "pnpm": ">=1", "npm": ">=99"},
    )
    (tmp_path / "package-lock.json").touch()
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    assert {tool.name for tool in report.tools} == {"git", "node", "pnpm"}
    assert not any(f.id == "requirement.package.json#engines.npm" for f in report.findings)
    assert next(f for f in report.findings if f.id == "lockfiles.manager").status == "warn"


def test_devengines_selection_overrides_incidental_lockfile_engine(tmp_path):
    write_package(
        tmp_path,
        engines={"node": ">=22", "pnpm": ">=1", "npm": ">=99"},
        devEngines={"packageManager": {"name": "pnpm"}},
    )
    (tmp_path / "package-lock.json").touch()
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    assert {tool.name for tool in report.tools} == {"git", "node", "pnpm"}
    assert not any(f.id == "requirement.package.json#engines.npm" for f in report.findings)


def test_ambiguous_lockfiles_do_not_select_manager_engines(tmp_path):
    write_package(tmp_path, engines={"node": ">=22", "npm": ">=99", "pnpm": ">=99"})
    (tmp_path / "package-lock.json").touch()
    (tmp_path / "pnpm-lock.yaml").touch()
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    assert {tool.name for tool in report.tools} == {"git", "node"}
    assert next(f for f in report.findings if f.id == "lockfiles.multiple").status == "warn"


@pytest.mark.parametrize(
    "requirement,status", [(">=2", "fail"), (">= 1 < 2", "pass"), ("lts/*", "unknown")]
)
def test_manager_pin_engine_consistency_is_independent_of_installed_tool(
    tmp_path, monkeypatch, requirement, status
):
    write_package(
        tmp_path, packageManager="pnpm@1.0.0", engines={"node": ">=22", "pnpm": requirement}
    )

    def forbidden(*args, **kwargs):
        pytest.fail("A static declaration comparison tried to execute a process")

    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr(
        "devflight.scanner.inspect_tool", lambda name, **kwargs: Tool(name, "missing")
    )
    report = scan(tmp_path)
    finding = next(f for f in report.findings if f.id == "consistency.engines.packageManager")
    assert finding.status == status
    assert "independently" in finding.evidence


def test_selected_manager_engine_ids_are_finite_and_raw_values_stay_local(tmp_path):
    secret = "PRIVATE_ENGINE_CANARY"
    write_package(tmp_path, packageManager="pnpm@1.0.0", engines={"pnpm": secret, secret: secret})
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    finding = next(f for f in report.findings if f.id == "requirement.package.json#engines.pnpm")
    assert finding.status == "unknown"
    assert secret not in finding.evidence
    payload = json.dumps(ai_payload(report))
    assert secret not in payload
    assert "requirement.package.json#engines.pnpm" in payload
    assert "consistency.engines.packageManager" in payload
    assert not known_id("requirement.package.json#engines." + secret)
    for manager in LOCKFILES:
        assert known_id("requirement.package.json#engines." + manager)
