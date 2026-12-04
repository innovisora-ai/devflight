import json

import pytest

from devflight.devengines import inspect_devengines


def test_absent_and_empty_fields_add_no_requirements():
    assert inspect_devengines({}) == ([], [])
    assert inspect_devengines({"devEngines": {}}) == ([], [])


def test_object_form_defaults_to_error_and_preserves_bounded_version_range():
    requirements, findings = inspect_devengines(
        {
            "devEngines": {
                "runtime": {"name": "node", "version": " >=24 <25 "},
                "packageManager": {"name": "npm", "version": "^11", "onFail": "warn"},
            }
        }
    )
    assert findings == []
    assert requirements == [
        {
            "tool": "node",
            "version": ">=24 <25",
            "source": "package.json#devEngines.runtime",
            "on_fail": "error",
        },
        {
            "tool": "npm",
            "version": "^11",
            "source": "package.json#devEngines.packageManager",
            "on_fail": "warn",
        },
    ]


@pytest.mark.parametrize("manager", ["npm", "pnpm", "yarn", "bun"])
def test_known_package_manager_ids_are_normalized(manager):
    requirements, findings = inspect_devengines(
        {"devEngines": {"packageManager": {"name": manager}}}
    )
    assert requirements == [
        {
            "tool": manager,
            "version": None,
            "source": "package.json#devEngines.packageManager",
            "on_fail": "error",
        }
    ]
    assert findings == []


def test_ignored_requirement_is_visible_but_does_not_require_a_tool():
    requirements, findings = inspect_devengines(
        {"devEngines": {"runtime": {"name": "node", "version": ">=24", "onFail": "ignore"}}}
    )
    assert requirements == []
    assert len(findings) == 1
    assert findings[0].status == "info"
    assert findings[0].id == "devengines.runtime.ignored"
    assert "No tooling check was added" in findings[0].evidence


@pytest.mark.parametrize("value", [None, [], [{"runtime": {"name": "node"}}], "node", 1, False])
def test_invalid_top_level_shape_is_unknown(value):
    requirements, findings = inspect_devengines({"devEngines": value})
    assert requirements == []
    assert findings and all(f.status == "unknown" for f in findings)


@pytest.mark.parametrize(
    "entry",
    [
        [{"name": "node", "version": ">=24"}],
        [],
        None,
        "node",
        {},
        {"name": "bun"},
        {"name": ["node"]},
        {"name": "node", "version": None},
        {"name": "node", "version": []},
        {"name": "node", "version": "lts/*"},
        {"name": "node", "version": ">22.0.0-alpha <22.0.0"},
        {"name": "node", "version": ""},
        {"name": "node", "version": ">=" + "3" * 300},
        {"name": "node", "onFail": None},
        {"name": "node", "onFail": "ERROR"},
        {"name": "node", "onFail": ["ignore"]},
        {"name": "node", "onFail": "ignore", "other": "unsupported"},
    ],
)
def test_unsupported_runtime_declarations_cannot_be_reported_as_checked(entry):
    requirements, findings = inspect_devengines({"devEngines": {"runtime": entry}})
    assert requirements == []
    assert findings and all(f.status == "unknown" for f in findings)


@pytest.mark.parametrize("field", ["os", "cpu", "libc"])
def test_platform_declarations_report_explicit_unknown_coverage(field):
    requirements, findings = inspect_devengines(
        {"devEngines": {field: {"name": "linux", "onFail": "error"}}}
    )
    assert requirements == []
    assert [(f.id, f.status) for f in findings] == [("devengines." + field, "unknown")]


def test_unrecognized_names_and_values_do_not_leak_into_findings():
    canary = "PRIVATE_CANARY_NEVER_SHOW\x1b[31m"
    requirements, findings = inspect_devengines(
        {
            "devEngines": {
                canary: canary,
                "runtime": {"name": canary},
                "packageManager": {"name": "npm", "version": canary},
                "os": [{"name": canary}],
            }
        }
    )
    assert requirements == []
    serialized = json.dumps([f.__dict__ for f in findings])
    assert canary not in serialized
    assert "PRIVATE_CANARY" not in serialized
    assert len(findings) == 4


def test_normalization_cannot_launch_processes(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("devEngines inspection attempted to launch a process")

    monkeypatch.setattr("subprocess.Popen", forbidden)
    requirements, findings = inspect_devengines(
        {"devEngines": {"runtime": {"name": "node", "version": ">=24", "onFail": "error"}}}
    )
    assert requirements[0]["version"] == ">=24"
    assert findings == []
