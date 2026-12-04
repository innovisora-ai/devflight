import os
import sys
from pathlib import Path

import pytest
from semantic_version import NpmSpec, Version

from devflight.probes import capture, inspect_tool, parse_version, probe, probe_environment


def test_large_output_is_bounded_and_rejected():
    status, output = capture([sys.executable, "-c", "print('x' * 200000)"], limit=1024)
    assert status == "unknown"
    assert output == ""


def test_timeout_is_incomplete():
    status, output = capture([sys.executable, "-c", "import time;time.sleep(10)"], timeout=0.05)
    assert (status, output) == ("unknown", "")


def test_failure_output_is_not_reported():
    status, output = capture([sys.executable, "-c", "print('private');raise SystemExit(1)"])
    assert (status, output) == ("unknown", "")


def test_node_v_prefix_is_recognized(monkeypatch, tmp_path):
    monkeypatch.setattr(
        "devflight.probes.shutil.which", lambda _: str(tmp_path / "trusted" / "node")
    )
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: ("installed", "v22.14.0\n"))
    assert probe("node", project_root=tmp_path / "project").version == "22.14.0"


def test_overrides_are_removed_and_probe_does_not_run_in_project(monkeypatch, tmp_path):
    monkeypatch.setenv("NODE_OPTIONS", "private-canary")
    monkeypatch.setenv("PYTHONPATH", "private-canary")
    status, output = capture(
        [
            sys.executable,
            "-I",
            "-c",
            "import os;print(os.environ.get('NODE_OPTIONS'));"
            "print(os.environ.get('PYTHONPATH'));print(os.getcwd())",
        ]
    )
    assert status == "installed"
    assert output.startswith("None\nNone\n")
    assert str(tmp_path) not in output


def test_prerelease_is_not_misreported_as_stable(monkeypatch, tmp_path):
    monkeypatch.setattr(
        "devflight.probes.shutil.which", lambda _: str(tmp_path / "trusted" / "node")
    )
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: ("installed", "v22.0.0-rc.1\n"))
    found = probe("node", project_root=tmp_path / "project")
    assert found.version == "22.0.0-rc.1"
    assert not NpmSpec(">=22").match(Version(found.version))


@pytest.mark.parametrize(
    ("name", "banner", "expected"),
    [
        ("git", "git version 2.47.1.windows.2\n", "2.47.1"),
        ("git", "git version 2.39.5 (Apple Git-154)\n", "2.39.5"),
        ("python", "Python 3.15.0a1\n", "3.15.0a1"),
        ("node", "v22.0.0-rc.1\n", "22.0.0-rc.1"),
        ("pnpm", "9.15.0\n", "9.15.0"),
        ("uv", "uv 0.11.20 (9252ba6b5 2026-06-10)\n", "0.11.20"),
        ("docker", "Docker version 27.3.1, build ce12230\n", "27.3.1"),
        ("node", "warning: requires 22.0.0\nv20.18.0\n", None),
        ("node", "v22.0.0-rc.01\n", None),
        ("npm", "some other tool 10.9.2\n", None),
    ],
)
def test_only_expected_complete_version_banners_are_recognized(name, banner, expected):
    assert parse_version(name, banner) == expected


def test_version_probe_child_does_not_receive_ambient_credentials_or_loader_hooks(monkeypatch):
    for name in (
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "UNRELATED_SECRET",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "BASH_ENV",
        "ENV",
        "HTTP_PROXY",
    ):
        monkeypatch.setenv(name, "synthetic-canary")
    status, output = capture(
        [
            sys.executable,
            "-I",
            "-c",
            "import os;print(any(v == 'synthetic-canary' for v in os.environ.values()))",
        ]
    )
    assert (status, output) == ("installed", "False\n")


def test_probe_environment_removes_unsafe_path_entries(monkeypatch, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join(["", ".", "relative/bin", str(project / "bin"), str(trusted)]),
    )
    env = probe_environment(project_root=project)
    assert env["PATH"] == str(trusted)
    assert env["COREPACK_ENABLE_NETWORK"] == "0"
    assert env["YARN_ENABLE_NETWORK"] == "0"


def test_project_binary_is_not_executed_or_replaced_by_another_runtime(monkeypatch, tmp_path):
    binary = tmp_path / "tools" / "node"
    binary.parent.mkdir()
    binary.touch()
    monkeypatch.setattr("devflight.probes.shutil.which", lambda _: str(binary))
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: pytest.fail("binary executed"))
    result = probe("node", project_root=tmp_path)
    assert result.status == "unknown"
    assert "project-controlled" in result.reason


def test_project_binary_requires_separate_explicit_trust(monkeypatch, tmp_path):
    binary = tmp_path / "tools" / "node"
    binary.parent.mkdir()
    binary.touch()
    monkeypatch.setattr("devflight.probes.shutil.which", lambda _: str(binary))
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: ("installed", "v22.14.0\n"))
    result = probe("node", project_root=tmp_path, trust_project_tools=True)
    assert result.status == "installed"
    assert result.version == "22.14.0"


@pytest.mark.parametrize("selected", ["./node", "relative/bin/node", "node"])
def test_relative_or_current_directory_selection_is_refused(monkeypatch, tmp_path, selected):
    monkeypatch.setattr("devflight.probes.shutil.which", lambda _: selected)
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: pytest.fail("binary executed"))
    result = probe("node", project_root=tmp_path)
    assert result.status == "unknown"
    assert "relative or current-directory" in result.reason


@pytest.mark.skipif(sys.platform == "win32", reason="Symlink privileges vary on Windows")
def test_external_symlink_into_project_is_refused(monkeypatch, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    target = project / "node"
    target.touch()
    link = tmp_path / "global-node"
    link.symlink_to(target)
    monkeypatch.setattr("devflight.probes.shutil.which", lambda _: str(link))
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: pytest.fail("binary executed"))
    result = probe("node", project_root=project)
    assert result.status == "unknown"
    assert "project-controlled" in result.reason


@pytest.mark.skipif(os.name != "nt", reason="Native Windows batch-wrapper behavior")
@pytest.mark.parametrize("suffix", [".cmd", ".bat", ".CMD"])
def test_windows_batch_wrappers_are_not_executed(monkeypatch, tmp_path, suffix):
    binary = tmp_path / "trusted" / ("npm" + suffix)
    monkeypatch.setattr("devflight.probes.shutil.which", lambda _: str(binary))
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: pytest.fail("batch executed"))
    result = probe("npm", project_root=tmp_path / "project")
    assert result.status == "unknown"
    assert "batch wrappers" in result.reason


def test_static_provenance_preview_does_not_spawn_or_capture(monkeypatch, tmp_path):
    binary = tmp_path / "trusted" / "node"
    monkeypatch.setattr("devflight.probes.shutil.which", lambda _: str(binary))
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: pytest.fail("probe executed"))
    monkeypatch.setattr("devflight.probes.subprocess.Popen", lambda *a, **k: pytest.fail("spawned"))
    found = inspect_tool("node", project_root=tmp_path / "project")
    assert found.status == "unknown"
    assert found.version is None
    assert found.executable == str(binary).replace(str(Path.home()), "~", 1)
    assert "not executed" in found.reason


def test_static_provenance_preview_keeps_missing_distinct(monkeypatch):
    monkeypatch.setattr("devflight.probes.shutil.which", lambda _: None)
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: pytest.fail("probe executed"))
    found = inspect_tool("node")
    assert found.status == "missing"
    assert found.version is None
    assert found.executable is None


def test_static_provenance_preview_refuses_project_selection_without_fallback(
    monkeypatch, tmp_path
):
    selected = tmp_path / "project" / "bin" / "python3"
    calls = []

    def which(name):
        calls.append(name)
        return str(selected)

    monkeypatch.setattr("devflight.probes.shutil.which", which)
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: pytest.fail("probe executed"))
    found = inspect_tool("python", project_root=tmp_path / "project")
    assert found.status == "unknown"
    assert found.version is None
    assert found.executable == str(selected).replace(str(Path.home()), "~", 1)
    assert "project-controlled" in found.reason
    assert len(calls) == 1


def test_static_provenance_preview_does_not_execute_explicitly_trusted_project_tools(
    monkeypatch, tmp_path
):
    selected = tmp_path / "node"
    monkeypatch.setattr("devflight.probes.shutil.which", lambda _: str(selected))
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: pytest.fail("probe executed"))
    found = inspect_tool("node", project_root=tmp_path, trust_project_tools=True)
    assert found.status == "unknown"
    assert found.version is None
    assert "not executed" in found.reason


def test_static_provenance_preview_masks_home_without_executing(monkeypatch, tmp_path):
    selected = Path.home() / ".devflight-test-tools" / "node"
    monkeypatch.setattr("devflight.probes.shutil.which", lambda _: str(selected))
    monkeypatch.setattr("devflight.probes.capture", lambda *a, **k: pytest.fail("probe executed"))
    found = inspect_tool("node", project_root=tmp_path / "project")
    assert found.executable.startswith("~")
    assert str(Path.home()) not in found.executable
