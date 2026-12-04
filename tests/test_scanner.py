import json
import os

import pytest

from devflight.advisor import ai_payload
from devflight.models import Finding, Report, Tool
from devflight.scanner import ManifestError, compare, read_manifest, scan


@pytest.mark.parametrize(
    ("tool", "version", "spec", "pin", "expected"),
    [
        ("python", "3.12.5", ">=3.11,<3.14", False, True),
        ("python", "3.10.9", ">=3.11", False, False),
        ("python", "3.13.2", "3.13", True, True),
        ("python", "3.14.0", "3.13", True, False),
        ("python", "3.13.2", "3.13.1", True, False),
        ("python", "3.13.0rc1", ">=3.12,<3.14", False, False),
        ("python", "3.12.9", "~=3.12.0,!=3.12.8", False, True),
        ("node", "22.14.0", ">=20 <23", False, True),
        ("node", "24.0.0", "^22.0.0", False, False),
        ("node", "22.14.0", "20.x || 22.x", False, True),
        ("node", "22.14.0", "v22", True, True),
        ("pnpm", "9.15.1", "9.15.0", True, False),
    ],
)
def test_ecosystem_version_semantics(tool, version, spec, pin, expected):
    assert compare(tool, version, spec, pin=pin) is expected


def test_matching_python_and_node_project(tmp_path, installed):
    (tmp_path / "pyproject.toml").write_text('[project]\nrequires-python = ">=3.12,<3.14"')
    (tmp_path / "package.json").write_text(
        json.dumps({"engines": {"node": ">=22 <23"}, "packageManager": "pnpm@9.15.0"})
    )
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'")
    report = scan(tmp_path, min_free_gb=0, probe_tools=True, probe_fn=installed)
    assert report.exit_code() == 0
    assert {t.name for t in report.tools} == {"git", "python", "node", "pnpm"}


def test_every_conflicting_pin_is_checked(tmp_path, installed):
    (tmp_path / "pyproject.toml").write_text('[project]\nrequires-python = ">=3.12"')
    (tmp_path / ".python-version").write_text("3.11")
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    assert (
        next(f for f in report.findings if f.id == "requirement..python-version").status == "fail"
    )
    assert report.exit_code() == 1


def test_ambiguous_lockfiles_warn_without_deletion_advice(tmp_path, installed):
    (tmp_path / "package.json").write_text('{"engines":{"node":">=22"}}')
    (tmp_path / "pnpm-lock.yaml").touch()
    (tmp_path / "package-lock.json").touch()
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "yarn.lock").touch()
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    finding = next(f for f in report.findings if f.id == "lockfiles.multiple")
    assert finding.status == "warn"
    assert "yarn" not in finding.evidence
    assert "delete" not in finding.recommendation
    assert report.exit_code() == 0
    assert report.exit_code("warn") == 1


@pytest.mark.parametrize(
    "contents", ["{broken", "[]", '{"engines":[]}', '{"engines":{"node":"lts/*"}}']
)
def test_invalid_or_unsupported_metadata_is_incomplete(tmp_path, installed, contents):
    (tmp_path / "package.json").write_text(contents)
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    assert any(f.status == "unknown" for f in report.findings)
    assert report.exit_code() == 2


def test_secret_canaries_stay_out_of_ai_payload(tmp_path, installed, monkeypatch):
    secret = "PRIVATE_CANARY_DO_NOT_TRANSMIT"
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": secret,
                "scripts": {"test": secret},
                "dependencies": {secret: "1.0.0"},
                "engines": {"node": ">=22"},
            }
        )
    )
    (tmp_path / ".env").write_text("SECRET=" + secret)
    monkeypatch.setenv("NODE_OPTIONS", secret)
    report = scan(tmp_path, probe_tools=True, probe_fn=installed)
    report.findings[0].evidence += secret
    report.tools[0].executable = "/private/" + secret
    transmitted = json.dumps(ai_payload(report))
    assert secret not in transmitted
    assert "/private/" not in transmitted
    assert "scripts" not in transmitted
    assert "dependencies" not in transmitted
    assert "constraints" not in transmitted


def test_failed_probe_is_not_a_pass(tmp_path, installed):
    (tmp_path / ".python-version").write_text("3.13")
    report = scan(tmp_path, probe_tools=True, probe_fn=lambda n: Tool(n, "unknown"))
    assert report.exit_code() == 2
    assert all(f.status != "pass" for f in report.findings if f.id.startswith("tool."))


def test_bounded_and_symlinked_manifests(tmp_path):
    (tmp_path / "package.json").write_bytes(b"x" * 262145)
    with pytest.raises(ManifestError):
        read_manifest(tmp_path, "package.json")
    if os.name != "nt":
        outside = tmp_path / "outside"
        outside.write_text("private")
        (tmp_path / ".python-version").symlink_to(outside)
        with pytest.raises(ManifestError):
            read_manifest(tmp_path, ".python-version")


@pytest.mark.skipif(os.name == "nt", reason="POSIX FIFO behavior")
def test_fifo_is_rejected_without_blocking(tmp_path):
    os.mkfifo(tmp_path / "package.json")
    with pytest.raises(ManifestError):
        read_manifest(tmp_path, "package.json")


def test_status_priority():
    report = Report("Linux", "x86_64", [Finding("parse.x", "unknown", "x", "x")])
    assert report.exit_code() == 2
    report.findings.append(Finding("tool.x", "fail", "x", "x"))
    assert report.exit_code() == 1
