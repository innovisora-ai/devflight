"""Small behavioral cases derived from pinned metadata, without upstream execution."""

import pytest

from devflight.models import Tool
from devflight.scanner import scan


@pytest.mark.parametrize(
    ("version", "range_status", "pin_status", "exit_code"),
    [
        ("3.9.6", "fail", "fail", 1),
        ("3.11.13", "pass", "pass", 0),
        ("3.14.7", "pass", "fail", 1),
    ],
)
def test_python_package_floor_does_not_replace_contributor_pin(
    tmp_path, version, range_status, pin_status, exit_code
):
    # FastAPI 8e36534d99c08c75ee1cbaa76c2e902235bfe402 declares these two facts.
    # A newer package-compatible Python must still fail the contributor pin.
    (tmp_path / "pyproject.toml").write_text('[project]\nrequires-python=">=3.11"\n')
    (tmp_path / ".python-version").write_text("3.11\n")
    observed = []

    def trusted_tools(name):
        observed.append(name)
        return Tool(name, "installed", version if name == "python" else "2.54.0")

    report = scan(tmp_path, min_free_gb=0, probe_tools=True, probe_fn=trusted_tools)
    statuses = {finding.id: finding.status for finding in report.findings}
    assert set(observed) == {"git", "python"}
    assert statuses["requirement.pyproject.toml#project.requires-python"] == range_status
    assert statuses["requirement..python-version"] == pin_status
    assert statuses["consistency.python"] == "pass"
    assert report.exit_code() == exit_code
