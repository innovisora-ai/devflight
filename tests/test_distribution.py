"""Checks for the GitHub Action and pre-commit hook definitions shipped at the repo root."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FULL_SHA = re.compile(r"^[^@\s]+@[0-9a-f]{40}(\s+#.*)?$")


def test_action_pins_every_external_action_to_a_full_commit():
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    uses = [line.split("uses:", 1)[1].strip() for line in text.splitlines() if "uses:" in line]
    assert uses, "action.yml should call at least one action"
    for ref in uses:
        assert FULL_SHA.match(ref), f"not pinned to a full commit SHA: {ref}"


def test_action_passes_inputs_through_env_not_shell_interpolation():
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    run_blocks = re.findall(r"run: \|\n((?:\s{8}.*\n?)+)", text)
    assert run_blocks
    for block in run_blocks:
        assert "${{" not in block, "inputs must reach shell code through env variables"


def test_pre_commit_hook_runs_the_static_audit():
    text = (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    assert "id: devflight-audit" in text
    assert "entry: devflight audit --path ." in text
    assert "pass_filenames: false" in text
