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


def _uses(path):
    text = path.read_text(encoding="utf-8")
    return [line.split("uses:", 1)[1].strip() for line in text.splitlines() if "uses:" in line]


def test_workflows_pin_external_actions_to_full_commits():
    files = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    files += sorted((ROOT / "examples").rglob("*.yml"))
    assert files
    for path in files:
        for ref in _uses(path):
            if ref == "./" or ref.startswith("innovisora-ai/devflight@"):
                continue
            assert FULL_SHA.match(ref), f"{path.name}: not pinned to a full commit SHA: {ref}"


def test_pages_workflow_only_runs_by_hand_and_publishes_site():
    text = (ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    on_block = text.split("on:", 1)[1].split("permissions:", 1)[0]
    assert on_block.split() == ["workflow_dispatch:"]
    assert "path: site" in text
    assert (ROOT / "site" / "index.html").is_file()


def test_landing_page_loads_nothing_from_other_sites():
    html = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    assert "<script" not in html.lower()
    assert not re.search(r"""(src|href)=["']https?://[^"']+\.(js|css)""", html)
    assert "default-src 'none'" in html


def test_example_pre_commit_config_uses_the_shipped_hook():
    text = (ROOT / "examples" / "pre-commit-config.yaml").read_text(encoding="utf-8")
    assert "repo: https://github.com/innovisora-ai/devflight" in text
    assert "id: devflight-audit" in text
