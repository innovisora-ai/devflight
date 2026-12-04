import json
import os
import shutil
import subprocess

import pytest

from devflight.cli import main
from devflight.gate import HUMAN_ATTESTATION, GateError
from devflight.git_gate import POLICY_PATH, REVIEW_PATH, inspect_change
from devflight.probes import probe_environment


def git(root, *arguments):
    result = subprocess.run(
        [
            shutil.which("git"),
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=Devflight Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            *arguments,
        ],
        cwd=root,
        env=probe_environment(project_root=root),
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


@pytest.fixture
def change(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "core.autocrlf", "false")
    (tmp_path / "app.txt").write_text("base\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "base")
    base = git(tmp_path, "rev-parse", "HEAD")
    (tmp_path / "auth.txt").write_text("new authorization boundary\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "change")
    return tmp_path, base


def filled(review):
    for entry in review["categories"].values():
        entry.update(
            threat="Cross-user access",
            abuse_case="Try another tenant ID",
            rollback="Restore the reviewed previous implementation",
        )
        entry["test"] = {
            "command": "INERT EXAMPLE ONLY",
            "result": "pass",
            "evidence_sha256": "a" * 64,
            "evidence_uri": "urn:sha256:" + "a" * 64,
        }
    review["human_review"] = {
        "reviewer": "SYNTHETIC REVIEWER",
        "approved": True,
        "attestation": HUMAN_ATTESTATION,
    }
    return review


def save_review(root, review):
    target = root / REVIEW_PATH
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(review))


def test_committed_gate_blocks_missing_review_and_drafts_unapproved(change):
    root, base = change
    data, code = inspect_change(root, base)
    assert code == 1 and data["scope"] == "committed-git-diff"
    assert data["required_categories"] == ["auth", "general"]
    review, code = inspect_change(root, base, draft=True)
    assert code == 0 and review["human_review"]["approved"] is False
    assert not (root / REVIEW_PATH).exists()


def test_only_fixed_review_metadata_is_excluded_and_evidence_becomes_stale(change):
    root, base = change
    review, _ = inspect_change(root, base, draft=True)
    save_review(root, filled(review))
    data, code = inspect_change(root, base)
    assert code == 0 and data["evidence_authenticity"] == "unverified"
    assert data["excluded_metadata"] == [REVIEW_PATH]
    (root / "auth.txt").write_text("different authorization\n")
    git(root, "add", "auth.txt")
    git(root, "commit", "-m", "changed after review")
    data, code = inspect_change(root, base)
    assert code == 1 and data["findings"][0]["id"] == "gate.binding"


@pytest.mark.parametrize("mode", ["tracked", "untracked", "assume-unchanged"])
def test_unreviewed_worktree_changes_are_refused(change, mode):
    root, base = change
    if mode == "untracked":
        (root / "unexpected.txt").write_text("uncommitted input\n")
    else:
        if mode == "assume-unchanged":
            git(root, "update-index", "--assume-unchanged", "app.txt")
        (root / "app.txt").write_text("uncommitted authorization\n")
    with pytest.raises(GateError):
        inspect_change(root, base)


def test_revision_expressions_and_wrong_head_are_refused(change):
    root, base = change
    for invalid in ("HEAD", "--help", "a" * 40, base + "~1"):
        with pytest.raises(GateError):
            inspect_change(root, invalid)
    with pytest.raises(GateError):
        inspect_change(root, base, head=base)


def test_partial_clone_is_refused_before_lazy_object_fetch(change):
    root, base = change
    git(root, "config", "remote.origin.promisor", "true")
    with pytest.raises(GateError):
        inspect_change(root, base)


def test_config_include_cannot_hide_promisor_settings(change):
    root, base = change
    included = root.parent / (root.name + "-synthetic-config")
    included.write_text('[remote "origin"]\n    promisor = true\n')
    git(root, "config", "include.path", str(included))
    with pytest.raises(GateError, match="includes"):
        inspect_change(root, base)


def test_head_policy_cannot_weaken_reviewed_base(change):
    root, base = change
    target = root / POLICY_PATH
    target.parent.mkdir()
    target.write_text('{"schema_version":"1","boundaries":{"auth":["auth.txt"]}}')
    git(root, "add", POLICY_PATH)
    git(root, "commit", "-m", "policy")
    reviewed_base = git(root, "rev-parse", "HEAD")
    target.write_text('{"schema_version":"1","boundaries":{"data":["nothing"]}}')
    (root / "auth.txt").write_text("changed\n")
    git(root, "add", ".")
    git(root, "commit", "-m", "attempted policy relaxation")
    review, _ = inspect_change(root, reviewed_base, draft=True)
    assert set(review["categories"]) >= {"general", "auth", "infra"}
    save_review(root, filled(review))
    data, code = inspect_change(root, reviewed_base)
    assert code == 0 and data["policy_source"] == "base-commit"


def test_deletion_remains_in_inventory(change):
    root, base = change
    prior = git(root, "rev-parse", "HEAD")
    git(root, "rm", "auth.txt")
    git(root, "commit", "-m", "delete auth boundary")
    data, code = inspect_change(root, prior)
    assert code == 1 and data["changed_files"] == [
        {"path": "auth.txt", "state": "deleted", "sha256": None}
    ]
    assert "auth" in data["required_categories"]


def test_hardlinked_review_document_is_refused(change):
    root, base = change
    source = root.parent / (root.name + "-synthetic-review.json")
    source.write_text('{"SYNTHETIC_CREDENTIAL_CANARY":true}')
    (root / ".devflight").mkdir()
    try:
        os.link(source, root / REVIEW_PATH)
    except OSError:
        pytest.skip("Hardlinks unavailable on this test volume")
    with pytest.raises(GateError, match="review document"):
        inspect_change(root, base)


def test_cli_gate_draft_is_json_and_unverifiable_base_never_passes(change, capsys):
    root, base = change
    assert main(["gate", "--path", str(root), "--base", base, "--draft"]) == 0
    assert json.loads(capsys.readouterr().out)["human_review"]["approved"] is False
    assert main(["gate", "--path", str(root), "--base", "HEAD", "--format", "json"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "unknown"
