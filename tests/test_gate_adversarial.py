"""Adverse gate inputs using synthetic evidence, never actual human attestations."""

import copy
import hashlib
import json
import os
import subprocess
import urllib.request

import pytest

from devflight.gate import (
    HUMAN_ATTESTATION,
    GateError,
    build_manifest,
    default_policy,
    evaluate_gate,
    review_template,
)


def synthetic_review(manifest, policy):
    """Test-only self-declared data; it proves neither identity nor execution."""
    review = review_template(manifest, policy)
    checksum = hashlib.sha256(b"SYNTHETIC TEST OUTPUT").hexdigest()
    for entry in review["categories"].values():
        entry.update(
            threat="Synthetic privilege boundary for a fixture.",
            abuse_case="Synthetic cross-user request must be denied.",
            rollback="Restore the synthetic previous revision.",
        )
        entry["test"].update(
            command="SYNTHETIC_ONLY_DO_NOT_EXECUTE",
            result="pass",
            evidence_uri="urn:sha256:" + checksum,
            evidence_sha256=checksum,
        )
    review["human_review"] = {
        "reviewer": "SYNTHETIC TEST FIXTURE; NOT A REAL REVIEWER",
        "approved": True,
        "attestation": HUMAN_ATTESTATION,
    }
    return review


def auth_change(root):
    source = root / "src" / "AuthController.cs"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"SYNTHETIC AUTH CHANGE VERSION ONE\n")
    policy = default_policy()
    manifest = build_manifest(root, ["src/AuthController.cs"], policy)
    return source, policy, manifest, synthetic_review(manifest, policy)


def test_auth_change_requires_abuse_evidence_and_new_edits_invalidate_it(tmp_path):
    source, policy, manifest, review = auth_change(tmp_path)
    assert {"general", "auth", "input"}.issubset(review["categories"])
    missing_abuse_test = copy.deepcopy(review)
    missing_abuse_test["categories"]["auth"]["test"]["result"] = "not-run"
    assert evaluate_gate(tmp_path, manifest, missing_abuse_test, policy).exit_code() != 0

    result = evaluate_gate(tmp_path, manifest, review, policy)
    assert result.exit_code() == 0
    assert result.scope == "explicit-file-inventory"
    assert result.evidence_authenticity == "unverified"

    source.write_bytes(b"SYNTHETIC AUTH CHANGE VERSION TWO\n")
    assert evaluate_gate(tmp_path, manifest, review, policy).exit_code() != 0
    new_manifest = build_manifest(tmp_path, ["src/AuthController.cs"], policy)
    assert evaluate_gate(tmp_path, new_manifest, review, policy).exit_code() != 0


def test_deleted_auth_file_is_required_and_reappearance_invalidates_evidence(tmp_path):
    source, policy, _, _ = auth_change(tmp_path)
    source.unlink()
    manifest = build_manifest(tmp_path, [], policy, deleted_paths=["src/AuthController.cs"])
    review = synthetic_review(manifest, policy)
    assert {"general", "auth", "input"}.issubset(review["categories"])
    assert evaluate_gate(tmp_path, manifest, review, policy).exit_code() == 0
    source.write_bytes(b"SYNTHETIC REAPPEARED FILE\n")
    assert evaluate_gate(tmp_path, manifest, review, policy).exit_code() != 0


def test_policy_changes_invalidate_proof_and_cannot_remove_builtin_auth_review(tmp_path):
    _, policy, manifest, review = auth_change(tmp_path)
    changed = {"schema_version": "1", "boundaries": {"infra": ["**/*"]}}
    draft = review_template(manifest, changed)
    assert {"general", "auth"}.issubset(draft["categories"])
    assert draft["human_review"]["approved"] is False
    assert evaluate_gate(tmp_path, manifest, review, changed).exit_code() != 0
    assert evaluate_gate(tmp_path, manifest, review, {}).exit_code() != 0
    assert default_policy() == policy


@pytest.mark.parametrize("approved", ["true", 1, None, [], {}])
def test_truthy_or_wrong_type_human_approval_never_passes(tmp_path, approved):
    _, policy, manifest, review = auth_change(tmp_path)
    review["human_review"]["approved"] = approved
    assert evaluate_gate(tmp_path, manifest, review, policy).exit_code() != 0


def test_empty_inventory_missing_general_and_unknown_states_cannot_pass(tmp_path):
    _, policy, manifest, review = auth_change(tmp_path)
    with pytest.raises(GateError):
        build_manifest(tmp_path, [], policy)
    empty = {"schema_version": "1", "files": []}
    assert evaluate_gate(tmp_path, empty, review, policy).exit_code() != 0
    del review["categories"]["general"]
    assert evaluate_gate(tmp_path, manifest, review, policy).exit_code() != 0
    unknown = copy.deepcopy(manifest)
    unknown["files"][0]["state"] = "renamed"
    assert evaluate_gate(tmp_path, unknown, review, policy).exit_code() != 0


@pytest.mark.parametrize(
    "name",
    [
        "../outside.py",
        "src/../auth.py",
        "src//auth.py",
        "src/./auth.py",
        "C:/auth.py",
        "src\\auth.py",
        "src/auth\n.py",
        ".env",
        "nested/.env.local",
        ".aws/credentials",
        ".codex/auth.json",
        ".config/gh/hosts.yml",
        ".docker/config.json",
        ".config/gcloud/application_default_credentials.json",
        ".git-credentials",
    ],
)
def test_invalid_or_secret_scope_rejected_before_any_body_read(tmp_path, monkeypatch, name):
    monkeypatch.setattr(
        "devflight.gate.read_bounded_bytes",
        lambda *args, **kwargs: pytest.fail("scope validation must precede every body read"),
    )
    with pytest.raises(GateError):
        build_manifest(tmp_path, ["src/safe.py", name], default_policy())


def test_duplicate_case_alias_and_present_deleted_overlap_rejected_before_read(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        "devflight.gate.read_bounded_bytes",
        lambda *args, **kwargs: pytest.fail("ambiguous inventory caused a read"),
    )
    for paths, deleted in [
        (["src/auth.py", "src/auth.py"], []),
        (["src/auth.py", "src/AUTH.py"], []),
        (["src/auth.py"], ["src/auth.py"]),
    ]:
        with pytest.raises(GateError):
            build_manifest(tmp_path, paths, default_policy(), deleted_paths=deleted)


def test_scope_count_bound_is_checked_before_body_reads(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "devflight.gate.read_bounded_bytes",
        lambda *args, **kwargs: pytest.fail("oversized inventory caused a read"),
    )
    with pytest.raises(GateError):
        build_manifest(tmp_path, [f"src/{i}.py" for i in range(129)], default_policy())


def test_head_policy_change_keeps_infra_review_even_under_weakened_custom_globs(tmp_path):
    folder = tmp_path / ".devflight"
    folder.mkdir()
    policy_file = folder / "security-policy.json"
    policy_file.write_text('{"schema_version":"1","boundaries":{"auth":["never"]}}')
    weakened = {"schema_version": "1", "boundaries": {"auth": ["never"]}}
    manifest = build_manifest(tmp_path, [".devflight/security-policy.json"], weakened)
    assert {"general", "infra"}.issubset(review_template(manifest, weakened)["categories"])
    policy_file.unlink()
    deleted = build_manifest(
        tmp_path, [], weakened, deleted_paths=[".devflight/security-policy.json"]
    )
    assert {"general", "infra"}.issubset(review_template(deleted, weakened)["categories"])


def test_oversized_source_is_refused_before_body_read(tmp_path, monkeypatch):
    source = tmp_path / "auth.py"
    source.write_bytes(b"SYNTHETIC" * 32769)
    monkeypatch.setattr(os, "read", lambda *a, **k: pytest.fail("oversized body was read"))
    with pytest.raises(GateError):
        build_manifest(tmp_path, ["auth.py"], default_policy())


def test_artifact_references_and_commands_are_inert_and_not_echoed(tmp_path, monkeypatch):
    _, policy, manifest, review = auth_change(tmp_path)
    canary = "SYNTHETIC_REVIEW_PRIVATE_CANARY"
    for entry in review["categories"].values():
        entry["threat"] = entry["abuse_case"] = entry["rollback"] = canary
        entry["test"]["command"] = canary
        entry["test"]["evidence_uri"] = "https://example.invalid/" + canary
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("command executed"))
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: pytest.fail("URI fetched"))
    result = evaluate_gate(tmp_path, manifest, review, policy)
    assert result.exit_code() == 0
    assert canary not in json.dumps(result.to_dict())


@pytest.mark.parametrize("kind", ["hardlink", "leaf_symlink", "parent_symlink"])
def test_source_looking_alias_does_not_read_outside_synthetic_secret(tmp_path, monkeypatch, kind):
    project = tmp_path / "project"
    project.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "auth.py"
    secret.write_bytes(b"SYNTHETIC SECRET BODY MUST NOT BE READ\n")
    try:
        if kind == "hardlink":
            os.link(secret, project / "auth.py")
        elif kind == "leaf_symlink":
            (project / "auth.py").symlink_to(secret)
        else:
            (project / "src").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("host does not permit this synthetic alias")
    inode = (secret.stat().st_dev, secret.stat().st_ino)
    actual_read = os.read

    def guarded_read(fd, size):
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == inode:
            pytest.fail("outside synthetic secret body was read")
        return actual_read(fd, size)

    monkeypatch.setattr(os, "read", guarded_read)
    with pytest.raises(GateError):
        build_manifest(
            project, ["src/auth.py" if kind == "parent_symlink" else "auth.py"], default_policy()
        )
