import copy
import hashlib
import json

import pytest

from devflight.files import read_bounded_bytes, read_manifest
from devflight.gate import (
    HUMAN_ATTESTATION,
    GateError,
    build_manifest,
    default_policy,
    evaluate_gate,
    review_template,
)


def completed_review(manifest, policy):
    review = review_template(manifest, policy)
    for entry in review["categories"].values():
        entry.update(
            threat="An unauthorized client may cross the intended trust boundary.",
            abuse_case="An unprivileged synthetic client attempts the protected action.",
            rollback="Restore the reviewed previous implementation and configuration.",
        )
        entry["test"].update(
            command="framework-specific abuse test --inert-text",
            result="pass",
            evidence_uri="urn:sha256:" + "a" * 64,
            evidence_sha256="a" * 64,
        )
    review["human_review"].update(
        reviewer="Synthetic reviewer", approved=True, attestation=HUMAN_ATTESTATION
    )
    return review


def prepared(tmp_path, name="AuthController.java", content=b"synthetic source\n"):
    (tmp_path / name).write_bytes(content)
    policy = default_policy()
    manifest = build_manifest(tmp_path, [name], policy)
    return manifest, policy, completed_review(manifest, policy)


def test_exact_bound_change_can_pass_but_does_not_claim_authenticity(tmp_path, monkeypatch):
    manifest, policy, review = prepared(tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("Gate tried to execute a command or make a network connection")

    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("socket.socket", forbidden)
    review["categories"]["auth"]["test"]["command"] = "rm -rf /; curl https://invalid.test"
    result = evaluate_gate(tmp_path, manifest, review, policy)
    assert result.status == "pass"
    assert result.exit_code() == 0
    assert result.required_categories == ["auth", "general", "input"]
    assert result.scope == "explicit-file-inventory"
    assert result.evidence_authenticity == "unverified"
    assert "rm -rf" not in json.dumps(result.to_dict())


def test_unclassified_language_always_requires_general_review(tmp_path):
    manifest, policy, _ = prepared(tmp_path, "worker.exotic")
    template = review_template(manifest, policy)
    assert set(template["categories"]) == {"general"}
    assert template["human_review"]["approved"] is False
    assert evaluate_gate(tmp_path, manifest, None, policy).status == "fail"
    assert evaluate_gate(tmp_path, manifest, template, policy).status != "pass"


def test_later_content_edit_invalidates_evidence(tmp_path):
    manifest, policy, review = prepared(tmp_path)
    (tmp_path / "AuthController.java").write_text("changed after approval")
    result = evaluate_gate(tmp_path, manifest, review, policy)
    assert result.status == "fail"
    assert result.findings[0]["id"] == "gate.content"
    new_manifest = build_manifest(tmp_path, ["AuthController.java"], policy)
    result = evaluate_gate(tmp_path, new_manifest, review, policy)
    assert result.status == "fail"
    assert result.findings[0]["id"] == "gate.binding"


def test_policy_changes_invalidate_prior_review_even_with_same_categories(tmp_path):
    manifest, policy, review = prepared(tmp_path)
    policy["boundaries"]["auth"].append("future-boundary/**")
    result = evaluate_gate(tmp_path, manifest, review, policy)
    assert result.status == "fail"
    assert result.findings[0]["id"] == "gate.binding"


def test_policy_cannot_remove_builtin_or_general_categories(tmp_path):
    (tmp_path / "AuthController.java").write_text("synthetic")
    policy = {"schema_version": "1", "boundaries": {"data": ["never/**"]}}
    manifest = build_manifest(tmp_path, ["AuthController.java"], policy)
    assert set(review_template(manifest, policy)["categories"]) == {"general", "auth", "input"}
    policy["boundaries"] = {}
    assert evaluate_gate(tmp_path, manifest, None, policy).status == "unknown"


def test_deletions_require_bound_review_and_stay_absent(tmp_path):
    policy = default_policy()
    manifest = build_manifest(tmp_path, [], policy, deleted_paths=["auth.py"])
    assert manifest["files"] == [{"path": "auth.py", "state": "deleted", "sha256": None}]
    review = completed_review(manifest, policy)
    assert evaluate_gate(tmp_path, manifest, review, policy).status == "pass"
    (tmp_path / "auth.py").write_text("file restored")
    assert evaluate_gate(tmp_path, manifest, review, policy).status == "fail"
    with pytest.raises(GateError):
        build_manifest(tmp_path, [], policy, deleted_paths=["auth.py"])


@pytest.mark.parametrize("missing", ["threat", "abuse_case", "rollback", "test"])
def test_missing_risk_evidence_never_passes(tmp_path, missing):
    manifest, policy, review = prepared(tmp_path)
    del review["categories"]["auth"][missing]
    assert evaluate_gate(tmp_path, manifest, review, policy).status != "pass"


@pytest.mark.parametrize("result", ["fail", "not-run"])
def test_declared_nonpassing_test_blocks(tmp_path, result):
    manifest, policy, review = prepared(tmp_path)
    review["categories"]["auth"]["test"]["result"] = result
    assert evaluate_gate(tmp_path, manifest, review, policy).status == "fail"


def test_approval_must_be_explicit_and_bound(tmp_path):
    manifest, policy, review = prepared(tmp_path)
    review["human_review"]["approved"] = False
    assert evaluate_gate(tmp_path, manifest, review, policy).status == "fail"
    review["human_review"]["approved"] = "true"
    assert evaluate_gate(tmp_path, manifest, review, policy).status == "unknown"
    review["human_review"]["approved"] = True
    review["human_review"]["attestation"] = "LGTM"
    assert evaluate_gate(tmp_path, manifest, review, policy).status == "unknown"


@pytest.mark.parametrize(
    "uri",
    [
        "file:///secret",
        "http://example.test",
        "https://name:token@example.test",
        "urn:sha256:" + "b" * 64,
    ],
)
def test_unsupported_artifact_references_cannot_pass(tmp_path, uri):
    manifest, policy, review = prepared(tmp_path)
    review["categories"]["auth"]["test"]["evidence_uri"] = uri
    assert evaluate_gate(tmp_path, manifest, review, policy).status == "unknown"


def test_https_artifact_reference_is_not_fetched(tmp_path, monkeypatch):
    manifest, policy, review = prepared(tmp_path)
    for entry in review["categories"].values():
        entry["test"]["evidence_uri"] = "https://example.invalid/synthetic-evidence"
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: pytest.fail("network"))
    assert evaluate_gate(tmp_path, manifest, review, policy).status == "pass"


def test_exact_byte_hash_preserves_bom_and_binary_content(tmp_path):
    content = b"\xef\xbb\xbfsynthetic\x00\xff"
    manifest, policy, review = prepared(tmp_path, "fixture.bin", content)
    assert manifest["files"][0]["sha256"] == hashlib.sha256(content).hexdigest()
    assert read_bounded_bytes(tmp_path, "fixture.bin") == content
    assert evaluate_gate(tmp_path, manifest, review, policy).status == "pass"
    (tmp_path / "utf8.txt").write_bytes(b"\xef\xbb\xbftext")
    assert read_manifest(tmp_path, "utf8.txt") == "text"
    assert read_bounded_bytes(tmp_path, "utf8.txt") == b"\xef\xbb\xbftext"


@pytest.mark.parametrize(
    "path",
    [
        "../escape",
        "/absolute",
        "C:/secret",
        "nested\\file",
        "./file",
        "a//b",
        ".env",
        "a/.env.test",
        "id_rsa",
        "a/key.pem",
        ".codex/auth.json",
        ".config/gh/hosts.yml",
        ".docker/config.json",
    ],
)
def test_unsafe_and_named_secret_paths_refused_before_any_body_read(tmp_path, monkeypatch, path):
    monkeypatch.setattr(
        "devflight.gate.read_bounded_bytes", lambda *a, **k: pytest.fail("body read")
    )
    with pytest.raises(GateError):
        build_manifest(tmp_path, ["ordinary.py", path], default_policy())


@pytest.mark.parametrize("paths", [[], ["same.py", "same.py"], ["Auth.py", "auth.py"]])
def test_empty_and_duplicate_inventories_refused(tmp_path, paths):
    with pytest.raises(GateError):
        build_manifest(tmp_path, paths, default_policy())


def test_review_raw_fields_are_not_echoed_in_result(tmp_path):
    manifest, policy, review = prepared(tmp_path)
    review["categories"]["auth"]["PRIVATE_CANARY"] = "PRIVATE_CANARY"
    result = evaluate_gate(tmp_path, manifest, review, policy)
    assert result.status == "unknown"
    assert "PRIVATE_CANARY" not in json.dumps(result.to_dict())


def test_order_independent_inventory_digest_and_strict_fields(tmp_path):
    (tmp_path / "one.py").write_text("1")
    (tmp_path / "two.py").write_text("2")
    policy = default_policy()
    manifest = build_manifest(tmp_path, ["one.py", "two.py"], policy)
    review = completed_review(manifest, policy)
    reversed_manifest = copy.deepcopy(manifest)
    reversed_manifest["files"].reverse()
    assert evaluate_gate(tmp_path, reversed_manifest, review, policy).status == "pass"
    reversed_manifest["allow_unreviewed"] = True
    assert evaluate_gate(tmp_path, reversed_manifest, review, policy).status == "unknown"
