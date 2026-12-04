"""Explicit Git inventory adapter. Never used by static audit/default checks.

The caller must trust Git and supply the actual review base. CI should obtain the
base/head from its trusted event, not from contributor-controlled review JSON.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

from devflight.advisor import AdvisorError, bounded_run
from devflight.files import ManifestError, parse_json, read_bounded_bytes
from devflight.gate import GateError, build_manifest, default_policy, evaluate_gate, review_template
from devflight.probes import probe_environment

REVIEW_PATH = ".devflight/security-review.json"
POLICY_PATH = ".devflight/security-policy.json"
COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def _git_executable(root):
    found = shutil.which("git")
    if not found or not Path(found).is_absolute():
        raise GateError("A trusted absolute Git executable is required.")
    executable = Path(found)
    resolved = executable.resolve()
    if (
        executable.is_relative_to(root)
        or resolved.is_relative_to(root)
        or (os.name == "nt" and resolved.suffix.casefold() in {".cmd", ".bat"})
    ):
        raise GateError("Project-controlled Git and batch wrappers are not accepted.")
    return str(executable)


def _runner(root):
    executable = _git_executable(root)
    env = probe_environment(project_root=root)
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_OPTIONAL_LOCKS="0",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_NO_LAZY_FETCH="1",
    )

    def run(*arguments):
        try:
            result = bounded_run(
                [
                    executable,
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=" + os.devnull,
                    "-c",
                    "core.attributesFile=" + os.devnull,
                    *arguments,
                ],
                cwd=str(root),
                env=env,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError, AdvisorError):
            raise GateError("Git inspection exceeded its bounds or could not run.") from None
        if result.returncode:
            raise GateError("Git could not verify the requested committed change.")
        return result.stdout

    return run


def _commit(value):
    if not isinstance(value, str) or not COMMIT.fullmatch(value):
        raise GateError("Supply a full lowercase commit SHA, not a branch or expression.")
    return value


def _clean_checkout(run, head):
    if run("rev-parse", "--verify", "HEAD").strip() != head:
        raise GateError("The checkout must match the selected head commit.")
    flags = run("ls-files", "-v", "-z").split("\0")
    if flags[-1] or any(not item.startswith("H ") for item in flags[:-1]):
        raise GateError("Sparse, assume-unchanged and unresolved index entries are unsupported.")
    status = run("status", "--porcelain=v1", "-z", "--untracked-files=all")
    entries = status.split("\0")
    if entries[-1] != "":
        raise GateError("Git returned an unverifiable worktree inventory.")
    # Exactly one inert review document may be drafted without changing its own
    # subject hash. Every other dirty/untracked file blocks committed coverage.
    for entry in entries[:-1]:
        if len(entry) < 4 or entry[2] != " " or entry[3:] != REVIEW_PATH:
            raise GateError("Commit other tracked and untracked changes before reviewing.")
        if entry[:2] not in {" M", "M ", "A ", "AM", "??"}:
            raise GateError("The review metadata has an unsupported working-tree state.")


def _inventory(run, base, head):
    raw = run(
        "diff",
        "--name-status",
        "-z",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        base,
        head,
        "--",
    )
    fields = raw.split("\0")
    if fields[-1] != "" or len(fields[:-1]) % 2:
        raise GateError("Git returned an unverifiable changed-file inventory.")
    present, deleted = [], []
    for status, path in zip(fields[:-1:2], fields[1:-1:2], strict=True):
        if status not in {"A", "M", "D", "T"}:
            raise GateError("Unsupported Git change type; review cannot pass.")
        if path == REVIEW_PATH:
            continue
        (deleted if status == "D" else present).append(path)
    return present, deleted


def _base_policy(run, base):
    entry = run("ls-tree", "-z", base, "--", POLICY_PATH)
    if not entry:
        return default_policy(), "built-in-bootstrap"
    records = entry.split("\0")
    if len(records) != 2 or records[-1] or "\t" not in records[0]:
        raise GateError("The reviewed-base policy could not be verified.")
    mode_and_object, path = records[0].split("\t", 1)
    if path != POLICY_PATH or not mode_and_object.startswith(("100644 blob ", "100755 blob ")):
        raise GateError("The reviewed-base policy must be a regular file.")
    body = run("show", base + ":" + POLICY_PATH)
    if len(body.encode("utf-8")) > 262144:
        raise GateError("The reviewed-base policy exceeds its limit.")
    try:
        return parse_json(body), "base-commit"
    except (ValueError, RecursionError):
        raise GateError("The reviewed-base policy is malformed.") from None


def inspect_change(root: Path, base: str, *, head: str | None = None, draft=False):
    """Return (JSON data, exit code). No writes, installs, hooks, network or tests.

    Git metadata operations are explicit child processes. Current named bytes use
    the hardened reader. A concurrent hostile writer remains outside containment.
    """
    root = root.resolve(strict=True)
    base = _commit(base)
    run = _runner(root)
    actual_root = Path(run("rev-parse", "--show-toplevel").strip()).resolve()
    if actual_root != root:
        raise GateError("Select the Git worktree root explicitly.")
    keys = (
        run("config", "--local", "--no-includes", "--name-only", "--null", "--list")
        .casefold()
        .split("\0")
    )
    if any(key == "include.path" or key.startswith("includeif.") for key in keys):
        raise GateError("Local Git config includes are unsupported for bounded offline inspection.")
    if any(key == "extensions.partialclone" or key.endswith(".promisor") for key in keys):
        raise GateError("Partial clones are unsupported; use a complete local checkout.")
    head = _commit(head or run("rev-parse", "--verify", "HEAD").strip())
    for revision in (base, head):
        if (
            run("rev-parse", "--verify", "--end-of-options", revision + "^{commit}").strip()
            != revision
        ):
            raise GateError("The requested commit could not be verified.")
    run("merge-base", "--is-ancestor", base, head)
    _clean_checkout(run, head)
    present, deleted = _inventory(run, base, head)
    policy, policy_source = _base_policy(run, base)
    manifest = build_manifest(root, present, policy, deleted_paths=deleted)
    metadata = {
        "scope": "committed-git-diff",
        "base": base,
        "head": head,
        "policy_source": policy_source,
        "excluded_metadata": [REVIEW_PATH],
        "changed_files": manifest["files"],
        "evidence_authenticity": "unverified",
        "base_identity": "caller-supplied; CI must use its trusted event",
        "ignored_files": "outside committed inventory; not assessed",
    }
    # Recheck state after reads. This reduces accidental races, not containment
    # against an attacker concurrently rewriting a trusted worktree or Git store.
    _clean_checkout(run, head)
    if draft:
        return review_template(manifest, policy), 0
    try:
        body = read_bounded_bytes(root, REVIEW_PATH, reject_hardlinks=True)
        review = parse_json(body.decode("utf-8-sig")) if body is not None else None
    except (ManifestError, ValueError, RecursionError):
        raise GateError("The fixed review document is malformed or unverifiable.") from None
    result = evaluate_gate(root, manifest, review, policy)
    data = result.to_dict()
    data.update(metadata)
    return data, result.exit_code()


def failure():
    return {
        "status": "unknown",
        "scope": "committed-git-diff",
        "evidence_authenticity": "unverified",
        "findings": [
            {
                "id": "gate.inventory",
                "status": "unknown",
                "message": "Unverifiable Git scope, files, policy or review; no pass is possible.",
            }
        ],
    }
