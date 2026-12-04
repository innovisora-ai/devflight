"""Data-only review gate bound to explicit file bytes and an effective policy.

This checks required evidence and content binding. It does not execute tests, fetch
artifacts, authenticate reviewers, establish inventory completeness, or prove security.
"""

import copy
import fnmatch
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from devflight.files import ManifestError, read_bounded_bytes

SCHEMA_VERSION = "1"
MAX_FILES = 128
MAX_DOCUMENT_BYTES = 262144
CATEGORIES = ("auth", "input", "data", "infra", "deps")
HUMAN_ATTESTATION = "I reviewed the changes and evidence bound to these digests."
BUILTIN_BOUNDARIES = {
    "auth": ["**/*auth*", "**/*session*", "**/*permission*", "**/*acl*"],
    "input": [
        "**/*route*",
        "**/*handler*",
        "**/*controller*",
        "**/*upload*",
        "**/*parse*",
        "**/*validat*",
    ],
    "data": [
        "**/*model*",
        "**/*schema*",
        "**/*migration*",
        "**/*database*",
        "**/*storage*",
        "**/*.sql",
    ],
    "infra": [
        ".github/**",
        ".gitlab-ci*",
        "**/Dockerfile*",
        "**/*docker-compose*",
        "**/*.tf",
        "**/k8s/**",
        "**/deploy/**",
        ".agents/**",
        ".claude/**",
        ".codex/**",
        ".devflight/**",
        ".devflight/security-policy.json",
        "**/AGENTS.md",
        "**/CLAUDE.md",
    ],
    "deps": [
        "**/package.json",
        "**/*lock*",
        "**/pyproject.toml",
        "**/requirements*.txt",
        "**/Cargo.toml",
        "**/go.mod",
        "**/Gemfile",
        "**/composer.json",
        "**/*.csproj",
        "**/pom.xml",
        "**/*gradle*",
    ],
}
SECRET_PARTS = {".git", ".aws", ".ssh", ".gnupg", ".kube", ".azure"}
SECRET_NAMES = {
    "credentials",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    ".git-credentials",
}
SECRET_GLOBS = (
    ".env*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "credentials.*",
    "secrets.*",
    "service-account*.json",
    ".credentials*",
)
SECRET_PATHS = (
    ".codex/auth.json",
    ".config/gh/hosts.yml",
    ".docker/config.json",
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/credentials.db",
    ".config/gcloud/legacy_credentials/**",
)
HASH = re.compile(r"[0-9a-f]{64}")


class GateError(ValueError):
    """Invalid or unverifiable input; messages deliberately omit submitted values."""


@dataclass
class GateResult:
    status: str
    required_categories: list[str] = field(default_factory=list)
    change_digest: str | None = None
    policy_digest: str | None = None
    findings: list[dict] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION
    scope: str = "explicit-file-inventory"
    evidence_authenticity: str = "unverified"

    def to_dict(self):
        return asdict(self)

    def exit_code(self):
        return {"pass": 0, "fail": 1, "unknown": 2}[self.status]


def _canonical(value):
    pending = [(value, 0)]
    items, size = 0, 0
    while pending:
        item, depth = pending.pop()
        items += 1
        if depth > 24 or items > 10000:
            raise GateError("Input exceeds the gate document limit.")
        if isinstance(item, dict):
            if len(item) > 10000 or not all(isinstance(key, str) for key in item):
                raise GateError("Input must be bounded JSON data.")
            pending.extend((part, depth + 1) for pair in item.items() for part in pair)
        elif isinstance(item, list):
            if len(item) > 10000:
                raise GateError("Input exceeds the gate document limit.")
            pending.extend((part, depth + 1) for part in item)
        elif isinstance(item, str):
            size += len(item)
        elif item is not None and type(item) not in (bool, int, float):
            raise GateError("Input must be bounded JSON data.")
        if size > MAX_DOCUMENT_BYTES:
            raise GateError("Input exceeds the gate document limit.")
    try:
        data = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode()
    except (TypeError, ValueError, RecursionError):
        raise GateError("Input must be bounded JSON data.") from None
    if len(data) > MAX_DOCUMENT_BYTES:
        raise GateError("Input exceeds the gate document limit.")
    return data


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _object(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise GateError("Input has missing or unsupported fields.")


def _text(value, maximum=4096):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise GateError("Required review text is missing or exceeds its limit.")
    return value


def _path(value):
    _text(value, 512)
    parts = PurePosixPath(value).parts
    if (
        value != "/".join(parts)
        or value.startswith("/")
        or "\\" in value
        or ":" in value
        or any(part in {".", ".."} for part in parts)
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise GateError("Only canonical relative repository paths are accepted.")
    lower = [part.casefold() for part in parts]
    if any(part in SECRET_PARTS for part in lower) or any(
        part in SECRET_NAMES or any(fnmatch.fnmatchcase(part, glob) for glob in SECRET_GLOBS)
        for part in lower
    ):
        raise GateError("Credential and secret paths are excluded before reading.")
    lowered_path = "/".join(lower)
    if any(
        fnmatch.fnmatchcase(lowered_path, pattern)
        or fnmatch.fnmatchcase(lowered_path, "**/" + pattern)
        for pattern in SECRET_PATHS
    ):
        raise GateError("Credential and secret paths are excluded before reading.")
    return value


def default_policy():
    return {"schema_version": SCHEMA_VERSION, "boundaries": copy.deepcopy(BUILTIN_BOUNDARIES)}


def _policy(policy):
    _canonical(policy)
    _object(policy, {"schema_version", "boundaries"})
    if policy["schema_version"] != SCHEMA_VERSION:
        raise GateError("Unsupported policy schema.")
    boundaries = policy["boundaries"]
    if (
        not isinstance(boundaries, dict)
        or not boundaries
        or not set(boundaries).issubset(CATEGORIES)
    ):
        raise GateError("A nonempty recognized boundary policy is required.")
    for patterns in boundaries.values():
        if not isinstance(patterns, list) or not patterns or len(patterns) > 64:
            raise GateError("Boundary patterns must be a bounded nonempty list.")
        for pattern in patterns:
            _text(pattern, 200)
            if (
                pattern.startswith("/")
                or "\\" in pattern
                or ":" in pattern
                or ".." in pattern.split("/")
                or any(ord(char) < 32 for char in pattern)
            ):
                raise GateError("Boundary patterns must be relative repository globs.")
    effective = {
        category: sorted(set(BUILTIN_BOUNDARIES[category] + boundaries.get(category, [])))
        for category in CATEGORIES
    }
    # Include configured policy as well as built-ins: changing a submitted policy
    # invalidates prior review even if its effective matching happens to be equal.
    digest = _digest(
        {
            "policy": policy,
            "builtins": BUILTIN_BOUNDARIES,
            "general": True,
            "secret_parts": sorted(SECRET_PARTS),
            "secret_names": sorted(SECRET_NAMES),
            "secret_globs": list(SECRET_GLOBS),
            "secret_paths": list(SECRET_PATHS),
            "gate_schema": SCHEMA_VERSION,
        }
    )
    return effective, digest


def _manifest(manifest):
    _canonical(manifest)
    _object(manifest, {"schema_version", "files"})
    if manifest["schema_version"] != SCHEMA_VERSION:
        raise GateError("Unsupported inventory schema.")
    files = manifest["files"]
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise GateError("A nonempty bounded explicit file inventory is required.")
    seen = set()
    normalized = []
    for record in files:
        _object(record, {"path", "state", "sha256"})
        path = _path(record["path"])
        # Case aliases are refused even on case-sensitive platforms for portability.
        if path.casefold() in seen:
            raise GateError("Duplicate or case-aliased inventory paths are not accepted.")
        seen.add(path.casefold())
        state, checksum = record["state"], record["sha256"]
        if (
            state not in {"present", "deleted"}
            or (
                state == "present"
                and (not isinstance(checksum, str) or not HASH.fullmatch(checksum))
            )
            or (state == "deleted" and checksum is not None)
        ):
            raise GateError("Invalid file state or SHA256 digest.")
        normalized.append({"path": path, "state": state, "sha256": checksum})
    return {"schema_version": SCHEMA_VERSION, "files": sorted(normalized, key=lambda r: r["path"])}


def _categories(manifest, effective):
    triggered = {"general"}
    for record in manifest["files"]:
        path = record["path"].casefold()
        for category, patterns in effective.items():
            if any(
                fnmatch.fnmatchcase(path, pattern.casefold())
                or (pattern.startswith("**/") and fnmatch.fnmatchcase(path, pattern[3:].casefold()))
                for pattern in patterns
            ):
                triggered.add(category)
    return sorted(triggered)


def _read(root, path):
    try:
        return read_bounded_bytes(root, path, reject_hardlinks=True)
    except ManifestError:
        raise GateError(
            "An inventoried file could not be verified and read within the limit."
        ) from None


def build_manifest(root, paths, policy, *, deleted_paths=()):
    """Hash named files only. Deleted entries must already be absent at evaluation."""
    _policy(policy)
    if not isinstance(paths, (list, tuple)) or not isinstance(deleted_paths, (list, tuple)):
        raise GateError("Explicit path lists are required.")
    if not 1 <= len(paths) + len(deleted_paths) <= MAX_FILES:
        raise GateError("A nonempty bounded explicit file inventory is required.")
    # Validate the entire scope before reading any body, including later secret paths.
    placeholder = {
        "schema_version": SCHEMA_VERSION,
        "files": [
            {"path": path, "state": state, "sha256": "0" * 64 if state == "present" else None}
            for state, names in (("present", paths), ("deleted", deleted_paths))
            for path in names
        ],
    }
    manifest = _manifest(placeholder)
    for record in manifest["files"]:
        content = _read(root, record["path"])
        if record["state"] == "deleted":
            if content is not None:
                raise GateError("A declared deleted file still exists.")
        elif content is None:
            raise GateError("A declared present file is absent.")
        else:
            record["sha256"] = hashlib.sha256(content).hexdigest()
    return manifest


def review_template(manifest, policy):
    manifest = _manifest(manifest)
    effective, policy_digest = _policy(policy)
    return {
        "schema_version": SCHEMA_VERSION,
        "change_digest": _digest(manifest),
        "policy_digest": policy_digest,
        "categories": {
            category: {
                "threat": "",
                "abuse_case": "",
                "test": {
                    "command": "",
                    "result": "not-run",
                    "evidence_uri": "",
                    "evidence_sha256": "",
                },
                "rollback": "",
            }
            for category in _categories(manifest, effective)
        },
        "human_review": {"reviewer": "", "approved": False, "attestation": ""},
    }


def _review(review, categories):
    _canonical(review)
    _object(
        review, {"schema_version", "change_digest", "policy_digest", "categories", "human_review"}
    )
    if review["schema_version"] != SCHEMA_VERSION:
        raise GateError("Unsupported review schema.")
    if not all(
        isinstance(review[key], str) and HASH.fullmatch(review[key])
        for key in ("change_digest", "policy_digest")
    ):
        raise GateError("Review binding digests are invalid.")
    _object(review["categories"], categories)
    for entry in review["categories"].values():
        _object(entry, {"threat", "abuse_case", "test", "rollback"})
        for key in ("threat", "abuse_case", "rollback"):
            _text(entry[key])
        test = entry["test"]
        _object(test, {"command", "result", "evidence_uri", "evidence_sha256"})
        _text(test["command"])
        if test["result"] not in {"pass", "fail", "not-run"}:
            raise GateError("Unsupported declared test result.")
        checksum = test["evidence_sha256"]
        if not isinstance(checksum, str) or not HASH.fullmatch(checksum):
            raise GateError("A declared test artifact SHA256 is required.")
        uri = _text(test["evidence_uri"], 2048)
        try:
            parsed = urlsplit(uri)
            allowed = (
                parsed.scheme == "https"
                and bool(parsed.hostname)
                and not parsed.username
                and not parsed.password
            )
        except ValueError:
            allowed = False
        if not allowed and uri != "urn:sha256:" + checksum:
            raise GateError("Evidence must be an inert HTTPS or matching SHA256 URN reference.")
    human = review["human_review"]
    _object(human, {"reviewer", "approved", "attestation"})
    _text(human["reviewer"], 200)
    if type(human["approved"]) is not bool:
        raise GateError("Human approval must be a JSON boolean.")
    if human["attestation"] != HUMAN_ATTESTATION:
        raise GateError("The explicit human review attestation is required.")


def evaluate_gate(root, manifest, review, policy):
    result = GateResult("unknown")

    def finding(identifier, status, message):
        result.findings.append({"id": "gate." + identifier, "status": status, "message": message})
        if status == "fail" or result.status != "fail":
            result.status = status
        return result

    try:
        effective, result.policy_digest = _policy(policy)
        manifest = _manifest(manifest)
        result.change_digest = _digest(manifest)
        result.required_categories = _categories(manifest, effective)
        for record in manifest["files"]:
            content = _read(root, record["path"])
            if record["state"] == "deleted":
                if content is not None:
                    return finding("content", "fail", "A declared deletion is no longer absent.")
            elif content is None or hashlib.sha256(content).hexdigest() != record["sha256"]:
                return finding(
                    "content", "fail", "Current file bytes differ from the submitted inventory."
                )
        if review is None:
            return finding("review", "fail", "Review evidence and human approval are required.")
        _review(review, result.required_categories)
        if (
            review["change_digest"] != result.change_digest
            or review["policy_digest"] != result.policy_digest
        ):
            return finding(
                "binding", "fail", "Review evidence is stale for this inventory or policy."
            )
        if not review["human_review"]["approved"]:
            return finding(
                "approval", "fail", "A human reviewer has not approved the bound change."
            )
        if any(entry["test"]["result"] != "pass" for entry in review["categories"].values()):
            return finding(
                "tests", "fail", "Every triggered category requires declared passing test evidence."
            )
        return finding(
            "evidence",
            "pass",
            "Required evidence is bound to the submitted content and policy; "
            "authenticity and inventory completeness are unverified.",
        )
    except (GateError, TypeError, ValueError, OSError, RecursionError):
        return finding(
            "input",
            "unknown",
            "Input or file evidence is malformed, excluded, or unverifiable; the gate cannot pass.",
        )
