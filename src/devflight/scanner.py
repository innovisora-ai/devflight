"""Non-recursive project checks. No installers, project scripts, or network calls."""

import json
import os
import platform
import re
import shutil
import stat
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version
from semantic_version import NpmSpec
from semantic_version import Version as SemVersion

from devflight.models import Finding, Report, Tool
from devflight.probes import PROBES, probe

MAX_MANIFEST_BYTES = 262144
LOCKFILES = {
    "npm": ("package-lock.json", "npm-shrinkwrap.json"),
    "pnpm": ("pnpm-lock.yaml",),
    "yarn": ("yarn.lock",),
    "bun": ("bun.lock", "bun.lockb"),
}
ROLLBACK = (
    "Keep the existing runtime until validation passes. No automatic rollback is established."
)


class ManifestError(ValueError):
    pass


def read_manifest(root: Path, name: str) -> str | None:
    path = root / name
    try:
        for part in [path, *path.parents]:
            if part == root:
                break
            if part.is_symlink():
                raise ManifestError("symlinked manifest or parent is not inspected")
        if not path.exists():
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ManifestError("manifest is not a regular file")
            if info.st_size > MAX_MANIFEST_BYTES:
                raise ManifestError("manifest exceeds the 256 KiB limit")
            content = handle.read(MAX_MANIFEST_BYTES + 1)
        if len(content) > MAX_MANIFEST_BYTES:
            raise ManifestError("manifest exceeds the 256 KiB limit")
        return content.decode("utf-8-sig")
    except ManifestError:
        raise
    except (OSError, UnicodeError) as exc:
        raise ManifestError("manifest could not be safely read as UTF-8") from exc


def compare(tool: str, version: str, requirement: str, *, pin: bool = False) -> bool:
    """Use PEP 440 for Python and npm's range semantics for Node/package managers."""
    if len(requirement) > 200 or "===" in requirement:
        raise ValueError("unsupported requirement")
    requirement = requirement.strip()
    if not requirement:
        raise ValueError("empty requirement")
    if tool == "python":
        if pin:
            if not re.fullmatch(r"\d+\.\d+(?:\.\d+)?", requirement):
                raise ValueError("unsupported Python pin")
            requirement = "==" + requirement + (".*" if requirement.count(".") == 1 else "")
        specifiers = SpecifierSet(requirement)
        return specifiers.contains(Version(version), prereleases=bool(specifiers.prereleases))
    if pin and not re.fullmatch(r"v?\d+(?:\.\d+){0,2}", requirement):
        raise ValueError("unsupported numeric pin")
    return NpmSpec(requirement.removeprefix("v")).match(SemVersion.coerce(version))


def scan(root: Path, *, min_free_gb: float = 2, probe_fn=probe) -> Report:
    root = root.resolve()
    if not root.is_dir():
        raise ValueError("Project path must be an existing directory.")
    report = Report(platform.system(), platform.machine())
    loaded: dict[str, str | None] = {}

    def load(name):
        if name not in loaded:
            try:
                loaded[name] = read_manifest(root, name)
            except ManifestError as exc:
                loaded[name] = None
                report.findings.append(
                    Finding(
                        "manifest." + name.replace("/", "."),
                        "unknown",
                        f"Could not inspect {name}",
                        str(exc),
                        "Review the named file locally, then rerun the check.",
                        "devflight check",
                        "No changes were made.",
                    )
                )
        return loaded[name]

    package = {}
    pyproject = {}
    node_text = load("package.json")
    python_text = load("pyproject.toml")
    for name, content, parser in [
        ("package.json", node_text, json.loads),
        ("pyproject.toml", python_text, tomllib.loads),
    ]:
        if content is not None:
            try:
                parsed = parser(content)
                if not isinstance(parsed, dict):
                    raise ValueError("expected object")
                if name == "package.json":
                    package = parsed
                else:
                    pyproject = parsed
            except (ValueError, RecursionError):
                report.findings.append(
                    Finding(
                        "parse." + name,
                        "unknown",
                        f"Invalid {name}",
                        "The named manifest could not be parsed as an object.",
                        "Correct the manifest syntax locally before relying on its checks.",
                        "devflight check",
                        "Restore the previous manifest from version control.",
                    )
                )
    python_pin = load(".python-version")
    node_pins = [(name, load(name)) for name in (".nvmrc", ".node-version")]
    has_python = python_text is not None or python_pin is not None
    has_node = node_text is not None or any(value is not None for _, value in node_pins)
    required = {"git"}
    if has_python:
        required.add("python")
    if has_node:
        required.add("node")
    managers = [m for m, files in LOCKFILES.items() if any((root / f).is_file() for f in files)]
    required.update(managers)
    if (root / "uv.lock").is_file():
        required.add("uv")
    if (root / "Dockerfile").is_file():
        required.add("docker")
    manager_spec = package.get("packageManager")
    manager_requirement = None
    if manager_spec is not None:
        match = re.fullmatch(
            r"(npm|pnpm|yarn|bun)@(\d+\.\d+\.\d+)(?:\+sha\d+\.[a-fA-F0-9]+)?",
            manager_spec if isinstance(manager_spec, str) else "",
        )
        if match:
            manager, manager_requirement = match.groups()
            required.add(manager)
            if managers and set(managers) != {manager}:
                report.findings.append(
                    Finding(
                        "lockfiles.manager",
                        "warn",
                        "Declared manager and lockfiles differ",
                        "package.json#packageManager does not match all root lockfile families.",
                        "Confirm the manager with the team; retain existing files until reviewed.",
                        "Run the chosen manager's locked install and the project tests.",
                        "Restore reviewed manifest and lockfile changes from version control.",
                    )
                )
        else:
            report.findings.append(
                Finding(
                    "requirements.packageManager",
                    "unknown",
                    "Unsupported packageManager declaration",
                    "Expected npm, pnpm, yarn, or bun with an exact numeric version.",
                    "Review package.json#packageManager locally.",
                    "devflight check",
                    "No changes made.",
                )
            )
    names = [name for name in PROBES if name in required]
    with ThreadPoolExecutor(max_workers=4) as pool:
        report.tools = list(pool.map(probe_fn, names))
    tools = {tool.name: tool for tool in report.tools}
    for tool in report.tools:
        status = {"installed": "pass", "missing": "fail", "unknown": "unknown"}[tool.status]
        report.findings.append(
            Finding(
                "tool." + tool.name,
                status,
                f"{tool.name} availability",
                f"Observed version {tool.version}."
                if tool.version
                else (
                    "No executable was found on PATH."
                    if status == "fail"
                    else "The version probe failed, timed out, or returned an unknown version."
                ),
                "Install or select the required tool using its existing manager; rerun the check.",
                f"{PROBES[tool.name][0]} --version",
                ROLLBACK,
            )
        )

    def requirement_check(tool_name, constraint, source, *, pin=False):
        identifier = "requirement." + source
        tool = tools.get(tool_name, Tool(tool_name, "missing"))
        try:
            if not isinstance(constraint, str):
                raise ValueError("expected string")
            # Validate even when the runtime is absent.
            compare(tool_name, tool.version or "0.0.0", constraint, pin=pin)
        except (ValueError, InvalidSpecifier, InvalidVersion):
            report.findings.append(
                Finding(
                    identifier,
                    "unknown",
                    f"Unsupported {tool_name} requirement",
                    f"Could not interpret {source}. Raw values are omitted.",
                    "Review locally; numeric pins and ecosystem version ranges are supported.",
                    "devflight check",
                    "No changes were made.",
                )
            )
            return
        if not tool.version:
            status = "unknown"
            evidence = f"Cannot compare {source}: no observed {tool_name} version is available."
        else:
            status = "pass" if compare(tool_name, tool.version, constraint, pin=pin) else "fail"
            evidence = f"Observed {tool.version}; {source} requires {constraint.strip()}."
        report.findings.append(
            Finding(
                identifier,
                status,
                f"{tool_name} requirement in {source}",
                evidence,
                "Select a runtime satisfying all declarations with your current version manager. "
                "Keep the project constraints unless a deliberate compatibility change is agreed.",
                "Rerun devflight check, a locked dependency install, and the project tests.",
                ROLLBACK,
            )
        )

    project = pyproject.get("project", {})
    if not isinstance(project, dict):
        project = {}
        report.findings.append(
            Finding(
                "parse.project",
                "unknown",
                "Invalid Python project metadata",
                "pyproject.toml#project must be a table.",
            )
        )
    python_range = project.get("requires-python")
    if python_range is not None:
        requirement_check("python", python_range, "pyproject.toml#project.requires-python")
    if python_pin is not None:
        requirement_check("python", python_pin.strip(), ".python-version", pin=True)
    if has_python and python_range is None and python_pin is None:
        report.findings.append(
            Finding(
                "pin.python",
                "warn",
                "Python version is not declared",
                "No requires-python field or .python-version pin was found.",
                "Document a supported Python range in pyproject.toml, or add a team-agreed pin.",
                "devflight check",
                "Revert the new declaration if it excludes supported environments.",
            )
        )
    engines = package.get("engines", {})
    if not isinstance(engines, dict):
        engines = {}
        report.findings.append(
            Finding(
                "parse.engines",
                "unknown",
                "Invalid Node engines metadata",
                "package.json#engines must be an object.",
            )
        )
    if "node" in engines:
        requirement_check("node", engines["node"], "package.json#engines.node")
    for name, content in node_pins:
        if content is not None:
            requirement_check("node", content.strip(), name, pin=True)
    if manager_requirement is not None:
        requirement_check(manager, manager_requirement, "package.json#packageManager", pin=True)
    if has_node and "node" not in engines and not any(v is not None for _, v in node_pins):
        report.findings.append(
            Finding(
                "pin.node",
                "warn",
                "Node version is not declared",
                "No engines.node, .nvmrc, or .node-version declaration was found.",
                "Add the team's supported Node range or numeric version pin.",
                "devflight check",
                "Restore the previous declaration from version control.",
            )
        )
    if len(managers) > 1:
        report.findings.append(
            Finding(
                "lockfiles.multiple",
                "warn",
                "Multiple root lockfile families",
                "Root lockfiles were found for: " + ", ".join(managers) + ".",
                "Check for an intentional migration; agree on the manager before changes.",
                "Run the agreed manager's locked install and the project's documented tests.",
                "Preserve all lockfiles until the migration has been reviewed.",
            )
        )
    elif has_node and not managers:
        report.findings.append(
            Finding(
                "lockfiles.missing",
                "warn",
                "No root JavaScript lockfile found",
                "No supported npm, pnpm, yarn, or bun lockfile exists at this project root.",
                "Confirm the workspace root and team policy before generating a lockfile.",
                "Run the team's reproducible install and test workflow.",
                "Review generated files in version control before adopting them.",
            )
        )
    for name in ("PYTHONPATH", "NODE_OPTIONS"):
        if os.environ.get(name):
            report.findings.append(
                Finding(
                    "environment." + name,
                    "warn",
                    f"{name} is set",
                    "This variable can affect runtime behavior. Its value was not collected; "
                    "it is removed from version-probe subprocesses.",
                    "Check locally whether this override is intentional for the project.",
                    "Compare the project's documented checks in a clean terminal.",
                    "Retain your original shell configuration until validation passes.",
                )
            )
    active_env = os.environ.get("VIRTUAL_ENV")
    if has_python and active_env and Path(active_env).resolve() != (root / ".venv").resolve():
        report.findings.append(
            Finding(
                "environment.venv",
                "warn",
                "Active environment is outside the project .venv",
                "The active environment differs from the conventional project .venv. "
                "Shared environments may be intentional; paths are omitted.",
                "Confirm the interpreter and environment against the team's setup instructions.",
                "devflight check",
                "Return to the previous shell/environment if validation fails.",
            )
        )
    try:
        free = shutil.disk_usage(root).free / 1024**3
        report.findings.append(
            Finding(
                "disk.free",
                "pass" if free >= min_free_gb else "warn",
                "Project volume free space",
                f"{free:.1f} GiB available; configured minimum {min_free_gb:g} GiB.",
                "Review disk usage locally before large installs. No cleanup is performed.",
                "devflight check",
                "No changes were made.",
            )
        )
    except OSError:
        report.findings.append(
            Finding(
                "disk.free",
                "unknown",
                "Project volume free space",
                "Disk space could not be measured.",
            )
        )
    if not has_python and not has_node:
        report.findings.append(
            Finding(
                "project.unsupported",
                "unknown",
                "No supported project manifests found",
                "This version checks Python and Node declarations at one explicitly selected root.",
                "Select a Python/Node root with --path. Nested workspaces are not traversed.",
                "devflight check --path path/to/project",
                "No changes were made.",
            )
        )
    report.findings.sort(key=lambda finding: finding.id)
    return report
