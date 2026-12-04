"""Non-recursive project checks. No installers, project scripts, or network calls."""

import os
import re
import shutil
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from devflight.devengines import inspect_devengines
from devflight.files import ManifestError, parse_json, read_manifest
from devflight.host import host_metadata
from devflight.models import Finding, Report, Tool
from devflight.probes import PROBES, inspect_tool, probe
from devflight.requirements import compare, pins_compatible

LOCKFILES = {
    "npm": ("package-lock.json", "npm-shrinkwrap.json"),
    "pnpm": ("pnpm-lock.yaml",),
    "yarn": ("yarn.lock",),
    "bun": ("bun.lock", "bun.lockb"),
}
ROLLBACK = (
    "Keep the existing runtime until validation passes. No automatic rollback is established."
)


def scan(
    root: Path,
    *,
    min_free_gb: float = 2,
    probe_tools: bool = False,
    trust_project_tools: bool = False,
    probe_fn=None,
) -> Report:
    root = root.resolve()
    if not root.is_dir():
        raise ValueError("Project path must be an existing directory.")
    report = Report(*host_metadata())
    report.probe_policy = (
        "project-trusted"
        if trust_project_tools
        else ("external-tools" if probe_tools else "static")
    )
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
        ("package.json", node_text, parse_json),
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
    optional_severity = {}
    dev_requirements, dev_findings = inspect_devengines(package)
    report.findings.extend(dev_findings)
    if has_python:
        required.add("python")
    if has_node:
        required.add("node")
    managers = [m for m, files in LOCKFILES.items() if any((root / f).is_file() for f in files)]
    if (root / "uv.lock").is_file():
        required.add("uv")
    if (root / "Dockerfile").is_file():
        required.add("docker")
    manager_spec = package.get("packageManager")
    manager_requirement = None
    manager = None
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
    # Stale/migrating lockfiles do not make every package manager a prerequisite.
    if manager is None and len(managers) == 1:
        required.add(managers[0])
    for declaration in dev_requirements:
        name = declaration["tool"]
        if name not in required:
            optional_severity[name] = "warn" if declaration["on_fail"] == "warn" else "fail"
        required.add(name)
    # Prefer explicit declarations over incidental lockfile families.
    dev_managers = [r["tool"] for r in dev_requirements if r["source"].endswith(".packageManager")]
    dev_manager_declaration = next(
        (r for r in dev_requirements if r["source"].endswith(".packageManager")), None
    )
    if dev_managers and manager is None:
        for inferred in managers:
            if inferred not in dev_managers:
                required.discard(inferred)
        if managers and set(managers) != {dev_managers[0]}:
            report.findings.append(
                Finding(
                    "lockfiles.manager",
                    "warn",
                    "Contributor manager and lockfiles differ",
                    "devEngines.packageManager does not match all root lockfile families.",
                    "Review the declared manager and intentional migrations before changing files.",
                    "Run the agreed locked install and project tests after review.",
                    ROLLBACK,
                    "package.json",
                )
            )
    if manager and dev_managers and manager not in dev_managers:
        report.findings.append(
            Finding(
                "consistency.manager",
                "warn" if dev_manager_declaration["on_fail"] == "warn" else "fail",
                "Package manager declarations conflict",
                "packageManager and devEngines.packageManager name different managers.",
                "Review both explicit declarations with the project maintainers.",
                "Rerun the declaration checks before installing dependencies.",
                ROLLBACK,
                "package.json",
            )
        )
    if (
        manager
        and dev_manager_declaration is not None
        and manager == dev_manager_declaration["tool"]
        and dev_manager_declaration["version"] is not None
    ):
        compatible = pins_compatible(
            manager, manager_requirement, dev_manager_declaration["version"]
        )
        status = (
            "unknown"
            if compatible is None
            else "pass"
            if compatible
            else "warn"
            if dev_manager_declaration["on_fail"] == "warn"
            else "fail"
        )
        report.findings.append(
            Finding(
                "consistency.devengines.packageManager",
                status,
                "Package manager version declaration consistency",
                "Compared packageManager with devEngines.packageManager independently "
                "of the installed manager. "
                + (
                    "Unsupported syntax prevents a conclusion."
                    if compatible is None
                    else "The declared release families overlap."
                    if compatible
                    else "No supported stable release satisfies both declarations."
                ),
                "Review both manager declarations and their onFail policy with the maintainers.",
                "Rerun declaration checks before selecting or installing a package manager.",
                ROLLBACK,
                "package.json",
            )
        )
    names = [name for name in PROBES if name in required]
    if probe_tools:

        def execute(name):
            if probe_fn is not None:
                return probe_fn(name)
            return probe(name, project_root=root, trust_project_tools=trust_project_tools)

        with ThreadPoolExecutor(max_workers=4) as pool:
            report.tools = list(pool.map(execute, names))
    else:
        report.tools = [
            inspect_tool(name, project_root=root, trust_project_tools=trust_project_tools)
            for name in names
        ]
    tools = {tool.name: tool for tool in report.tools}
    for tool in report.tools:
        status = {"installed": "pass", "missing": "fail", "unknown": "unknown"}[tool.status]
        if status == "fail":
            status = optional_severity.get(tool.name, "fail")
        report.findings.append(
            Finding(
                "tool." + tool.name,
                status,
                f"{tool.name} availability",
                f"Observed version {tool.version}."
                if tool.version
                else (
                    "No executable was found on PATH."
                    if tool.status == "missing"
                    else (tool.reason or "The version probe did not produce a trusted version.")
                ),
                "Install or select the required tool using its existing manager; rerun the check.",
                f"{PROBES[tool.name][0]} --version",
                ROLLBACK,
            )
        )

    def requirement_check(tool_name, constraint, source, *, pin=False, mismatch_status="fail"):
        identifier = "requirement." + source
        tool = tools.get(tool_name, Tool(tool_name, "missing"))
        result = compare(tool_name, tool.version or "0.0.0", constraint, pin=pin)
        if result is None:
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
            if tool.status == "missing":
                status = mismatch_status
                evidence = f"No {tool_name} executable was found to satisfy {source}."
            else:
                status = "unknown"
                evidence = f"Cannot compare {source}: no observed {tool_name} version is available."
        else:
            status = "pass" if result else mismatch_status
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
                source.split("#")[0],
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
    if python_pin is not None and python_range is not None:
        consistent = pins_compatible("python", python_pin.strip(), python_range)
        report.findings.append(
            Finding(
                "consistency.python",
                "unknown" if consistent is None else ("pass" if consistent else "fail"),
                "Python declaration consistency",
                "Compared .python-version with pyproject.toml#project.requires-python "
                "independently of any installed interpreter. "
                + (
                    "Unsupported syntax prevents a conclusion."
                    if consistent is None
                    else "The declared release families overlap."
                    if consistent
                    else "No supported stable release satisfies both declarations."
                ),
                "Review both declarations together; preserve supported versions and project tests.",
                "Rerun devflight check before selecting an interpreter.",
                ROLLBACK,
                ".python-version",
            )
        )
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
    # An engines entry constrains the selected manager; it does not select every
    # manager listed by a package or make an unused tool a prerequisite.
    for selected_manager in LOCKFILES:
        if selected_manager in required and selected_manager in engines:
            requirement_check(
                selected_manager,
                engines[selected_manager],
                "package.json#engines." + selected_manager,
            )
    if manager_requirement is not None and manager in engines:
        compatible = pins_compatible(manager, manager_requirement, engines[manager])
        report.findings.append(
            Finding(
                "consistency.engines.packageManager",
                "unknown" if compatible is None else ("pass" if compatible else "fail"),
                "Package manager pin and engine consistency",
                "Compared packageManager with its matching engines entry independently "
                "of the installed manager. "
                + (
                    "Unsupported syntax prevents a conclusion."
                    if compatible is None
                    else "The declared release families overlap."
                    if compatible
                    else "No supported stable release satisfies both declarations."
                ),
                "Review the manager pin and matching engine range with the maintainers.",
                "Rerun declaration checks before selecting or installing a manager.",
                ROLLBACK,
                "package.json",
            )
        )
    for name, content in node_pins:
        if content is not None:
            requirement_check("node", content.strip(), name, pin=True)
            if "node" in engines:
                consistent = pins_compatible("node", content.strip(), engines["node"])
                report.findings.append(
                    Finding(
                        "consistency.node." + name,
                        "unknown" if consistent is None else ("pass" if consistent else "fail"),
                        "Node declaration consistency",
                        "Compared the numeric pin with package.json#engines.node "
                        "independently of the installed runtime. "
                        + (
                            "Unsupported syntax prevents a conclusion."
                            if consistent is None
                            else "The declared release families overlap."
                            if consistent
                            else "No supported stable release satisfies both declarations."
                        ),
                        "Review the pin and engines.node together with the project maintainers.",
                        "Rerun devflight check before selecting a runtime.",
                        ROLLBACK,
                        name,
                    )
                )
    if all(content is not None for _, content in node_pins):
        first, second = (content.strip() for _, content in node_pins)
        valid = all(compare("node", "0.0.0", pin, pin=True) is not None for pin in (first, second))
        overlap = pins_compatible("node", first, second) if valid else None
        report.findings.append(
            Finding(
                "consistency.node-pins",
                "unknown" if overlap is None else ("pass" if overlap else "fail"),
                "Node version pin consistency",
                "Compared .nvmrc and .node-version as numeric release families. "
                + (
                    "Unsupported syntax prevents a conclusion."
                    if overlap is None
                    else "The declared families overlap."
                    if overlap
                    else "The declared families conflict."
                ),
                "Agree on a consistent Node pin policy before installing or selecting a runtime.",
                "Rerun devflight check and project tests after reviewing any change.",
                ROLLBACK,
                ".nvmrc",
            )
        )
    if manager_requirement is not None:
        requirement_check(manager, manager_requirement, "package.json#packageManager", pin=True)
    for declaration in dev_requirements:
        if declaration["tool"] == "node" and declaration["version"] is not None:
            for name, content in node_pins:
                if content is None:
                    continue
                compatible = pins_compatible("node", content.strip(), declaration["version"])
                status = (
                    "unknown"
                    if compatible is None
                    else "pass"
                    if compatible
                    else "warn"
                    if declaration["on_fail"] == "warn"
                    else "fail"
                )
                suffix = {".nvmrc": "nvmrc", ".node-version": "node-version"}[name]
                report.findings.append(
                    Finding(
                        "consistency.devengines.runtime." + suffix,
                        status,
                        "Node pin and contributor runtime consistency",
                        "Compared the numeric Node pin with devEngines.runtime independently "
                        "of the installed runtime. "
                        + (
                            "Unsupported syntax prevents a conclusion."
                            if compatible is None
                            else "The declared release families overlap."
                            if compatible
                            else "No supported stable release satisfies both declarations."
                        ),
                        "Review the pin, contributor runtime and onFail policy together.",
                        "Rerun declaration checks before selecting a Node runtime.",
                        ROLLBACK,
                        name,
                    )
                )
        if declaration["version"] is not None:
            requirement_check(
                declaration["tool"],
                declaration["version"],
                declaration["source"],
                mismatch_status="warn" if declaration["on_fail"] == "warn" else "fail",
            )
        else:
            observed = tools[declaration["tool"]]
            status = {
                "installed": "pass",
                "missing": "warn" if declaration["on_fail"] == "warn" else "fail",
                "unknown": "unknown",
            }[observed.status]
            report.findings.append(
                Finding(
                    "requirement." + declaration["source"],
                    status,
                    "devEngines tool requirement",
                    "The declaration requires a recognized tool name without a version range. "
                    "Availability is only verified when executable probes are enabled.",
                    "Review the project's contributor tooling policy.",
                    "Rerun the trusted tool checks.",
                    ROLLBACK,
                    "package.json",
                )
            )
    if (
        has_node
        and "node" not in engines
        and not any(v is not None for _, v in node_pins)
        and not any(r["tool"] == "node" for r in dev_requirements)
    ):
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
