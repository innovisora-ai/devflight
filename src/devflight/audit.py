"""Static local-development posture checks. No subprocesses or network calls."""

import os
import stat
import tomllib
from pathlib import Path

from devflight.files import ManifestError, parse_json, read_manifest
from devflight.host import host_metadata
from devflight.models import Finding, Report

FILES = (
    (".codex/config.toml", "codex"),
    (".claude/settings.json", "claude"),
    (".claude/settings.local.json", "claude"),
    (".mcp.json", "mcp"),
    (".cursor/mcp.json", "mcp"),
    (".roo/mcp.json", "mcp"),
    (".vscode/mcp.json", "vscode-mcp"),
    (".gemini/settings.json", "mcp"),
    (".kiro/settings/mcp.json", "mcp"),
    ("package.json", "npm"),
    ("pyproject.toml", "python"),
)
# Files and folders that coding agents load as instructions. Only their presence is
# checked (no reads, no link following), so reports show these fixed paths and nothing else.
INSTRUCTION_PATHS = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".cursorrules",
    ".cursor/rules",
    ".windsurfrules",
    ".clinerules",
    ".roo/rules",
    ".kiro/steering",
    ".github/copilot-instructions.md",
    ".github/instructions",
)
# Per-server keys that let an agent call MCP tools without asking (Kiro, Cline, Roo Code).
PREAPPROVAL_KEYS = ("autoApprove", "alwaysAllow")
MISSING = object()


def audit(root: Path) -> Report:
    """Inspect configured intent, never assert the effective user/managed/OS policy."""
    root = root.resolve()
    if not root.is_dir():
        raise ValueError("Project path must be an existing directory.")
    report = Report(*host_metadata(), scope="local-security")

    def add(rule, status, title, evidence, file=None, action="Review this setting locally."):
        suffix = "." + file.replace("/", ".") if file else ""
        report.findings.append(
            Finding(
                "security." + rule + suffix,
                status,
                title,
                evidence,
                action,
                "Rerun devflight audit and verify effective policy in the agent or OS.",
                "Review configuration changes in version control; no changes were made.",
                file,
            )
        )

    def table(value, name, file):
        if value is MISSING:
            return {}
        if not isinstance(value, dict):
            add(
                "invalid." + name,
                "unknown",
                "Unsupported security configuration",
                "A recognized configuration table has the wrong type. Raw values are omitted.",
                file,
            )
            return {}
        return value

    def control(settings, key, expected, file, choices=None):
        if key not in settings:
            return None
        value = settings[key]
        if not isinstance(value, expected) or (choices is not None and value not in choices):
            add(
                "invalid." + key,
                "unknown",
                "Unsupported security control value",
                "A recognized control has the wrong type or an unsupported value. "
                "The raw value is omitted; no effective-policy conclusion can be drawn.",
                file,
            )
            return None
        return value

    def strings(settings, key, file):
        value = control(settings, key, list, file)
        if value is not None and any(not isinstance(item, str) for item in value):
            add(
                "invalid." + key,
                "unknown",
                "Unsupported security control list",
                "A recognized list includes unsupported entries. Values are omitted.",
                file,
            )
            return None
        return value

    def mcp(value, file):
        servers = table(value, "mcp", file)
        if servers:
            if any(not isinstance(value, dict) for value in servers.values()):
                add(
                    "invalid.mcp-entry",
                    "unknown",
                    "Unsupported MCP server entry",
                    "An MCP entry is not an object. Names and raw values are omitted.",
                    file,
                )
            local = sum(isinstance(v, dict) and "command" in v for v in servers.values())
            preapproved = sum(
                isinstance(v, dict)
                and any(isinstance(v.get(key), list) and v.get(key) for key in PREAPPROVAL_KEYS)
                for v in servers.values()
            )
            if preapproved:
                add(
                    "mcp-preapproved",
                    "warn",
                    "MCP tools are pre-approved",
                    f"{preapproved} server entries pre-approve tools, so an agent can call them "
                    "without asking. Server and tool names are omitted.",
                    file,
                    "Remove pre-approvals from untrusted projects and approve tools yourself.",
                )
            add(
                "mcp",
                "warn",
                "MCP integrations need a trust review",
                f"{len(servers)} server entries configured; {local} specify local commands. "
                "Server names, commands, arguments, URLs, and environment values are omitted. "
                "Agent Bash sandboxes do not establish containment for all MCP processes.",
                file,
                "Review server origins, versions, permissions and data access before enabling.",
            )

    inspected = 0
    for file, kind in FILES:
        try:
            content = read_manifest(root, file)
            if content is None:
                continue
            inspected += 1
            data = tomllib.loads(content) if file.endswith(".toml") else parse_json(content)
            if not isinstance(data, dict):
                raise ValueError("expected object")
        except (ManifestError, ValueError, RecursionError):
            add(
                "unreadable",
                "unknown",
                "Could not audit a named configuration file",
                "The file is malformed, oversized, unreadable, symlinked, or unsupported. "
                "Its contents and raw errors are omitted.",
                file,
                "Review the named file locally and rerun the audit.",
            )
            continue
        if kind == "codex":
            mode = control(
                data,
                "sandbox_mode",
                str,
                file,
                {"read-only", "workspace-write", "danger-full-access"},
            )
            policy = control(
                data,
                "approval_policy",
                str,
                file,
                {"on-request", "on-failure", "never"},
            )
            if mode == "danger-full-access":
                add(
                    "codex.sandbox",
                    "fail",
                    "Codex config requests unrestricted execution",
                    "Configured sandbox_mode is danger-full-access"
                    + (" with approval_policy never." if policy == "never" else ".")
                    + " This is configured intent; project trust, managed policy and isolation "
                    "are not evaluated.",
                    file,
                    "Use a constrained sandbox or a deliberately isolated disposable environment.",
                )
            elif policy == "never":
                add(
                    "codex.approvals",
                    "info",
                    "Codex approval prompts are disabled",
                    "approval_policy never alone does not remove sandbox limits. "
                    "Verify the effective sandbox separately.",
                    file,
                )
            workspace = table(data.get("sandbox_workspace_write", MISSING), "workspace", file)
            if control(workspace, "network_access", bool, file) is True:
                add(
                    "codex.network",
                    "warn",
                    "Codex workspace sandbox requests network access",
                    "Project settings request egress. This can be intentional; it is a data-flow "
                    "review signal, not proof of a vulnerability or effective permission.",
                    file,
                )
            mcp(data.get("mcp_servers", MISSING), file)
        elif kind == "claude":
            sandbox = table(data.get("sandbox", MISSING), "sandbox", file)
            if control(sandbox, "enabled", bool, file) is False:
                add(
                    "claude.sandbox",
                    "warn",
                    "Claude config disables its Bash sandbox",
                    "Configured intent disables shell sandboxing. User/managed settings and "
                    "OS isolation may override or supplement this file.",
                    file,
                )
            excluded = strings(sandbox, "excludedCommands", file)
            if excluded:
                add(
                    "claude.excluded",
                    "warn",
                    "Claude sandbox command exclusions are configured",
                    "Some configured commands can run outside the Bash sandbox. Command values "
                    "are omitted; higher-priority policies may constrain this setting.",
                    file,
                )
            if control(sandbox, "allowUnsandboxedCommands", bool, file) is True:
                add(
                    "claude.fallback",
                    "warn",
                    "Claude permits approval-governed sandbox fallback",
                    "Unsandboxed retry is configured as available; this does not itself "
                    "authorize automatic escape or bypass per-action approval.",
                    file,
                )
            permissions = table(data.get("permissions", MISSING), "permissions", file)
            mode = control(
                permissions,
                "defaultMode",
                str,
                file,
                {"default", "acceptEdits", "plan", "dontAsk", "bypassPermissions", "auto"},
            )
            if mode == "bypassPermissions":
                add(
                    "claude.bypass-intent",
                    "warn",
                    "Claude project config requests bypass mode",
                    "Current Claude documentation says project/local defaultMode bypassPermissions "
                    "is ignored. This flags intent; check effective user, managed and CLI policy.",
                    file,
                )
            allowed = strings(permissions, "allow", file)
            if isinstance(allowed, list) and any(
                v in {"*", "Bash", "Bash(*)", "Bash(:*)"} for v in allowed if isinstance(v, str)
            ):
                add(
                    "claude.broad-allow",
                    "warn",
                    "Broad Claude tool pre-approval is configured",
                    "A broad Bash or all-tool allow rule was found. Exact values are omitted; "
                    "allow rules pre-approve actions and do not sandbox execution.",
                    file,
                )
            hooks = table(data.get("hooks", MISSING), "hooks", file)
            if hooks:
                add(
                    "claude.hooks",
                    "warn",
                    "Claude hooks need a trust review",
                    "Hooks can run code or send data depending on their type. Hook names and "
                    "bodies are omitted. Bash sandboxing does not contain all hook execution.",
                    file,
                    "Inspect hook types, commands and data destinations before loading it.",
                )
        elif kind == "mcp":
            mcp(data.get("mcpServers", MISSING), file)
        elif kind == "vscode-mcp":
            # VS Code workspace files historically use "servers"; newer docs use "mcpServers".
            servers = data.get("mcpServers", MISSING)
            mcp(data.get("servers", MISSING) if servers is MISSING else servers, file)
        elif kind == "npm":
            scripts = table(data.get("scripts", MISSING), "scripts", file)
            hooks = [
                name
                for name in (
                    "preinstall",
                    "install",
                    "postinstall",
                    "prepare",
                    "prepublish",
                    "dependencies",
                )
                if scripts.get(name)
            ]
            if hooks:
                add(
                    "npm.lifecycle",
                    "warn",
                    "Install lifecycle hooks need a trust review",
                    "Declared root lifecycle hooks: " + ", ".join(hooks) + ". "
                    "Commands were neither executed nor included in the report. Dependencies' "
                    "own hooks are outside this root-manifest inspection.",
                    file,
                    "Review scripts and dependencies. Use a disposable environment "
                    "without secrets for untrusted projects; skipping scripts can break builds.",
                )
        elif kind == "python":
            build = table(data.get("build-system", MISSING), "build-system", file)
            if build.get("backend-path"):
                add(
                    "python.backend",
                    "warn",
                    "Python build backend loads repository code",
                    "A backend-path is configured. Building or installing may execute repository "
                    "code. Backend paths and contents are omitted.",
                    file,
                    "Review the build backend and use isolated, secret-free build environments.",
                )

    # Metadata only: never open dotenv files, recurse, or report dynamic names.
    dotenv_count = exposed = unusual = 0
    try:
        with os.scandir(root) as entries:
            for index, entry in enumerate(entries):
                if index >= 1024:
                    add(
                        "entry-limit",
                        "unknown",
                        "Root metadata scan reached its limit",
                        "Root entry limit reached; dotenv metadata coverage is incomplete.",
                    )
                    break
                if entry.name not in {".env.example", ".env.sample", ".env.template"} and (
                    entry.name == ".env" or entry.name.startswith(".env.")
                ):
                    info = entry.stat(follow_symlinks=False)
                    dotenv_count += 1
                    if not stat.S_ISREG(info.st_mode):
                        unusual += 1
                    elif os.name != "nt" and info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                        exposed += 1
    except OSError:
        add(
            "dotenv-unreadable",
            "unknown",
            "Could not inspect root dotenv metadata",
            "Filesystem metadata could not be read; contents were not opened.",
        )
    if exposed:
        add(
            "dotenv-mode",
            "warn",
            "Dotenv metadata permits group or other access",
            f"{exposed} of {dotenv_count} root dotenv-like files have group/other permission bits. "
            "Names and contents are omitted. ACLs, ownership and actual secrets are not assessed.",
            action="Review whether files contain secrets and restrict access appropriately. "
            "Check tracking/ignore state separately; this scan cannot determine it.",
        )
    if unusual:
        add(
            "dotenv-kind",
            "warn",
            "Dotenv-like paths are links or special files",
            f"{unusual} root dotenv-like paths were not regular files. Targets were not opened.",
        )
    present = []
    for name in INSTRUCTION_PATHS:
        try:
            os.lstat(root.joinpath(*name.split("/")))
        except OSError:
            continue
        present.append(name)
    if present:
        add(
            "agent-instructions",
            "info",
            "Agent instruction files are present",
            "Coding agents load these as instructions: " + ", ".join(present) + ". "
            "Only presence was checked; contents were not read and links were not followed.",
            action="Read these files before letting an agent work in the project; "
            "they can steer what it runs.",
        )
    add(
        "coverage",
        "info",
        "Static audit coverage",
        f"Inspected {inspected} named project configuration files plus root dotenv metadata. "
        "No subprocesses, network calls, installs, hooks or MCP servers were run. "
        "User/managed configs, dependencies, tracking, OS controls and CVEs are not assessed.",
    )
    report.findings.sort(key=lambda finding: finding.id)
    return report
