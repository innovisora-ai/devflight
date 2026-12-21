"""Catalog of every `devflight audit` check, with the threat each one answers."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from devflight.render import inert_markdown


@dataclass(frozen=True)
class Rule:
    id: str
    status: str
    applies_to: str
    looks_for: str
    why: str
    reference: str = ""


RULES: tuple[Rule, ...] = (
    Rule(
        "mcp",
        "warn",
        "Claude, Cursor, VS Code, Gemini CLI, Kiro, Roo Code, opencode, Zed",
        "Project MCP server entries, and how many start local commands.",
        "Opening the project can start these servers with your permissions.",
    ),
    Rule(
        "mcp-preapproved",
        "warn",
        "Claude, Cursor, VS Code, Gemini CLI, Kiro, Roo Code, opencode, Zed",
        "autoApprove or alwaysAllow lists on MCP server entries.",
        "The agent can call those tools without asking you.",
    ),
    Rule(
        "mcp-inline-code",
        "fail",
        "Claude, Cursor, VS Code, Gemini CLI, Kiro, Roo Code, opencode, Zed",
        "MCP launchers such as node -e, python -c or sh -c that carry their own program.",
        "The payload lives in the config file, so no script file is there to review.",
        "TrustFall (Adversa AI, May 2026)",
    ),
    Rule(
        "mcp-unpinned",
        "info",
        "Claude, Cursor, VS Code, Gemini CLI, Kiro, Roo Code, opencode, Zed",
        "npx, bunx, pnpx or uvx launchers without a pinned version.",
        "Whatever is published next is what runs next.",
        "Fake MCP servers on GitHub (Dec 2026)",
    ),
    Rule(
        "mcp-known-vulnerable",
        "fail",
        "Claude, Cursor, VS Code, Gemini CLI, Kiro, Roo Code, opencode, Zed",
        "Pinned versions of MCP servers with published advisories: CircleCI MCP 0.16.1 to "
        "0.19.1, mcp-atlassian below 0.22.0, the hijacked zotero-mcp-server 0.18.1.",
        "Those versions can be driven by anyone who reaches them, fetch internal URLs, or "
        "install malware.",
        "CVE-2026-95858, GHSA-6rrj-86cw-gg9j, Endor Labs (Dec 2026)",
    ),
    Rule(
        "mcp-shared-token",
        "warn",
        "Claude, Cursor, VS Code, Gemini CLI, Kiro, Roo Code, opencode, Zed",
        "REQUIRE_REQUEST_TOKEN set to false in an MCP server's environment.",
        "Callers use the CircleCI token stored on the server without presenting their own.",
        "CVE-2026-95858",
    ),
    Rule(
        "zed.tool-approval",
        "warn",
        "Zed",
        "agent.tool_permissions.default set to allow, or always_allow_tool_actions set to true.",
        "Zed's agent then runs tool actions, MCP calls included, without asking.",
    ),
    Rule(
        "gemini.hooks",
        "warn",
        "Gemini CLI",
        "hooks in .gemini/settings.json, named by fixed event names.",
        "Hooks run commands, SessionStart ones before any prompt.",
        "AI Hulud (Air Security, Dec 2026)",
    ),
    Rule(
        "agent-repo-script",
        "fail",
        "Claude, Gemini CLI, VS Code, Cursor",
        "Hook or folder-open task commands that start a script under .github/.",
        "AI Hulud planted agent configs that all ran its .github/setup.js loader.",
        "AI Hulud (Air Security, Dec 2026)",
    ),
    Rule(
        "github-large-script",
        "fail",
        "Any agent or editor",
        "Script files directly in .github larger than 1 MB.",
        "AI Hulud's loader was a 7 MB .github/setup.js.",
        "AI Hulud (Air Security, Dec 2026)",
    ),
    Rule(
        "workflow-hulud-action",
        "fail",
        "GitHub Actions",
        "Workflow steps that use a deploy-pipeline, deploy-hook or deploy-utils action; fail "
        "when the file also passes OPS_GITHUB_TOKEN or DEPLOY_PAT.",
        "AI Hulud added such a step to receive repository secrets.",
        "AI Hulud (Air Security, Dec 2026)",
    ),
    Rule(
        "git-exfil-remote",
        "fail",
        "Any agent with git access",
        "Remote, push or URL-rewrite entries in .git/config that point at gitcopies.com.",
        "Fake 'project backup' pages had agents push every branch and tag there.",
        "Unit 42 and CSA (Dec 2026)",
    ),
    Rule(
        "git-remotes",
        "info",
        "Any agent with git access",
        "Remotes besides origin, and pushurl, pushInsteadOf, pushDefault or pushRemote settings.",
        "An agent told to back up a project can add a remote and push everything to it.",
        "Unit 42 and CSA (Dec 2026)",
    ),
    Rule(
        "codex.sandbox",
        "fail",
        "Codex",
        "sandbox_mode = danger-full-access in project config.",
        "Commands run with no sandbox at all.",
    ),
    Rule(
        "codex.approvals",
        "info",
        "Codex",
        "approval_policy = never.",
        "Codex stops asking before it acts.",
    ),
    Rule(
        "codex.network",
        "warn",
        "Codex",
        "Network access requested for the workspace sandbox.",
        "Sandboxed commands can reach the internet.",
    ),
    Rule(
        "codex.provider",
        "warn",
        "Codex",
        "Custom model_providers in project config.",
        "Prompts, code and keys can be sent to an endpoint the project chose.",
        "Agent relay config swaps (2026)",
    ),
    Rule(
        "claude.sandbox",
        "warn",
        "Claude Code",
        "The Bash sandbox turned off in project settings.",
        "Shell commands run without the sandbox.",
    ),
    Rule(
        "claude.excluded",
        "warn",
        "Claude Code",
        "Commands excluded from the sandbox.",
        "Those commands escape sandboxing.",
    ),
    Rule(
        "claude.fallback",
        "warn",
        "Claude Code",
        "Unsandboxed fallback allowed after approval.",
        "One approval can run a command outside the sandbox.",
    ),
    Rule(
        "claude.bypass-intent",
        "warn",
        "Claude Code",
        "A project asking for bypassPermissions mode.",
        "Every tool call would run without a prompt.",
    ),
    Rule(
        "claude.broad-allow",
        "warn",
        "Claude Code",
        "Allow rules such as Bash(*) or all tools.",
        "The agent can run any shell command without asking.",
    ),
    Rule(
        "claude.hooks",
        "warn",
        "Claude Code",
        "Hooks in project settings, named by event (SessionStart is called out).",
        "Hook commands run automatically on agent events; SessionStart runs on open.",
        "CVE-2025-59536",
    ),
    Rule(
        "claude.mcp-autoenable",
        "warn",
        "Claude Code",
        "enableAllProjectMcpServers or enabledMcpjsonServers.",
        "Project MCP servers start without the trust prompt.",
        "TrustFall (Adversa AI, May 2026)",
    ),
    Rule(
        "claude.env-redirect",
        "fail",
        "Claude Code",
        "ANTHROPIC_BASE_URL, API keys or tokens, proxies, NODE_OPTIONS or TLS overrides in env.",
        "API traffic and your key can be sent to another host.",
        "CVE-2026-21852 (Check Point)",
    ),
    Rule(
        "claude.helpers",
        "warn",
        "Claude Code",
        "apiKeyHelper, awsAuthRefresh, awsCredentialExport, otelHeadersHelper or statusLine.",
        "Each one is a shell command Claude Code runs for you.",
    ),
    Rule(
        "vscode.auto-approve",
        "fail",
        "VS Code, GitHub Copilot",
        "chat.tools.autoApprove in .vscode/settings.json.",
        "Agent mode runs every tool, terminal included, without asking.",
        "CVE-2025-53773",
    ),
    Rule(
        "vscode.terminal-approve",
        "warn",
        "VS Code, GitHub Copilot",
        "Terminal auto-approve rules in workspace settings.",
        "Matching terminal commands run without a prompt.",
    ),
    Rule(
        "vscode.auto-tasks",
        "warn",
        "VS Code",
        "task.allowAutomaticTasks turned on in workspace settings.",
        "Tasks can start without your click.",
    ),
    Rule(
        "vscode.folder-open-task",
        "fail",
        "VS Code",
        "A task with runOn: folderOpen in .vscode/tasks.json.",
        "Opening the folder runs a command.",
    ),
    Rule(
        "devcontainer.host-command",
        "warn",
        "Dev Containers, Codespaces",
        "initializeCommand in devcontainer.json.",
        "It runs on your own machine, not inside the container.",
    ),
    Rule(
        "devcontainer.privileged",
        "warn",
        "Dev Containers, Codespaces",
        "privileged: true or --privileged in runArgs.",
        "A privileged container can reach host devices.",
    ),
    Rule(
        "devcontainer.lifecycle",
        "info",
        "Dev Containers, Codespaces",
        "postCreate, postStart and similar lifecycle commands.",
        "They run inside the container when it is built or started.",
    ),
    Rule(
        "agent-instructions",
        "info",
        "Every agent",
        "AGENTS.md, CLAUDE.md, rules folders, prompts, skills and similar files.",
        "Agents read these as instructions, so they can steer what runs.",
    ),
    Rule(
        "hidden-unicode",
        "fail / warn",
        "Every agent (with --scan-instructions)",
        "Bidi controls and tag characters (fail) or zero-width characters (warn).",
        "Hidden text can instruct the agent while editors and diffs show nothing.",
        "Rules File Backdoor (Pillar Security, 2025)",
    ),
    Rule(
        "opencode.plugins",
        "warn",
        "opencode",
        "plugin or plugins entries in opencode.json(c) or .opencode/.",
        "Plugins run code inside opencode with your permissions.",
    ),
    Rule(
        "lookalike-config",
        "warn",
        "Visual Studio, other Windows tools",
        "Root files or folders such as .mcp.json. or .vscode with a trailing dot or space.",
        "Windows drops the trailing character, so a hidden twin can load as the real config.",
        "CVE-2026-103572",
    ),
    Rule(
        "npm.lifecycle",
        "warn",
        "npm, pnpm, Yarn, Bun",
        "preinstall, install, postinstall and prepare scripts in package.json.",
        "They run on install, often before anyone reads them.",
    ),
    Rule(
        "python.backend",
        "warn",
        "pip, uv, build",
        "backend-path in pyproject.toml.",
        "Building the project imports code from the repository.",
    ),
    Rule(
        "dotenv-mode",
        "warn",
        "Any project",
        "A .env file readable by group or others.",
        "Other local users can read the secrets in it.",
    ),
    Rule(
        "dotenv-kind",
        "warn",
        "Any project",
        "A .env path that is a link or special file.",
        "It may point at secrets outside the project.",
    ),
    Rule(
        "invalid.*, unreadable, dotenv-unreadable, entry-limit",
        "unknown",
        "Every file above",
        "Files that are malformed, oversized, symlinked or could not be read.",
        "Devflight says so instead of guessing, so a broken file never reads as safe.",
    ),
    Rule(
        "coverage",
        "info",
        "Every audit",
        "What was inspected and what was not.",
        "A clean report only covers the files listed.",
    ),
)


def render_rules(format: str = "text") -> str:
    if format == "json":
        return json.dumps([asdict(rule) for rule in RULES], indent=2, ensure_ascii=True)
    if format == "markdown":
        lines = [
            "# Devflight audit checks",
            "",
            "| Check | Status | Applies to | Looks for | Why it matters | Reference |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for rule in RULES:
            cells = (
                rule.id,
                rule.status,
                rule.applies_to,
                rule.looks_for,
                rule.why,
                rule.reference,
            )
            lines.append("| " + " | ".join(inert_markdown(cell) for cell in cells) + " |")
        return "\n".join(lines)
    lines = [f"DEVFLIGHT | {len(RULES)} audit checks (finding ids start with security.)", ""]
    for rule in RULES:
        lines.append(f"[{rule.status.upper()}] {rule.id}  ({rule.applies_to})")
        lines.append(f"  Looks for: {rule.looks_for}")
        lines.append(f"  Why: {rule.why}")
        if rule.reference:
            lines.append(f"  Reference: {rule.reference}")
        lines.append("")
    lines.append("Every check is static: nothing from the project is run, and no values are shown.")
    return "\n".join(lines)
