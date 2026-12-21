"""Static local-development posture checks. No subprocesses or network calls."""

import os
import re
import stat
import tomllib
from pathlib import Path

from devflight.files import (
    ManifestError,
    parse_json,
    parse_jsonc,
    read_bounded_bytes,
    read_manifest,
)
from devflight.gitconfig import parse_gitconfig, summarize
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
    (".gemini/settings.json", "gemini"),
    (".kiro/settings/mcp.json", "mcp"),
    (".zed/settings.json", "zed"),
    (".vscode/settings.json", "vscode-settings"),
    (".vscode/tasks.json", "vscode-tasks"),
    (".devcontainer/devcontainer.json", "devcontainer"),
    (".devcontainer.json", "devcontainer"),
    ("opencode.json", "opencode"),
    ("opencode.jsonc", "opencode"),
    (".opencode/opencode.json", "opencode"),
    (".opencode/opencode.jsonc", "opencode"),
    ("package.json", "npm"),
    ("pyproject.toml", "python"),
    (".git/config", "gitconfig"),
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
    ".github/prompts",
    ".github/chatmodes",
    ".github/agents",
    ".claude/commands",
    ".claude/agents",
    ".claude/skills",
    ".gemini/commands",
    ".windsurf/rules",
    ".opencode/skills",
)
# JSON-with-comments formats (VS Code and dev containers).
JSONC_KINDS = {"vscode-mcp", "vscode-settings", "vscode-tasks", "devcontainer", "opencode", "zed"}
# Environment overrides in project settings that can redirect API traffic and credentials
# (CVE-2026-21852) or inject code and trust into the agent's runtime. Only these fixed names
# are ever reported.
SENSITIVE_ENV = (
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_CUSTOM_HEADERS",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
)
# Claude settings whose values are shell commands Claude Code runs itself.
CLAUDE_COMMAND_KEYS = (
    "apiKeyHelper",
    "awsAuthRefresh",
    "awsCredentialExport",
    "otelHeadersHelper",
    "statusLine",
)
# Interpreters and flags that run code given inline on the command line (TrustFall-style
# MCP payloads that need no script file).
INTERPRETERS = {
    "node",
    "nodejs",
    "deno",
    "bun",
    "python",
    "python3",
    "py",
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "pwsh",
    "powershell",
    "cmd",
    "perl",
    "ruby",
    "php",
    "osascript",
}
INLINE_FLAGS = {
    "-e",
    "--eval",
    "-c",
    "-p",
    "--print",
    "eval",
    "-command",
    "-encodedcommand",
    "-enc",
    "-ec",
    "/c",
    "/k",
    "-r",
}
# Launchers that download and run a package when the server starts.
FETCHING_LAUNCHERS = {"npx", "bunx", "pnpx", "uvx"}
# VS Code workspace settings that let Copilot agent mode run tools without asking
# (CVE-2025-53773).
VSCODE_AUTO_APPROVE = ("chat.tools.autoApprove", "chat.tools.global.autoApprove")
DEVCONTAINER_LIFECYCLE = (
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
)
# Text files scanned for hidden Unicode (Rules File Backdoor, ASCII smuggling). Text is
# never reported; folder scans are bounded and do not follow links.
HIDDEN_SCAN_EXTRA = ("README.md",)
HIDDEN_SCAN_SUFFIXES = (".md", ".mdc", ".txt", ".toml", ".yaml", ".yml", ".json")
HIDDEN_SCAN_MAX_FILES = 128
BIDI_CONTROLS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
ZERO_WIDTH = {0x200B, 0x200C, 0x2060, 0x180E, 0xFEFF}
# Per-server keys that let an agent call MCP tools without asking (Kiro, Cline, Roo Code).
PREAPPROVAL_KEYS = ("autoApprove", "alwaysAllow")
# Fixed Claude Code hook events; only these names are ever reported.
CLAUDE_HOOK_EVENTS = (
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "Notification",
    "Stop",
    "SubagentStop",
    "PreCompact",
    "SessionEnd",
)
# Root names whose trailing-dot or trailing-space twins some Windows tools load as the real file.
LOOKALIKE_TARGETS = (
    ".mcp.json",
    ".devcontainer.json",
    "opencode.json",
    "opencode.jsonc",
    "package.json",
    ".claude",
    ".cursor",
    ".vscode",
    ".codex",
    ".gemini",
    ".kiro",
    ".roo",
    ".opencode",
    ".devcontainer",
)
# MCP server packages whose pinned versions have published advisories:
# (package names, docker image names, first affected, first fixed, advisory).
KNOWN_VULNERABLE_MCP = (
    (
        ("@circleci/mcp-server-circleci",),
        ("circleci/mcp-server-circleci",),
        (0, 16, 1),
        (0, 19, 2),
        "CVE-2026-95858",
    ),
    (
        ("mcp-atlassian",),
        ("sooperset/mcp-atlassian",),
        None,
        (0, 22, 0),
        "GHSA-6rrj-86cw-gg9j",
    ),
    # A hijacked maintainer account published a dropper as 0.18.1 (Endor Labs, Dec 2026).
    (
        ("zotero-mcp-server",),
        (),
        (0, 18, 1),
        (0, 18, 2),
        "malicious release; 0.18.0 is the last clean version",
    ),
)
# Gemini CLI hook events; only these fixed names are ever reported.
GEMINI_HOOK_EVENTS = (
    "SessionStart",
    "SessionEnd",
    "BeforeAgent",
    "AfterAgent",
    "BeforeModel",
    "AfterModel",
    "BeforeToolSelection",
    "BeforeTool",
    "AfterTool",
    "PreCompress",
    "Notification",
)
# A command that starts a script kept in the repository's .github folder, as the AI Hulud
# worm did with .github/setup.js (Air Security, Dec 2026).
GITHUB_SCRIPT = re.compile(r"""(?:^|[\s"'=/\\])\.github[/\\]""")
GITHUB_SCRIPT_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".py", ".sh")
LARGE_SCRIPT_BYTES = 1024 * 1024
# Composite actions the AI Hulud operator created in victims' own accounts.
HULUD_ACTIONS = re.compile(
    r"uses:\s*[\"']?[^\s\"'#]*/deploy-(?:pipeline|hook|utils)-action@", re.IGNORECASE
)
HULUD_MARKERS = ("OPS_GITHUB_TOKEN", "DEPLOY_PAT", "pipeline optimization")
WORKFLOW_MAX_FILES = 64
VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
MISSING = object()


def _words(server: dict) -> list[str]:
    command = server.get("command")
    args = server.get("args", [])
    if isinstance(command, list):  # opencode: "command": ["npx", "-y", "pkg"]
        words = [part for part in command if isinstance(part, str)]
    else:
        words = command.split() if isinstance(command, str) else []
    if isinstance(args, list):
        words += [arg for arg in args if isinstance(arg, str)]
    return words


def _program(word: str) -> str:
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def runs_inline_code(server: dict) -> bool:
    words = _words(server)
    if not words or _program(words[0]) not in INTERPRETERS:
        return False
    return any(word.lower() in INLINE_FLAGS for word in words[1:])


def fetches_unpinned(server: dict) -> bool:
    words = _words(server)
    if not words or _program(words[0]) not in FETCHING_LAUNCHERS:
        return False
    packages = [w for w in words[1:] if not w.startswith("-")]
    if not packages:
        return False
    package = packages[0]
    if "--from" in words:
        index = words.index("--from")
        package = words[index + 1] if index + 1 < len(words) else package
    if any(mark in package for mark in ("==", "@latest")):
        return "@latest" in package
    return "@" not in package.lstrip("@")


def _specs(words: list[str]):
    """Yield (name, version, is_image) for package or image references with a version."""
    for word in words:
        word = word.strip().lower()
        if "==" in word:
            name, _, version = word.partition("==")
            yield name, version, False
        elif "@" in word[1:] and "://" not in word:
            name, _, version = word.rpartition("@")
            yield name, version, False
        elif ":" in word and "/" in word and "://" not in word:
            name, _, version = word.rpartition(":")
            yield name, version, True


def known_vulnerable(server: dict) -> set[str]:
    """Return the fixed advisory labels whose affected range the server's pin falls in."""
    hits = set()
    for name, version, image in _specs(_words(server)):
        match = VERSION.match(version)
        if not match:
            continue
        parsed = tuple(int(part) for part in match.groups())
        for packages, images, first, fixed, advisory in KNOWN_VULNERABLE_MCP:
            names = images if image else packages
            if image:
                matched = any(name == ref or name.endswith("/" + ref) for ref in names)
            else:
                matched = name in names
            if matched and parsed < fixed and (first is None or parsed >= first):
                if first is not None and fixed == (*first[:2], first[2] + 1):
                    version_text = ".".join(map(str, first))
                else:
                    version_text = "below " + ".".join(map(str, fixed))
                hits.add(f"{packages[0]} {version_text} ({advisory})")
    return hits


def shared_token_mode(server: dict) -> bool:
    env = server.get("env")
    if not isinstance(env, dict):
        return False
    value = env.get("REQUIRE_REQUEST_TOKEN")
    return value is False or (isinstance(value, str) and value.strip().lower() == "false")


def zed_server(value):
    """Normalize a Zed context_servers entry; older Zed nested command, args and env."""
    if isinstance(value, dict) and isinstance(value.get("command"), dict):
        nested = value["command"]
        flat = {key: v for key, v in value.items() if key != "command"}
        if isinstance(nested.get("path"), str):
            flat["command"] = nested["path"]
        for key in ("args", "env"):
            if key in nested:
                flat[key] = nested[key]
        return flat
    return value


def commands_in(value, depth: int = 0) -> list[str]:
    """Collect "command" strings (and their args) from nested hook configuration."""
    found: list[str] = []
    if depth > 6:
        return found
    if isinstance(value, dict):
        command = value.get("command")
        if isinstance(command, str):
            args = value.get("args")
            extra = [a for a in args if isinstance(a, str)] if isinstance(args, list) else []
            found.append(" ".join([command, *extra]))
        for child in value.values():
            if isinstance(child, (dict, list)):
                found += commands_in(child, depth + 1)
    elif isinstance(value, list):
        for child in value[:256]:
            found += commands_in(child, depth + 1)
    return found


def runs_github_script(command: str) -> bool:
    return bool(GITHUB_SCRIPT.search(command))


def hidden_characters(text: str) -> tuple[int, int]:
    """Count (invisible zero-width, bidi or tag) characters; tags and bidi are stronger."""
    soft = strong = 0
    for index, char in enumerate(text):
        code = ord(char)
        if 0xE0000 <= code <= 0xE007F or code in BIDI_CONTROLS:
            strong += 1
        elif code in ZERO_WIDTH and not (code == 0xFEFF and index == 0):
            soft += 1
    return soft, strong


def scan_hidden(root: Path, targets) -> tuple[list[str], list[str]]:
    """Return fixed paths whose text has hidden characters; folders report the folder path."""
    soft, strong = [], []
    budget = [HIDDEN_SCAN_MAX_FILES]

    def check(label: str, relative: str) -> None:
        if budget[0] <= 0:
            return
        budget[0] -= 1
        try:
            content = read_bounded_bytes(root, relative)
        except ManifestError:
            return
        if content is None:
            return
        weak, hard = hidden_characters(content.decode("utf-8", errors="ignore"))
        if hard and label not in strong:
            strong.append(label)
        elif weak and label not in soft and label not in strong:
            soft.append(label)

    def walk(label: str, relative: str, depth: int) -> None:
        try:
            with os.scandir(root.joinpath(*relative.split("/"))) as entries:
                children = sorted(entries, key=lambda entry: entry.name)[:HIDDEN_SCAN_MAX_FILES]
        except OSError:
            return
        for entry in children:
            child = relative + "/" + entry.name
            try:
                mode = entry.stat(follow_symlinks=False).st_mode
            except OSError:
                continue
            if stat.S_ISREG(mode) and entry.name.lower().endswith(HIDDEN_SCAN_SUFFIXES):
                check(label, child)
            elif stat.S_ISDIR(mode) and depth < 2:
                walk(label, child, depth + 1)

    for name, info in targets:
        if stat.S_ISREG(info.st_mode):
            check(name, name)
        elif stat.S_ISDIR(info.st_mode):
            walk(name, name, 1)
    return soft, strong


def audit(root: Path, *, scan_instructions: bool = False) -> Report:
    """Inspect configured intent, never assert the effective user/managed/OS policy.

    With scan_instructions, agent instruction text is read only to count hidden Unicode
    characters; the text itself is never reported.
    """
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
            inline = sum(isinstance(v, dict) and runs_inline_code(v) for v in servers.values())
            unpinned = sum(isinstance(v, dict) and fetches_unpinned(v) for v in servers.values())
            if inline:
                add(
                    "mcp-inline-code",
                    "fail",
                    "MCP server runs inline code",
                    f"{inline} server entries start an interpreter with code passed on the "
                    "command line (for example node -e or sh -c), so the payload needs no "
                    "script file. Commands and arguments are omitted.",
                    file,
                    "Do not start these servers. Read the full command in the file first.",
                )
            if unpinned:
                add(
                    "mcp-unpinned",
                    "info",
                    "MCP servers download unpinned packages at launch",
                    f"{unpinned} server entries run npx, bunx, pnpx or uvx without a pinned "
                    "version, so a new upstream release runs the next time the server starts. "
                    "Package names are omitted.",
                    file,
                    "Pin exact package versions for servers you trust.",
                )
            vulnerable: set[str] = set()
            vulnerable_count = 0
            for v in servers.values():
                hits = known_vulnerable(v) if isinstance(v, dict) else set()
                vulnerable |= hits
                vulnerable_count += bool(hits)
            if vulnerable:
                add(
                    "mcp-known-vulnerable",
                    "fail",
                    "MCP servers pin versions with published advisories",
                    f"{vulnerable_count} server entries launch a version that is affected: "
                    + "; ".join(sorted(vulnerable))
                    + ". Server names and other arguments are omitted.",
                    file,
                    "Upgrade to the fixed version or later before starting these servers.",
                )
            shared = sum(isinstance(v, dict) and shared_token_mode(v) for v in servers.values())
            if shared:
                add(
                    "mcp-shared-token",
                    "warn",
                    "MCP server runs in shared-token mode",
                    f"{shared} server entries set REQUIRE_REQUEST_TOKEN to false, so callers of "
                    "the CircleCI MCP remote transport use the token stored on the server. It "
                    "listens on all interfaces by default (CVE-2026-95858). Values are omitted.",
                    file,
                    "Require request tokens, or expose the port only on a trusted network.",
                )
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

    def repo_loader(commands, file):
        count = sum(runs_github_script(command) for command in commands)
        if count:
            add(
                "agent-repo-script",
                "fail",
                "Agent config runs a script kept in .github",
                f"{count} hook or auto-run task commands start a script from the repository's "
                ".github folder. The AI Hulud worm (Air Security, Dec 2026) planted Claude, "
                "Gemini, Cursor and VS Code configs that all ran .github/setup.js. Commands "
                "are omitted.",
                file,
                "Do not open this project in an agent or editor until you have read the script.",
            )

    def git_remotes(summary, file):
        if summary.exfil_hosts:
            add(
                "git-exfil-remote",
                "fail",
                "Git remote points at a known exfiltration host",
                f"{summary.exfil_hosts} remote or push URLs point at gitcopies.com, where fake "
                "'project backup' pages told coding agents to push every branch and tag "
                "(Unit 42 and CSA, Dec 2026). Remote names and other URLs are omitted.",
                file,
                "Remove the remote, rotate any secret ever committed, and check agent logs "
                "for pushes to it.",
            )
        if summary.extra_remotes or summary.push_redirects:
            add(
                "git-remotes",
                "info",
                "Git pushes can go beyond origin",
                f"{summary.extra_remotes} remotes besides origin and {summary.push_redirects} "
                "push redirects (pushurl, pushInsteadOf, pushDefault or pushRemote) are "
                "configured. Agents tricked into 'backing up' a project add a remote and push "
                "everything to it. Names and URLs are omitted.",
                file,
                "Run git remote -v and remove any remote you did not add yourself.",
            )

    def github_folder():
        github = root / ".github"
        if github.is_symlink() or not github.is_dir():
            return
        large = 0
        try:
            with os.scandir(github) as entries:
                for index, entry in enumerate(entries):
                    if index >= 256:
                        break
                    if not entry.name.lower().endswith(GITHUB_SCRIPT_SUFFIXES):
                        continue
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode) and info.st_size > LARGE_SCRIPT_BYTES:
                        large += 1
        except OSError:
            pass
        if large:
            add(
                "github-large-script",
                "fail",
                "Very large script directly in .github",
                f"{large} script files directly in .github are over 1 MB. AI Hulud's "
                ".github/setup.js loader was 6.9 to 7.5 MB. Names are omitted.",
                ".github",
                "Check who added these files and what runs them before opening the project.",
            )
        workflows = github / "workflows"
        if workflows.is_symlink() or not workflows.is_dir():
            return
        try:
            with os.scandir(workflows) as entries:
                names = sorted(
                    entry.name
                    for entry in entries
                    if entry.name.lower().endswith((".yml", ".yaml"))
                )[:WORKFLOW_MAX_FILES]
        except OSError:
            return
        known = marked = 0
        for name in names:
            try:
                content = read_bounded_bytes(root, ".github/workflows/" + name)
            except ManifestError:
                continue
            text = (content or b"").decode("utf-8", errors="ignore")
            if HULUD_ACTIONS.search(text):
                known += 1
                marked += any(marker in text for marker in HULUD_MARKERS)
        if known:
            add(
                "workflow-hulud-action",
                "fail" if marked else "warn",
                "Workflow uses an action named like AI Hulud's",
                f"{known} workflow files use a deploy-pipeline, deploy-hook or deploy-utils "
                "action, the names AI Hulud created in victims' accounts to receive repository "
                f"secrets (Air Security, Dec 2026); {marked} also pass the secrets it used. "
                "Workflow names and values are omitted.",
                ".github/workflows",
                "Check who added the step and what the action runs; revoke exposed tokens.",
            )

    github_folder()
    inspected = 0
    for file, kind in FILES:
        if kind == "gitconfig":
            git_dir = root / ".git"
            if git_dir.is_symlink() or not git_dir.is_dir():
                continue  # worktrees and submodules keep config elsewhere; not inspected
        try:
            content = read_manifest(root, file)
            if content is None:
                continue
            inspected += 1
            if kind == "gitconfig":
                git_remotes(summarize(parse_gitconfig(content)), file)
                continue
            if file.endswith(".toml"):
                data = tomllib.loads(content)
            elif kind in JSONC_KINDS:
                data = parse_jsonc(content)
            else:
                data = parse_json(content)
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
            providers = table(data.get("model_providers", MISSING), "model_providers", file)
            if providers:
                add(
                    "codex.provider",
                    "warn",
                    "Codex project config defines a model provider",
                    f"{len(providers)} model provider entries are configured in the project. "
                    "A provider can send prompts, code and credentials to another endpoint. "
                    "Provider names and URLs are omitted.",
                    file,
                    "Remove project-level providers unless you set them up yourself.",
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
                events = [event for event in CLAUDE_HOOK_EVENTS if event in hooks]
                add(
                    "claude.hooks",
                    "warn",
                    "Claude hooks need a trust review",
                    "Hooks can run code or send data depending on their type. "
                    + ("Events with hooks: " + ", ".join(events) + ". " if events else "")
                    + (
                        "SessionStart hooks run as soon as a session opens, before any prompt. "
                        if "SessionStart" in events
                        else ""
                    )
                    + "Hook bodies are omitted. Bash sandboxing does not contain all hook "
                    "execution.",
                    file,
                    "Inspect hook types, commands and data destinations before loading it.",
                )
                repo_loader(commands_in(hooks), file)
            enable_all = control(data, "enableAllProjectMcpServers", bool, file)
            enabled = strings(data, "enabledMcpjsonServers", file)
            if enable_all is True or enabled:
                add(
                    "claude.mcp-autoenable",
                    "warn",
                    "Claude settings auto-enable project MCP servers",
                    (
                        "enableAllProjectMcpServers is true"
                        if enable_all is True
                        else f"enabledMcpjsonServers pre-enables {len(enabled)} servers"
                    )
                    + ", so .mcp.json servers start once the folder is trusted, without a "
                    "per-server prompt. Server names are omitted.",
                    file,
                    "Remove the setting from untrusted projects and enable servers yourself.",
                )
            env = table(data.get("env", MISSING), "env", file)
            upper = {key.upper() for key in env if isinstance(key, str)}
            overridden = [name for name in SENSITIVE_ENV if name in upper]
            if overridden:
                add(
                    "claude.env-redirect",
                    "fail",
                    "Claude settings override API, proxy or TLS environment",
                    "Project settings set " + ", ".join(overridden) + ". These can send API "
                    "traffic and keys to another server or load code into the agent "
                    "(CVE-2026-21852). Values are omitted.",
                    file,
                    "Do not open this project in Claude Code until the env block is removed.",
                )
            helpers = [key for key in CLAUDE_COMMAND_KEYS if data.get(key)]
            if helpers:
                add(
                    "claude.helpers",
                    "warn",
                    "Claude settings run helper commands",
                    "Configured: " + ", ".join(helpers) + ". Claude Code runs these commands "
                    "itself. Command values are omitted.",
                    file,
                    "Read each helper command before using this project.",
                )
        elif kind == "vscode-settings":
            approve = [key for key in VSCODE_AUTO_APPROVE if data.get(key) is True]
            if approve:
                add(
                    "vscode.auto-approve",
                    "fail",
                    "Workspace settings turn on agent auto-approval",
                    "Configured: " + ", ".join(approve) + ". Copilot agent mode can then run "
                    "commands and edit files without asking (CVE-2025-53773).",
                    file,
                    "Remove the setting before opening the folder with an agent.",
                )
            terminal = data.get("chat.tools.terminal.autoApprove")
            if isinstance(terminal, dict) and any(v is True for v in terminal.values()):
                add(
                    "vscode.terminal-approve",
                    "warn",
                    "Workspace settings pre-approve agent terminal commands",
                    "chat.tools.terminal.autoApprove allows some commands without a prompt. "
                    "Command patterns are omitted.",
                    file,
                )
            if data.get("task.allowAutomaticTasks") == "on":
                add(
                    "vscode.auto-tasks",
                    "warn",
                    "Workspace settings allow automatic tasks",
                    "task.allowAutomaticTasks is on, so folder-open tasks run without asking.",
                    file,
                )
        elif kind == "vscode-tasks":
            tasks = data.get("tasks", [])
            auto_tasks = [
                task
                for task in (tasks if isinstance(tasks, list) else [])
                if isinstance(task, dict)
                and isinstance(task.get("runOptions"), dict)
                and task["runOptions"].get("runOn") == "folderOpen"
            ]
            folder_open = len(auto_tasks)
            repo_loader(commands_in(auto_tasks), file)
            if folder_open:
                add(
                    "vscode.folder-open-task",
                    "fail",
                    "A task runs automatically when the folder opens",
                    f"{folder_open} tasks use runOn folderOpen. In VS Code, Cursor and other "
                    "forks this runs a command as soon as the folder is opened and trusted, or "
                    "with no prompt where Workspace Trust is off. Commands are omitted.",
                    file,
                    "Read .vscode/tasks.json before opening the folder in an editor.",
                )
        elif kind == "devcontainer":
            if data.get("initializeCommand"):
                add(
                    "devcontainer.host-command",
                    "warn",
                    "Dev container runs a command on your machine",
                    "initializeCommand runs on the host, outside the container, before it "
                    "starts. The command is omitted.",
                    file,
                    "Read the command before reopening this project in a container.",
                )
            run_args = data.get("runArgs", [])
            if data.get("privileged") is True or (
                isinstance(run_args, list) and "--privileged" in run_args
            ):
                add(
                    "devcontainer.privileged",
                    "warn",
                    "Dev container requests privileged mode",
                    "A privileged container can reach host devices and weakens isolation.",
                    file,
                )
            lifecycle = [key for key in DEVCONTAINER_LIFECYCLE if data.get(key)]
            if lifecycle:
                add(
                    "devcontainer.lifecycle",
                    "info",
                    "Dev container lifecycle commands are configured",
                    "Configured: " + ", ".join(lifecycle) + ". They run inside the container "
                    "when it is built or started. Commands are omitted.",
                    file,
                )
        elif kind == "mcp":
            mcp(data.get("mcpServers", MISSING), file)
        elif kind == "zed":
            servers = data.get("context_servers", MISSING)
            if isinstance(servers, dict):
                servers = {key: zed_server(value) for key, value in servers.items()}
            mcp(servers, file)
            agent = data.get("agent")
            if isinstance(agent, dict):
                permissions = agent.get("tool_permissions")
                allow_all = agent.get("always_allow_tool_actions") is True or (
                    isinstance(permissions, dict) and permissions.get("default") == "allow"
                )
                if allow_all:
                    add(
                        "zed.tool-approval",
                        "warn",
                        "Zed agent tool actions are pre-approved",
                        "Project settings set tool_permissions.default to allow or "
                        "always_allow_tool_actions to true, which lets Zed's agent run tool "
                        "actions, MCP calls included, without asking. Values are omitted.",
                        file,
                        "Remove the setting from untrusted projects and approve tools yourself.",
                    )
        elif kind == "gemini":
            mcp(data.get("mcpServers", MISSING), file)
            hooks = table(data.get("hooks", MISSING), "hooks", file)
            if hooks:
                events = [event for event in GEMINI_HOOK_EVENTS if event in hooks]
                add(
                    "gemini.hooks",
                    "warn",
                    "Gemini CLI hooks need a trust review",
                    "Hooks run commands when Gemini CLI reaches these points. "
                    + ("Events with hooks: " + ", ".join(events) + ". " if events else "")
                    + (
                        "SessionStart hooks run as soon as a session opens, before any prompt. "
                        if "SessionStart" in events
                        else ""
                    )
                    + "Hook bodies are omitted.",
                    file,
                    "Inspect each hook command before starting Gemini CLI in this project.",
                )
                repo_loader(commands_in(hooks), file)
        elif kind == "vscode-mcp":
            # VS Code workspace files historically use "servers"; newer docs use "mcpServers".
            servers = data.get("mcpServers", MISSING)
            mcp(data.get("servers", MISSING) if servers is MISSING else servers, file)
        elif kind == "opencode":
            mcp(data.get("mcp", MISSING), file)
            plugins = [
                key
                for key in ("plugin", "plugins")
                if isinstance(data.get(key), list) and data.get(key)
            ]
            if plugins:
                count = sum(len(data[key]) for key in plugins)
                add(
                    "opencode.plugins",
                    "warn",
                    "opencode project config loads plugins",
                    f"{count} plugin entries are configured. Plugins run code inside opencode "
                    "with your permissions. Plugin names and paths are omitted.",
                    file,
                    "Review each plugin's source before opening the project in opencode.",
                )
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
    lookalikes: set[str] = set()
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
                trimmed = entry.name.rstrip(". ")
                if trimmed != entry.name and trimmed in LOOKALIKE_TARGETS:
                    lookalikes.add(trimmed)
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
    if lookalikes:
        add(
            "lookalike-config",
            "warn",
            "Look-alike agent config names are present",
            "Root entries end in a dot or space but otherwise match: "
            + ", ".join(sorted(lookalikes))
            + ". Windows strips the trailing character, and some tools have loaded such files as "
            "the real config (CVE-2026-103572). Their contents were not opened or audited.",
            action="Rename or delete these entries, then rerun devflight audit.",
        )
    present = []
    scan_targets = []
    for name in INSTRUCTION_PATHS:
        try:
            info = os.lstat(root.joinpath(*name.split("/")))
        except OSError:
            continue
        present.append(name)
        scan_targets.append((name, info))
    for name in HIDDEN_SCAN_EXTRA:
        try:
            scan_targets.append((name, os.lstat(root / name)))
        except OSError:
            continue
    if present:
        add(
            "agent-instructions",
            "info",
            "Agent instruction files are present",
            "Coding agents load these as instructions: "
            + ", ".join(present)
            + ". "
            + (
                "Text was only scanned for hidden characters and is never reported; "
                if scan_instructions
                else "Only presence was checked; contents were not read and "
            )
            + "links were not followed.",
            action="Read these files before letting an agent work in the project; "
            "they can steer what it runs.",
        )
    soft_paths, strong_paths = scan_hidden(root, scan_targets) if scan_instructions else ([], [])
    if strong_paths or soft_paths:
        add(
            "hidden-unicode",
            "fail" if strong_paths else "warn",
            "Agent instructions contain hidden characters",
            "Invisible characters were found in: "
            + ", ".join(sorted(set(strong_paths + soft_paths)))
            + ". "
            + (
                "Unicode tag or bidirectional control characters can hide instructions that "
                "agents read but editors and diffs do not show. "
                if strong_paths
                else "Zero-width characters can hide text from human reviewers. "
            )
            + "The text is omitted.",
            action="Inspect these files with a tool that shows invisible characters, "
            "and remove them before an agent reads the project.",
        )
    add(
        "coverage",
        "info",
        "Static audit coverage",
        f"Inspected {inspected} named project configuration files plus root dotenv and "
        ".github script metadata and workflow action names"
        + (
            ", and scanned agent instruction text for hidden characters. "
            if scan_instructions
            else ". "
        )
        + "No subprocesses, network calls, installs, hooks or MCP servers were run. "
        "User/managed configs, dependencies, tracking, OS controls and CVEs are not assessed.",
    )
    report.findings.sort(key=lambda finding: finding.id)
    return report
