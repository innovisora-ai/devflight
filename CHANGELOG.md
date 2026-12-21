# Changelog

## Unreleased

## 0.4.2 — December 21, 2026

- Audit Zed project settings (`.zed/settings.json`, JSONC): `context_servers` get the same
  value-free MCP checks as `.mcp.json`, in both the current and the older nested `command` form,
  and `agent.tool_permissions.default: allow` or `always_allow_tool_actions: true` warns, since
  Zed's agent then runs tool actions without asking. Closes #8.
- The GitHub Action's description is short enough for the GitHub Marketplace listing.
- README examples now pin v0.4.2.

## 0.4.1 — December 21, 2026

- Checks for the AI Hulud worm (Air Security, Dec 2026), which planted agent configs that run a
  `.github/setup.js` loader:
  - Gemini CLI hooks in `.gemini/settings.json` warn, naming fixed event names only.
  - Claude or Gemini hooks and VS Code folder-open tasks whose command starts a script under
    `.github/` fail.
  - Script files directly in `.github` larger than 1 MB fail.
  - Workflow steps using a `deploy-pipeline`, `deploy-hook` or `deploy-utils` action warn, and
    fail when the file also passes `OPS_GITHUB_TOKEN` or `DEPLOY_PAT`.
- `zotero-mcp-server` 0.18.1, published from a hijacked maintainer account (Endor Labs,
  Dec 2026), joins the known-bad MCP version list. 0.18.0 is the last clean version.

## 0.4.0 — December 14, 2026

- `devflight diff --base base.json --head head.json` compares two saved audits, such as a pull
  request's base and head, and lists new, worse, changed and resolved findings as text,
  Markdown or JSON. Exit code `1` when the head adds a failing finding. Ships with
  `examples/workflows/devflight-pr-diff.yml`.
- `--format badge` prints shields.io endpoint JSON ("cleared for takeoff" or "N to review").
  The GitHub Action takes a new `badge-file` input, and
  `examples/workflows/devflight-badge.yml` publishes a live README badge.
- `--format boarding-pass` prints a shareable ASCII card with counts and status only.
- Audit opencode configuration (`opencode.json`, `opencode.jsonc`, `.opencode/`): MCP servers
  get the same value-free checks as `.mcp.json`, plugins warn, `.opencode/skills` is listed as
  an instruction location.
- Claude hook findings now name the hook events from a fixed list and call out
  `SessionStart` hooks, which run before any prompt.
- MCP servers pinned to versions with published advisories fail: CircleCI MCP 0.16.1 to 0.19.1
  (CVE-2026-95858) and mcp-atlassian below 0.22.0 (GHSA-6rrj-86cw-gg9j), via npx, uvx or
  Docker images. `REQUIRE_REQUEST_TOKEN=false` (CircleCI shared-token mode) warns.
- Read `.git/config` for remotes and push redirects: a remote or push rewrite pointing at
  gitcopies.com fails (fake "project backup" pages that had agents push every branch, Unit 42
  and CSA, Dec 2026); other remotes besides origin are listed as info. Names and URLs are
  never shown.
- Root entries named like agent config with a trailing dot or space (for example
  `.vscode.`) warn without being opened, since some Windows tools treat them as the real
  folder (CVE-2026-103572).
- New checks for attacks reported in 2025-2026 against AI coding agents:
  - MCP entries that run inline code (`node -e`, `python -c`, `sh -c` and similar) fail;
    `npx`/`bunx`/`pnpx`/`uvx` launchers without a pinned version are reported as info.
  - Claude project settings: `enableAllProjectMcpServers` / `enabledMcpjsonServers` warn;
    `ANTHROPIC_BASE_URL`, API key/token, proxy, `NODE_OPTIONS` and TLS env overrides fail
    (CVE-2026-21852); `apiKeyHelper`, `awsAuthRefresh`, `otelHeadersHelper` and `statusLine`
    commands warn.
  - Codex `model_providers` in project config warns.
  - VS Code `.vscode/settings.json` and `.vscode/tasks.json` (JSONC): `chat.tools.autoApprove`
    fails (CVE-2025-53773), terminal auto-approve and automatic tasks warn, a task that runs on
    folder open fails.
  - Dev containers: `initializeCommand` and privileged mode warn; lifecycle
    commands are listed as info.
  - More agent instruction locations (`.github/prompts`, `.github/agents`, `.claude/commands`,
    `.claude/agents`, `.claude/skills`, `.gemini/commands`, `.windsurf/rules` and others).
- `devflight audit --scan-instructions` reads agent instruction files (bounded) and flags hidden
  bidi controls and tag characters (fail) or zero-width characters (warn), as in the "Rules File
  Backdoor" attack. Off by default so the default audit still never opens those files.
- `devflight rules` lists every audit check with what it looks for, why it matters and the CVE
  or write-up behind it, as text, Markdown or JSON.
- Text reports end with a one-line verdict: "Cleared for takeoff" or "Holding short: N findings
  to review before takeoff". JSON, Markdown and SARIF output are unchanged.
- Air traffic control is listening, for people who read the source.

## 0.3.1 — December 12, 2026

First release published to PyPI as `devflight`.

- Audit Roo Code project MCP configuration (`.roo/mcp.json`) without reporting
  server names, commands or environment values.
- Audit project MCP configuration for Cursor (`.cursor/mcp.json`), VS Code (`.vscode/mcp.json`,
  `servers` or `mcpServers`) and Gemini CLI (`.gemini/settings.json`), with the same
  value-free reporting as `.mcp.json`.
- README: plain-language value statement, 30-second quick start, sample output and a task table.
- Add a feature request form and route questions to Discussions.
- Ship a GitHub Action (`uses: innovisora-ai/devflight@v0.3.1`) that writes the audit to the
  job summary and uploads SARIF to code scanning, plus a `devflight-audit` pre-commit hook.
- Audit Kiro project MCP configuration (`.kiro/settings/mcp.json`).
- Warn when MCP server entries pre-approve tools with `autoApprove` or `alwaysAllow`, with
  counts only.
- List agent instruction files that are present (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`,
  `.cursorrules`, `.cursor/rules/`, `.windsurfrules`, `.clinerules`, `.roo/rules/`,
  `.kiro/steering/`, `.github/copilot-instructions.md`, `.github/instructions/`) as an
  `info` finding. Contents are not read (#9).
- README: how Devflight fits with other security tools; copy-paste workflow and pre-commit
  examples; a static landing page in `site/` with a hand-run Pages workflow.

## 0.3.0 — December 4, 2026

- Add a language-agnostic security review gate binding required evidence to exact changed
  file bytes and reviewed policy, with mandatory general review and deleted-file coverage.
- Add an explicit bounded Git inventory adapter, unapproved JSON drafts, trusted-base policy,
  dirty/index/config checks and inert review commands. No new package dependencies.
- Expand portable Codex/Claude skills and the application security playbook; human approval
  cannot be delegated to an agent. Main requires PR review and all platform CI checks.
- Publish reproducible actual-Claude sandbox tests and a real Haiku 5.5 Bedrock confirmation.
- Validate pinned metadata from eight Python/Node repositories. Fix npm comparator whitespace
  and selected package-manager engine coverage using the observed Express/SvelteKit cases.

The gate checks evidence presence and binding, not test execution, identity or freedom
from vulnerabilities. Its new Git command opts into trusted Git processes; static audit
and default compatibility checks retain their no-child-process/no-network behavior.

## 0.2.0 — December 4, 2026

- Add an always-static local agent/security posture audit and SARIF 2.1.0 reports.
- Make version probes explicit opt-in, with separate trust for project-contained executables.
  Add static provenance previews, minimal child environments and refusal of Windows batch wrappers.
- Preserve prerelease observations, reject unsupported range-library cases, compare declarations
  independently, respect selected managers, and check the supported devEngines object forms.
- Harden nested-file reads against parent symlink swaps and reject ambiguous JSON/configuration.
- Bound AWS subprocess output/time, validate service envelopes and isolate executable/config provenance.
- Add native Codex and Claude Code skills plus opt-in sandbox guidance; no live/global settings changes.

Migration: add --probe-tools to trusted compatibility/CI invocations. Add --trust-project-tools
only after trusting the selected project-local binary. Default unknown runtime checks are incomplete,
not healthy. JSON schema is now 1.1 with info, source-file and probe-policy fields.

## 0.1.0 — December 4, 2026

Initial alpha release:

- Local Python/Node requirement checks, required-tool probes, root lockfile warnings,
  shell override checks and project-volume free-space checks.
- Deterministic text, JSON and Markdown reports; explicit incomplete-check exit status.
- Manual upgrade plans with validation and rollback considerations.
- Optional Amazon Ergo advice through the developer's own AWS CLI session, with exact
  payload preview, bounded requests and validated finding references.
- Fictional offline demo, synthetic project fixture, architecture/research notes,
  Apache-2.0 licensing and contribution/launch materials.

Known limits: one project root at a time; PATH runtime selection; numeric version pins;
no automatic upgrades, CVE audit, latest-release lookup, or IDE-interpreter discovery.
