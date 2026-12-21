<div align="center">

# Devflight

**Know what an AI coding agent can do in a repo before you let it in.**

[![CI](https://github.com/innovisora-ai/devflight/actions/workflows/ci.yml/badge.svg)](https://github.com/innovisora-ai/devflight/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
[![PyPI](https://img.shields.io/pypi/v/devflight.svg)](https://pypi.org/project/devflight/)

A read-only preflight for developers who build with Claude Code, Codex, Cursor, VS Code,
Gemini CLI and Kiro. Static agent-config audit, Python/Node setup checks, SARIF for CI, and
secure-development skills for your agent.

<img src="docs/images/demo.gif" alt="devflight audit on a cloned repo: it flags a broad Claude Bash allow rule, pre-approved MCP tools, two MCP servers that run local commands and an npm postinstall hook, without running anything or printing the commands" width="760">

</div>

## Why

You clone a repo, or an agent writes one for you, and open it in your AI coding tool.
Files you may never read decide what happens next:

- `.claude/settings.json` can pre-approve `Bash(*)` or ask for bypass mode.
- `.codex/config.toml` can request `danger-full-access` with approvals turned off.
- `.mcp.json` can start local MCP server commands, and so can `.cursor/mcp.json`,
  `.vscode/mcp.json`, `.gemini/settings.json`, `.kiro/settings/mcp.json` and
  `.roo/mcp.json`.
- An `autoApprove` or `alwaysAllow` list lets the agent call those MCP tools without asking.
- `AGENTS.md`, `CLAUDE.md`, `.cursorrules` and similar files are read by the agent as
  instructions.
- `package.json` `postinstall` runs on `npm install`; a Python `backend-path` runs on build.
- A world-readable `.env` sits next to all of it.
- Newer tricks seen in real attacks: an MCP entry that runs inline `node -e`/`sh -c` code,
  `enableAllProjectMcpServers`, an `ANTHROPIC_BASE_URL` in project settings that sends your
  API key elsewhere, VS Code `chat.tools.autoApprove`, a task that runs on folder open, a
  devcontainer `initializeCommand` that runs on your host, and hidden Unicode in rules files.

`devflight audit` lists these in about a second. It **runs nothing** from the project:
no installs, hooks, MCP servers, subprocesses or network calls, and it never prints the
commands, server names or secret values it finds.

## Try it in 30 seconds

You need [uv](https://docs.astral.sh/uv/) and Python 3.11+.

```sh
# Fictional offline demo: no host inspection, no network.
uvx --from git+https://github.com/innovisora-ai/devflight@v0.4.2 devflight demo --offline

# Audit a checkout you are about to open in an agent.
uvx --from git+https://github.com/innovisora-ai/devflight@v0.4.2 devflight audit --path ./some-repo
```

Example output for a repo with a broad allow rule, an MCP server and a `postinstall` hook:

```text
DEVFLIGHT | developer environment preflight
0 pass | 0 fail | 3 warn | 0 unknown | 1 info

[WARN] Broad Claude tool pre-approval is configured
  ID: security.claude.broad-allow..claude.settings.json
[WARN] MCP integrations need a trust review
  Evidence: 1 server entries configured; 1 specify local commands. Server names,
  commands, arguments, URLs, and environment values are omitted.
  ID: security.mcp..mcp.json
[WARN] Install lifecycle hooks need a trust review
  Evidence: Declared root lifecycle hooks: postinstall. Commands were neither
  executed nor included in the report.
  ID: security.npm.lifecycle.package.json
```

Use `--fail-on warn` to make warnings fail a CI job, and `--format sarif` to show findings
in GitHub code scanning. Review the tagged release source before installing Devflight.

| You want to | Run |
| --- | --- |
| See what an agent could be allowed to do in a checkout | `devflight audit --path .` |
| Check Python/Node versions against what the project declares | `devflight check --path .` |
| Get a reviewable upgrade plan | `devflight plan --path .` |
| Require security review evidence for a change | `devflight gate --path . --base SHA --draft` |
| Give your agent a secure-development workflow | [Claude Code / Codex skills](#native-codex-and-claude-code-skills) |

## Start with a static audit

Requires Python 3.11+ and a trusted installation of Devflight. Inspecting a checkout
never requires installing or running that checkout's dependencies.

```sh
uv tool install devflight        # or: pipx install devflight
devflight audit --path /path/to/checkout
```

To install from a pinned source tag instead of PyPI:
`uv tool install git+https://github.com/innovisora-ai/devflight@v0.4.2`.

`audit` launches **no subprocesses**, makes no network calls, and executes no hooks,
MCP servers, build backends or project scripts. It checks a defined set of project files:

| Signal | What the report actually establishes |
| --- | --- |
| Codex sandbox/approval settings | Configured intent for full access, approvals and network access; effective user/managed policy is not inferred |
| Claude sandbox, broad allow rules and exclusions | Review signals with explicit project-setting and merge caveats |
| Hooks and MCP integrations (Claude, Codex, Cursor, VS Code, Gemini CLI, Kiro, Roo Code, opencode, Zed project files) | Presence needing a trust review; command bodies, server names, URLs and env values stay out of reports |
| Zed agent auto-approval (`agent.tool_permissions.default: allow`, `always_allow_tool_actions`) | A project that lets Zed's agent run tool actions without asking |
| Pre-approved MCP tools (`autoApprove`, `alwaysAllow`) | How many server entries let the agent call tools without asking; tool and server names are omitted |
| Agent instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/`, `.windsurfrules`, `.clinerules`, `.roo/rules/`, `.kiro/steering/`, Copilot instructions) | Which ones exist, as an `info` finding; contents are not read and links are not followed |
| Inline-code and unpinned MCP launchers (`node -e`, `sh -c`, `npx`/`uvx` without a version) | Entries whose command line carries its own program, or fetches a package at launch; the code itself is never shown |
| Claude project auto-trust and redirects (`enableAllProjectMcpServers`, `enabledMcpjsonServers`, `ANTHROPIC_BASE_URL` and proxy/`NODE_OPTIONS` env, `apiKeyHelper`-style helpers) | Settings that skip the MCP trust prompt, move API traffic or run a helper command; only fixed key names are reported |
| Codex custom `model_providers` | A project that points model traffic at its own endpoint |
| VS Code workspace settings and tasks (JSONC) | `chat.tools.autoApprove`, terminal auto-approve, automatic tasks and `runOn: folderOpen` |
| Dev containers (`.devcontainer/devcontainer.json`, `.devcontainer.json`) | `initializeCommand` (runs on the host), privileged mode and lifecycle commands |
| Hidden Unicode in agent instructions (opt-in: `--scan-instructions`) | Counts of bidi controls, tag characters and zero-width characters per file; the text is never printed |
| npm install lifecycle hooks | Declared root hooks that can execute during installs; no script is run |
| Python `backend-path` | Building may load repository code; the backend is not evaluated |
| Dotenv permissions | Root filename/mode metadata only; contents, ACLs, ownership and Git tracking are not assessed |
| Coverage problems | Malformed, unsupported, oversized, symlinked or unverifiable files become `unknown` |

To see every check, the threat it answers and the CVE or write-up behind it, run
`devflight rules` (also `--format markdown` or `--format json`).

This is a scoped posture check, not a vulnerability scan or a guarantee that a machine
cannot be compromised. Read the [deep audit](docs/audit-2026-12-04.md) for reproduced
v0.1 defects, fixes and remaining boundaries.

## Check project compatibility

```sh
# Static declarations and executable provenance; no binary is executed.
devflight check --path /path/to/project

# After reviewing the checkout and selected tools, opt in to version probes.
devflight check --probe-tools --path /path/to/project

# A trusted project's .venv or local shim requires separate explicit trust.
devflight check --probe-tools --trust-project-tools --path /path/to/project

devflight plan --probe-tools --path /path/to/project
```

**v0.2 changes the default:** `check` and `plan` do not execute version probes.
`--no-probes` is an explicit alias for this default. Located runtimes have no verified
version until probes are enabled, so incomplete compatibility checks return exit `2`.
Static pin/range contradictions can still fail without an installed runtime. A selected
unsafe executable is refused rather than silently replaced with another runtime.

| Compatibility check | Supported sources |
| --- | --- |
| Python | `pyproject.toml` → `project.requires-python`, numeric `.python-version` pins; PEP 440 semantics |
| Node | `package.json` → `engines.node`, numeric `.nvmrc` and `.node-version`; stable npm ranges |
| Contributor tooling | `devEngines.runtime` / `devEngines.packageManager` object forms, including error/warn/ignore policy |
| Selected manager engines | `engines.npm/pnpm/yarn/bun` when that manager is selected; pin/range consistency is checked independently |
| Declaration consistency | Numeric pin release families versus ranges, independently of observed runtime versions |
| Required tools | Git, relevant runtimes, declared/inferred manager, uv for `uv.lock`, Docker for `Dockerfile` |
| Lockfiles | Warnings for ambiguity/migration; a stale lockfile does not require its unused manager |
| Local context | Presence-only shell override checks and project-volume disk space |

The scanner selects one explicit root and PATH runtimes. It does not activate version
managers, recursively discover workspaces, select your IDE interpreter or find the latest
release. Python prereleases need an explicitly permitting specifier. Unsupported npm
prerelease/build ranges, aliases such as `lts/*`, and devEngines arrays/platform/libc forms
are incomplete rather than treated as healthy. npm itself validates Node/npm names;
Devflight additionally interprets recognized pnpm/yarn/bun contributor manager declarations.

## Native Codex and Claude Code skills

Clone this repository and start your agent at its root. Review its instructions first.

- Codex: `$devflight-secure-development` — [native skill](.agents/skills/devflight-secure-development/SKILL.md).
- Claude Code: `/devflight-secure-development` — [native skill](.claude/skills/devflight-secure-development/SKILL.md).
- Shared [secure local development workflow](docs/secure-development.md), with opt-in sandbox examples.

Skills guide behavior; permissions and OS isolation enforce access. No global settings,
hooks, MCP servers, tool grants or credential configuration are installed. The Claude
settings template is opt-in and must be checked in the actual client; inherited settings,
unsupported platforms and non-shell tools have separate boundaries.

The expanded workflow covers threat modeling, object/tenant authorization, injection,
SSRF, uploads, sessions/CSRF, secret handling, trusted dependencies, safe cryptography,
CI evidence and rollback. Agents may prepare unapproved review drafts; they must not
invent test results or impersonate human approval. The [playbook](docs/security-playbook.md)
applies across languages; ecosystem-specific tools remain the application's responsibility.

## What it found on real projects

We inspected pinned metadata from eight public repositories without installing or
executing their code. [The field report](docs/field-test-2026-12-04.md) includes exact
source commits, scope, outcomes and false-positive fixes.

| Project | Useful local finding |
| --- | --- |
| Flask, FastAPI, HTTPX, pip | PATH Python 3.9.6 was below each declared minimum |
| FastAPI | Python 3.14.7 passed the package range but failed its contributor pin to 3.11 |
| Vite / SvelteKit | Installed pnpm 11.25.0 did not match their pnpm 12 pins |
| Prettier | Declared Yarn 4.19.0 was absent |
| Express | Valid `>= 18` exposed a Devflight parser gap; the fix agrees with npm's canonical semver library |

These are preflight/setup findings, not upstream vulnerability claims. Full application
builds, dependency resolution and penetration tests were outside this sample.

The [actual Claude CLI sandbox test](docs/claude-live-validation.md) passed root/nested
dotenv denial, synthetic credential protection, environment scrubbing, permitted writes
and the tested loopback denial. Its reproducible harness uses only Python's standard
library and a local scripted API; a separate Haiku 5.5 Bedrock run confirmed actual Bash
file denials and environment scrubbing with a real model.

## Reports and CI

```sh
devflight audit --format json > audit.json
devflight audit --format sarif > audit.sarif
devflight check --probe-tools --format sarif > compatibility.sarif
devflight plan --format markdown > plan.md
```

SARIF 2.1.0 includes rule IDs, relative file locations where known, and explicit incomplete
status. It omits source snippets and executable paths. JSON report schema is `1.1`; v0.2
adds informational findings, provenance reasons, file references and probe policy.

| Exit | Meaning |
| --- | --- |
| `0` | No failures/incomplete checks; warnings are allowed unless `--fail-on warn` |
| `1` | A requirement failed, a required tool is missing, or strict mode found warnings |
| `2` | Incomplete/unknown checks, usage/configuration error, or failed requested AI advice |

Failures take precedence over unknowns. Static audits may return `0` with informational
coverage notes; that means no failure was found on the inspected surfaces, not that the
checkout or workstation is secure. The fictional demo always returns `0`:

```sh
uvx --from git+https://github.com/innovisora-ai/devflight@v0.4.2 devflight demo --offline
```

## Run it in GitHub Actions and pre-commit

From v0.3.1, Devflight is also a GitHub Action. It audits the checkout, writes the report to
the job summary and uploads SARIF so findings show in the repository's Security tab:

```yaml
name: Agent config audit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  devflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: innovisora-ai/devflight@v0.4.2
        with:
          fail-on: warn          # default: fail
          # upload-sarif: 'false' # skip code scanning upload
```

Pin the action to a full commit SHA in production. The action installs Devflight from its own
source; it never installs or runs the audited project's dependencies.

To check before each commit with [pre-commit](https://pre-commit.com/):

```yaml
repos:
  - repo: https://github.com/innovisora-ai/devflight
    rev: v0.4.2
    hooks:
      - id: devflight-audit
```

## Badge, boarding pass and pull request diff (v0.4)

Show the audit in your README with a live badge. `--format badge` prints
[shields.io endpoint](https://shields.io/badges/endpoint-badge) JSON: green "cleared for takeoff",
or "N to review". Copy [examples/workflows/devflight-badge.yml](examples/workflows/devflight-badge.yml)
to publish it from CI, then add:

```markdown
![devflight](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/OWNER/REPO/devflight-badge/devflight-badge.json)
```

`--format boarding-pass` prints a small card you can paste into an issue or a post. Like every
other format it shows counts and status only, never paths or values:

```sh
devflight audit --format boarding-pass
```

`devflight diff` compares two saved JSON audits, such as a pull request's base and head, and
lists what the change adds, makes worse or resolves. It exits `1` when the head adds a failing
finding (`--fail-on warn` is stricter) and `2` on a report it can't read.
[examples/workflows/devflight-pr-diff.yml](examples/workflows/devflight-pr-diff.yml) runs it on
every pull request without installing or running anything from the pull request:

```sh
devflight audit --path base --format json > base.json
devflight audit --path head --format json > head.json
devflight diff --base base.json --head head.json --format markdown
```

## Security review gate for changes (v0.3)

**Devflight 0.3** adds a language-agnostic gate. It routes changed files to
general, authorization, input, data, infrastructure and dependency reviews, then binds
the evidence to exact file bytes and the reviewed base policy. Another edit makes the
old review stale. Deleted authorization files still require review. The gate never
executes commands written in the review.

For a Go, Rust, Java, Python, JavaScript, C#, Ruby, PHP, C/C++ or other project, use
the same workflow: define trust boundaries, implement an abuse-case test, retain its
CI evidence, and obtain real human review. The [security playbook](docs/security-playbook.md)
helps choose the test. No additional Python package dependency was added for the gate.

```sh
# Devflight 0.3 or later is required for the gate command.
devflight gate --path . --base BASE_COMMIT_SHA --draft
# Save and complete the unapproved draft using the guide, then evaluate it.
devflight gate --path . --base BASE_COMMIT_SHA --format json
```

See the [complete gate guide](docs/security-gate.md) for safe draft saving, the JSON
contract, limits and CI trust anchors. Gate passage establishes evidence presence and
binding; it does not authenticate a reviewer, prove tests ran, or prove an app secure.
Independent CI and protected PR review remain required.

Review the tagged release source before installing Devflight. For development, install
a reviewed checkout in an isolated environment with `uv sync --locked` and use
`uv run --no-sync devflight ...`. Never install the application you intend to inspect
just to perform its initial static audit.

## Optional Amazon Ergo advice

Checks, audits and deterministic plans need no AWS account. Optional AI advice uses your
own authorized AWS CLI v2 session:

```sh
aws login
devflight plan --preview-ai
devflight plan --probe-tools --ai --send-report --region us-east-1
```

`--preview-ai` shows exactly what would be sent. The payload contains only recognized
finding IDs/statuses, known tool names/numeric versions and coarse OS/architecture. Raw
evidence, constraints, source code, dependency lists, paths, project names, environment
values and credentials are excluded. The local report supplies exact upgrade targets.

Ergo cannot change check results or execute repairs. Responses and finding references are
validated, capture/time are bounded, and automatic inference retries are disabled. AWS
must be a trusted native executable outside the inspected project, and project-controlled
credential/certificate config is refused. Trusted user-level credential providers remain
outside the application's containment guarantees.

**Inference is billed to each developer's AWS account.** Eligible credits apply automatically;
there is no credit-only spend switch or shared Innovisora API key. The default 12,000-token
output limit includes reasoning. See [AWS setup and pricing](docs/aws.md).

## How it fits with other tools

Devflight answers one question: what does this checkout's configuration let an AI coding
agent do before anyone reads it? It pairs well with tools that answer different questions.

| Question | Use | Devflight's part |
| --- | --- | --- |
| Is a running MCP server or its tool descriptions safe? | An MCP server scanner | Devflight never starts servers; it shows which ones a project would start and which tools are pre-approved |
| Do my dependencies have known vulnerabilities? | `pip-audit`, `npm audit` or your SCA tool | Devflight does not look up CVEs; `check` and `plan` compare declared Python/Node versions |
| Are secrets committed to the repo? | A secret scanner such as gitleaks | Devflight only checks root `.env` file permissions and never reads their contents |
| Is the application code itself vulnerable? | A SAST tool such as CodeQL or Semgrep | Devflight's SARIF output can sit next to theirs in code scanning |
| What will this repo let my agent run? | Devflight | Static audit of agent, MCP, install-hook and build settings, with no execution |

Ready-to-copy files: [GitHub workflow](examples/workflows/devflight-audit.yml),
[pre-commit config](examples/pre-commit-config.yaml) and the
[security gate bootstrap](examples/security-gate.workflow.yml).

## Boundaries and development

Opt-in executables must be trusted. Minimal child environments, temporary working
directories and provenance checks are not an OS sandbox: binaries can still access files
readable by the current user and their global configuration. Windows `.cmd`/`.bat` probes
are refused because the OS may invoke a shell. Use a secret-free isolated environment for
untrusted code and verify effective provider controls with synthetic canaries.

See [architecture](docs/architecture.md), [research](docs/research.md), [security](SECURITY.md)
and [contribution guidance](CONTRIBUTING.md). The alpha has cross-platform fixture CI;
compatibility with every version-manager shim or provider sandbox is not claimed.
Releases from v0.3.1 are published to PyPI as `devflight` through trusted publishing;
earlier versions are tagged source only.

Useful contributions: reproducible false positives, supported declaration fixtures,
Windows native-executable behavior and measured onboarding feedback. If Devflight is useful
in your workflow, a voluntary GitHub star is appreciated.

Built by [Innovisora AI](https://github.com/innovisora-ai). Apache-2.0 licensed.
