# Launch kit

These are drafts for a maintainer to adapt and post to communities where sharing is
welcome. No messages or promotional posts have been sent automatically.

## Repository description

Static local agent-configuration checks, Python/Node setup diagnostics, and reviewable
plans. Includes native Claude Code and Codex secure-development skills.

## Suggested announcement

Devflight 0.2 inspects project agent settings and Python/Node setup without executing
the checkout. It flags sandbox intent, hooks/MCP integrations needing review, contradictory
version pins, contributor tooling requirements and ambiguous root lockfiles.

Try the fictional offline demo:

```sh
uvx --from git+https://github.com/innovisora-ai/devflight@v0.2.0 devflight demo --offline
```

Checks are deterministic, with explicit unknown results and SARIF export. Version probes
require opt-in and trust in the selected executables. Plans include validation and rollback
considerations. Optional Ergo advice uses your own AWS account and a previewable payload.

The repository includes native Claude Code/Codex skills and opt-in sandbox examples.
These guide secure work; they do not guarantee a machine cannot be compromised. The
[engineering audit](audit-2026-12-04.md) documents reproduced defects and remaining limits.

This is an alpha. We'd especially appreciate reproducible false positives and feedback
from Windows, macOS, Linux, and version-manager users.

https://github.com/innovisora-ai/devflight

If it helps your workflow, a voluntary star is appreciated.

## First adoption cycle

1. Ask 5–10 developers in existing relationships to try one real Python/Node checkout.
2. Track useful findings, false positives, unsupported setups, and time to a useful action.
3. Fix reproducible problems and add fixtures; publish a concrete before/after example.
4. Share one technical write-up in a few relevant communities following their rules.
5. Welcome small contributions and publish follow-up releases with transparent limitations.

Stars are voluntary and cannot be guaranteed. Do not buy stars, gate features behind
stars, automate unsolicited outreach, or misrepresent users, benchmarks, or adoption.
