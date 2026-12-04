# Changelog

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
