# Changelog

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
