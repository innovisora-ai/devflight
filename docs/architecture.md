# Architecture

Devflight is a project-scoped preflight for Python and Node developers. It produces
evidence and a plan; the developer's existing tools perform any later upgrades.

```mermaid
flowchart LR
  A[Named root manifests] --> C[Deterministic checks]
  B[Bounded tool version probes] --> C
  C --> D[Versioned report]
  D --> E[Terminal / JSON / Markdown]
  D --> F[Minimal AI payload preview]
  F -->|Explicit send-report flag| G[Developer's AWS account / Ergo]
  G --> H[Validate advisory JSON and finding IDs]
  H --> E
```

## Boundaries

- `probes.py`: fixed argument lists, no shell, output limit, timeout and POSIX process-group
  termination. On Windows the direct child is terminated; detached grandchildren are not
  guaranteed to be terminated. The installed tool executables are outside the trust boundary.
- `scanner.py`: named root files only, 256 KiB per manifest, UTF-8 decoding, regular-file and
  symlink checks. Git configuration, `.env`, credential files, source code and package
  dependency lists are never used in output or model context. Parsing a named JSON/TOML
  manifest necessarily reads that entire bounded file into local memory.
- `models.py`: deterministic statuses `pass`, `warn`, `fail`, `unknown`; unknown checks
  cannot produce a successful CI exit. Findings remain authoritative if AI is unavailable.
- `advisor.py`: explicit AWS CLI invocation and a pinned AWS runtime endpoint. Raw evidence,
  declared constraints and executable paths are omitted. Only model IDs for Ergo are accepted.
  Responses must reference known non-pass findings and conform to a bounded structure.
- `render.py`: control characters and formatting syntax are neutralized for human reports.
  JSON retains escaped data for programmatic use. Treat it as untrusted data downstream.

## Plan semantics

Each deterministic finding includes evidence, a recommended manual action, validation,
and rollback guidance. A plan cannot be applied by Devflight. No generic `apply`, `sudo`,
installer, shell execution, cleanup, service-control or credential-sharing feature exists.
Where rollback is not established, the report says so. A runtime matching a declared
range is compatibility evidence, not a security or currency guarantee.

Ergo's advice contains a summary and plans with finding references, preconditions,
manual steps, validation, rollback and a risk label. The wrapper records model, region,
input SHA-256 and actual token usage. Advice is distinct from deterministic evidence.

## Scope decisions for v0.1

The scanner resolves runtimes on PATH. It does not activate a shell, trust repository
hooks, recursively inspect monorepos, inspect every virtual environment, fetch latest
runtime releases, scan dependencies for CVEs, or execute repairs. Broader runtime and
version-manager support requires fixtures and explicit evidence semantics first.
