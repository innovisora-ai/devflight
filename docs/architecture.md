# Architecture

Devflight provides two related workflows: static local-development posture inspection and
Python/Node compatibility checks with explicit execution trust.

```mermaid
flowchart LR
  A[Bounded named project files] --> B[Static audit and declaration checks]
  P[Static executable provenance] --> B
  P -->|Explicit probe-tools and applicable project trust| C[Bounded version probes]
  B --> D[Deterministic report]
  C --> D
  D --> E[Terminal / JSON / Markdown / SARIF]
  D --> F[Minimal AI payload preview]
  F -->|Explicit send-report| G[Developer's own AWS / Ergo]
  G --> H[Validate advisory JSON]
  H --> E
```

## Boundaries

- `files.py` reads named regular files under the selected root with 256 KiB limits.
  POSIX uses retained directory descriptors and no-follow opens for each component.
  Windows checks the opened native handle's final canonical path before reading. Missing
  files remain absent; malformed, duplicate-key, oversized or unverifiable files are incomplete.
- `audit.py` has no subprocess/network path. It reads configured intent in supported project
  agent files, root lifecycle/build declarations and bounded root dotenv metadata. It does
  not establish effective user/managed policy, OS protection, Git tracking or absence of secrets/CVEs.
- `scanner.py` checks one root. Numeric pin families are compared to version ranges without
  selecting a fictional patch-zero runtime. Unsupported syntax remains unknown. Stale lockfiles
  are review signals, not prerequisites for every package manager they reference.
- `probes.py` separates static executable resolution from opt-in execution. It refuses unsafe
  selected paths without falling through to a different runtime. Project-contained executables
  need extra explicit trust. Windows batch wrappers are refused. Streams/time are bounded;
  POSIX process groups are terminated; detached Windows descendants cannot be guaranteed.
- Child environments for version probes contain only OS/runtime essentials plus offline flags.
  HOME/global configuration remains accessible to trusted tools. This is not a process sandbox.
- `advisor.py` uses a trusted external AWS CLI from a temporary working directory, with bounded
  output/time, no automatic inference retry, explicit model/endpoint selection and credential
  configuration provenance checks. Its intentionally credential-aware child environment omits
  unrelated API/loader values. Trusted user-level credential providers may themselves execute code.
- AI payloads omit raw evidence, constraints, paths, project/dependency names, environment values
  and credentials. Advice cannot alter deterministic severity or execute any step.
- Human rendering neutralizes control characters and formatting syntax. JSON/SARIF are structured
  untrusted data; downstream integrations must handle them accordingly.

## Report and plan semantics

JSON schema version `1.1` has pass/warn/fail/unknown/info findings, relative file references,
executable provenance reasons and a probe policy. Unknown means incomplete evidence and exit `2`
when there are no failures. Info does not affect the exit code. Failures take precedence; strict
mode promotes warnings to exit `1`. A static `audit` success covers only its enumerated surfaces.

Plans contain recommendations, validation and rollback considerations for human review.
No apply, installer, cleanup, service-control, model-generated shell execution or secret-sharing
feature exists. A matched range is compatibility evidence, not proof of current or secure software.
SARIF omits executable paths/source snippets and preserves incomplete status in its properties.

## Remaining scope limits

One selected root, PATH runtime selection and an explicit supported grammar. No recursive
monorepo discovery, arbitrary virtual-environment/IDE detection, CVE feed, latest-release lookup,
full secret scan, installed dependency execution or effective provider/OS policy evaluation.
Repository skills are guidance; use provider permissions and outer isolation for enforcement.

## Language-agnostic review gate

`gate.py` adds a data-only v1 contract: bounded explicit present/deleted file inventory,
exact-byte SHA-256, immutable baseline review boundaries, policy digest, inert declared
test evidence and explicit human attestation. Evidence presence/binding is verified;
test execution, reviewer identity and explicit-inventory completeness are not.

`git_gate.py` is an explicit opt-in adapter. It derives tracked changes between full
commit IDs using bounded trusted Git processes, requires the selected head and a clean
supported index, and reads policy from the caller's trusted base. It rejects local config
includes and partial clones; ignored files remain outside committed scope. Exactly one
fixed inert review JSON file is excluded to avoid a self-hash cycle. Git metadata and
the installation must be reviewed/trusted; this is not hostile-worktree containment.

See [the gate trust model and workflow](security-gate.md). Human PR review and independent
CI remain separate controls. Changing evidence to claim success cannot make a test true.
