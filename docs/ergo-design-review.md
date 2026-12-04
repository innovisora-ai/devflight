# Ergo architecture review

Requested December 4, 2026 through Amazon Bedrock. Model: `us.amazon.ergo-1.0`;
reasoning effort: low. Supplied context was a synthetic product brief and summarized
primary-source competitor research. This is model-generated advice, not independent
research or a claim of implementation completeness.

Reported usage: 390 input tokens, 10739 output tokens
(including reasoning). Only the final response follows; no reasoning or account data is published.

---

## 1. Differentiation and narrow launch use case

**Positioning:** Devflight should be a **repository-scoped, read-only environment preflight that produces evidence and a reviewable remediation plan**. Its primary artifact is a trustworthy verdict—not an upgrade operation.

Based only on your supplied descriptions, Topgrade performs upgrades and mise manages tools and provides environment diagnostics. Devflight should stop where those tools begin:

- No package installation, upgrades, plugin management, or generic package-manager abstraction.
- Detect and report the relevant toolchain state, then let the developer choose mise, manual steps, or another existing workflow.
- Use the same deterministic findings for terminal, JSON, Markdown, CI, and optional AI explanation.
- Treat AI as an explanation layer that cannot change severity, pass/fail status, or evidence.

**Narrow launch use case:**  
“A developer or CI job is about to work on a repository containing Python `pyproject.toml` and/or Node `package.json`. Devflight answers: **Is this checkout’s declared toolchain satisfied, what exactly was observed, and what should a human review before changing anything?**”

The initial workflow should be as small as:

```text
devflight check
devflight check --format json
devflight demo --offline
```

Lockfile and disk checks support that onboarding/CI-drift use case; they should not expand into general system cleanup or outdated-package inventory. Avoid “first” or “only” marketing claims without independent verification.

A plan is documentation, not an executable artifact. Where safe rollback cannot be established, say **“no reliable rollback established”** rather than inventing one.

## 2. Missing checks worth implementing now

1. **Executable resolution and provenance**  
   Report which `python`, `node`, and declared package-manager executable was actually selected, its path, version, and requirement source. Detect PATH shadowing and version-manager shims where observable. A correct version from an unexpected executable can still explain environment drift.

2. **Cross-manifest requirement consistency**  
   Compare all supported declarations, not just installed versus required versions. Examples: `.python-version` versus `requires-python`, `.nvmrc` versus `package.json` engines, and a declared package manager versus its lockfile. Clearly identify the files involved in every conflict.

3. **Workspace-aware lockfile interpretation**  
   Establish the project root and avoid recursively treating every nested lockfile as a conflict. Multiple lockfiles can represent migration or intentional workspace structure. Default ambiguous cases to warnings, with evidence, rather than prescribing deletion.

4. **A small environment-contamination check**  
   Check a tightly allowlisted set of high-impact conditions, such as an active `VIRTUAL_ENV` that does not match the project or the presence of `PYTHONPATH`/`NODE_OPTIONS`. Do not dump the environment: values may contain credentials. Report only the minimum necessary evidence.

5. **Filesystem and platform semantics**  
   Measure free space on the volume containing the project, and optionally explicitly configured cache/temp volumes—not merely the current directory. Record OS/architecture and distinguish permission errors, unsupported platforms, and unavailable readings from healthy results.

Also make **parse coverage** explicit. Unsupported requirement syntax, an unreadable manifest, or an unrecognized version format must produce `unknown`/`error`, never an implicit pass.

## 3. Eight security and reliability pitfalls to test

1. **Version probes execute attacker-controlled PATH binaries**  
   Devflight may be non-mutating itself, but running `python --version` can execute a malicious replacement earlier in PATH. Test hostile filenames, shell metacharacters, hanging processes, enormous output, invalid UTF-8, and nonzero exits. Use fixed argument lists, no shell, timeouts, bounded output, reliable child termination, and visible executable paths. Document that “read-only” does not make third-party executables trustworthy.

2. **Repository-controlled files and paths exhaust resources**  
   Test oversized manifests, malformed JSON/TOML, deep nesting, unusual encodings, symlinks, disappearing files, and paths outside the project. Read only named allowlisted files, impose byte limits, avoid recursive discovery by default, and return structured probe errors.

3. **Allowlisting fields does not guarantee privacy**  
   Even permitted names, versions, URLs, paths, and environment metadata can contain usernames, internal hostnames, or secrets. Place canary secrets in selected and unselected fields during tests. Verify unselected fields are never read into reports, AI payloads, errors, debug logs, or crash output. Show the exact sanitized AI payload before transmission.

4. **Prompt injection and terminal/Markdown injection**  
   Manifest strings and model output are untrusted. Test instructions embedded in project metadata, raw HTML, terminal escape sequences, misleading links, and oversized model responses. Use strict schema validation, output limits, inert text rendering, raw-HTML disabling, and control-character escaping. AI failure must leave deterministic results unchanged.

5. **Incorrect version semantics create false confidence**  
   Build conformance cases for Python epochs, `~=`, `===`, wildcards, prereleases, and local versions; Node ranges, wildcards, prereleases, and invalid `engines` expressions. Use ecosystem-appropriate parsing rather than assuming one generic semver implementation matches every package-manager grammar. Unsupported expressions become `unknown`.

6. **Lockfile heuristics produce destructive advice**  
   Test monorepos, migrations, nested projects, missing manifests, and intentionally retained lockfiles. A filename alone should not trigger “delete this lockfile” or a hard CI failure. Recommendations must cite evidence and preserve uncertainty.

7. **Windows and filesystem behavior differs materially**  
   Exercise spaces and non-ASCII paths, `.exe`/`.cmd` resolution, PATHEXT, path-length limits, symlinks/junctions, different volumes, permission denial, and process-tree termination. Run the full fixture suite on macOS, Linux, and Windows rather than relying on POSIX-only path tests.

8. **Failure and plan semantics fail open**  
   Distinguish requirement violations from probe errors and usage errors in documented CI exit codes. Stable finding IDs and ordering should make identical inputs produce identical deterministic reports. AI/network unavailability must not turn failure into success, and an empty rollback list must render as “not established,” not “safe.”

## 4. Compact JSON Schema for an AI advisory plan

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["schema_version", "report_sha256", "source", "execution", "plans"],
  "properties": {
    "schema_version": { "const": "1.0" },
    "report_sha256": {
      "type": "string",
      "pattern": "^[a-f0-9]{64}$"
    },
    "source": {
      "type": "object",
      "required": ["kind", "provider", "model", "input_sha256"],
      "properties": {
        "kind": { "const": "ai-advisory" },
        "provider": { "type": "string", "maxLength": 100 },
        "model": { "type": "string", "maxLength": 200 },
        "input_sha256": {
          "type": "string",
          "pattern": "^[a-f0-9]{64}$"
        }
      },
      "additionalProperties": false
    },
    "execution": { "const": "not_supported" },
    "plans": {
      "type": "array",
      "maxItems": 20,
      "items": {
        "type": "object",
        "required": [
          "finding_ids", "summary", "preconditions",
          "manual_steps", "validation", "rollback", "risk"
        ],
        "properties": {
          "finding_ids": {
            "type": "array",
            "minItems": 1,
            "items": { "type": "string" }
          },
          "summary": { "type": "string", "maxLength": 300 },
          "preconditions": {
            "type": "array",
            "items": { "type": "string", "maxLength": 500 }
          },
          "manual_steps": {
            "type": "array",
            "minItems": 1,
            "items": { "type": "string", "maxLength": 1000 }
          },
          "validation": {
            "type": "array",
            "minItems": 1,
            "items": { "type": "string", "maxLength": 500 }
          },
          "rollback": {
            "type": "array",
            "items": { "type": "string", "maxLength": 500 }
          },
          "risk": { "enum": ["low", "medium", "high", "unknown"] }
        },
        "additionalProperties": false
      }
    }
  },
  "additionalProperties": false
}
```

Require every `finding_id` to resolve to the referenced deterministic report. There is deliberately no `argv`, `script`, `apply`, or download field. The schema cannot prove advice correct—or prevent shell syntax appearing in prose—so human review remains mandatory.

## 5. Concrete organic adoption plan

1. **Make the repository demonstrate value before asking for attention.**  
   Lead the README with the offline broken-repository demo, sample text/JSON/Markdown output, CI exit-code table, supported manifests, privacy behavior, and honest limitations. Include the OS test matrix and a short threat model.

2. **Recruit a small set of representative design users.**  
   Work with approximately 5–10 individual developers or small teams through existing relationships. Ask for false positives, confusing evidence, and time-to-first-useful-action—not testimonials. Convert reproducible failures into fixtures and regression tests. Keep telemetry absent or explicitly opt-in.

3. **Publish one substantive technical artifact.**  
   Explain the deterministic evidence model, why scans do not install packages, and where Devflight stops and tools such as mise or Topgrade take over. Use a real before/after onboarding example rather than a generic “AI-powered developer tool” announcement.

4. **Launch narrowly and participate normally.**  
   Share once in a small number of relevant communities whose self-promotion rules permit it. Answer technical questions, accept criticism, and avoid automated DMs, repeated reposting, unsolicited maintainer mentions, and comment-thread promotion.

5. **Create a contributor loop.**  
   Maintain a short roadmap, fixture-based “good first issue” tasks, schema documentation, and responsive triage. External bug reports and PRs are stronger adoption signals than stars.

6. **Use one restrained star request.**  
   After the quickstart or in release notes: “If Devflight is useful in your workflow, a voluntary GitHub star is appreciated.” Never gate features, demos, or support on stars, and never offer incentives for them.
