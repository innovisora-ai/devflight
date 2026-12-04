# Review the change, not a stale checklist

Devflight's language-agnostic gate checks that required security review evidence is
bound to the current changed file bytes and the reviewed policy. Editing a file or
changing the effective policy invalidates the old review. Deleting an authorization
file still requires authorization review. A generic filename still requires the
baseline `general` review.

It works on bounded files regardless of programming language. It does not parse every
language, find every vulnerability, execute the declared tests, authenticate a reviewer,
or establish that an app is secure. An evidence hash is a content reference, not proof
that a test ran. Keep independent CI and GitHub human review as separate requirements.

## Prepare a review

Use a reviewed Devflight installation with the new `gate` command. This command is in
the proposed 0.3 source; the published 0.2 release does not contain it. Review and install
the PR source in an isolated environment before trying its executable code.

Commit the app changes first and select the actual full base commit SHA from the PR.
Run from the Git worktree root. The Git adapter refuses other dirty/untracked files,
sparse/assume-unchanged index entries, partial clones and ambiguous inputs. Git-ignored
files remain outside its committed inventory. It does not install or execute app code.

```sh
# Replace the placeholder with the full trusted base SHA, not HEAD~1 or a branch name.
devflight gate --path . --base BASE_COMMIT_SHA --draft
```

The draft is JSON on standard output. It has empty evidence and `approved: false`.
To save it, first review the destination and ensure it does not already exist:

```sh
mkdir -p .devflight
(set -C; devflight gate --path . --base BASE_COMMIT_SHA --draft > .devflight/security-review.json)
```

The shell performs that explicit file write. The gate never opens an output path or
overwrites an existing review. The one fixed review JSON path is excluded from the
subject inventory to avoid hashing its own approval. This exclusion is reported;
it is not a directory-wide exemption. It is review data, not executable configuration.

For each triggered category, provide a concrete threat, an abuse case, an inert test
command, the declared test result, an HTTPS artifact reference or matching
`urn:sha256:HASH`, the artifact's SHA-256, and a rollback plan. Run the reviewed tests
separately using the project's trusted tooling. CI artifacts are preferable to claims
in a chat message. Use synthetic tenants, inputs and secrets.

Only a real reviewer may fill in `human_review` after inspecting the bound change:

```json
{
  "reviewer": "YOUR_ACTUAL_REVIEWER_ID",
  "approved": true,
  "attestation": "I reviewed the changes and evidence bound to these digests."
}
```

Agents may draft evidence and keep approval false. They must not impersonate a reviewer,
invent successful tests, or set this approval without that person's explicit approval.
The JSON itself does not verify identity: enforce identity through protected PR reviews.

Evaluate the saved review:

```sh
devflight gate --path . --base BASE_COMMIT_SHA --format json
```

Exit 0 means evidence requirements and hashes matched on the inspected scope. Exit 1
means required approval/evidence is absent, stale or declared failing. Exit 2 means the
scope or input could not be verified. Neither 1 nor 2 may be treated as a passing gate.
An unfinished template can be incomplete until its fields are filled.

## What triggers review

| Category | Typical boundary | Abuse case to demonstrate |
| --- | --- | --- |
| general | Every listed change, including unfamiliar languages/filenames | A realistic misuse of the changed behavior |
| auth | Authentication, sessions, permissions and ACL paths | Another user's or tenant's object must be denied |
| input | Routes, handlers, parsers, validation and uploads | Malformed input, traversal or an injection payload is rejected |
| data | Models, schemas, migrations, storage and SQL | Unauthorized disclosure or cross-tenant mutation is blocked |
| infra | CI, deployment, agent settings and Devflight policy | A contributor cannot silently weaken the delivery boundary |
| deps | Ecosystem manifests and lockfiles | Dependency sources, versions and install hooks were reviewed |

Paths are conservative routing hints, not semantic code analysis. Add application-specific
globs in `.devflight/security-policy.json`. Built-in boundaries and the baseline review
cannot be removed by that policy. The Git adapter reads policy from the supplied **base
commit**, so weakening the proposed head policy does not weaken the current review.
Changing or deleting policy itself triggers infrastructure review.

The first adoption uses built-in policy when the base has none and reports
`policy_source: built-in-bootstrap`. Have a maintainer review that bootstrap before
making it a required check. Policy relaxations need their own human review.

## CI and trust anchors

The reviewed [manual GitHub workflow example](../examples/security-gate.workflow.yml)
checks out an immutable maintainer-selected checker separately from the application.
It installs only the checker from its lockfile and never installs/runs the application's
code. Copy and review it before activation. Supply full reviewed commit IDs; this
manual bootstrap is not an automatic required PR check. After adoption, derive the
actual PR base/head from trusted CI events and protect that workflow with CODEOWNERS.
Keep the installed checker pinned to a reviewed commit rather than the app PR's code.

Use an immutable, reviewed checker installation and the CI platform's trusted base/head
SHAs. Never let the review document choose its own base. Do not install the checker from
the untrusted application checkout. Keep the checker version, policy changes, CI workflow
and CODEOWNERS under maintainer review. A PR that can replace its own checker can bypass
any application-level gate.

The core `build_manifest`/`evaluate_gate` API is data-only and labels its scope
`explicit-file-inventory`; callers must establish inventory completeness. The `gate`
CLI deliberately opts into native Git child processes and derives a committed inventory.
`audit` and default `check`/`plan` retain their no-child-process behavior.

Native Git and repository Git metadata must already be trusted. Git may parse repository
configuration before commands run; this adapter is not a sandbox for hostile `.git`
stores or concurrent hostile writers. It disables hooks/fsmonitor/global configuration,
external diff/text conversion and lazy partial-clone fetches, and bounds captures/time.
No model-generated or review-document command is ever executed by the gate.

The current limits are 128 changed files, 256 KiB per file/document, and bounded Git
output. Known secret-store paths, symlinks, hardlinks and unverifiable files refuse passage
before source bodies are inspected. Binary/BOM content binds as exact bytes. Move a
large change into smaller reviewable changes rather than suppressing an unknown result.

## Practical acceptance example

A source change to `src/auth/authorize.go`, `app/auth.rs` or an equivalent Java/.NET/Ruby
file requires general and authorization evidence. Missing review blocks. A real reviewer
can approve concrete cross-user denial test evidence bound to those bytes. Another code
edit changes the digest and makes that review stale. This is the behavior tested by the
offline gate suite; the same mechanism does not establish that an asserted test is honest.

Use the [security playbook](security-playbook.md), [native agent workflow](secure-development.md),
[real-project findings](field-test-2026-12-04.md), and
[actual Claude client tests](claude-live-validation.md) alongside this gate.
