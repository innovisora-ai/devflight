# Field validation — December 4, 2026

## Python projects

Devflight detected a real local setup mismatch for all four sampled Python projects:
the selected system Python 3.9.6 is below their declared minimum. Selecting an existing,
reviewed Python 3.14.7 environment resolved that mismatch for Flask, HTTPX, and pip.
FastAPI still failed its contributor pin to Python 3.11 while passing its broader
package requirement. This is useful preflight feedback before an install; it establishes
a local interpreter mismatch, not a defect or exploit in any upstream project.

| Project | Supported Python declaration | System Python 3.9.6 | Selected Python 3.14.7 | Practical next action |
| --- | --- | --- | --- | --- |
| pallets/flask | `>=3.11` | Fails minimum | Range passes | Select a reviewed interpreter satisfying the existing range, then rerun. |
| fastapi/fastapi | `>=3.11`; contributor pin `3.11` | Fails minimum and pin | Range passes; contributor pin fails | Select the reviewed Python 3.11 environment for contributor work; keep the package range. |
| encode/httpx | `>=3.10` | Fails minimum | Range passes | Select a reviewed interpreter satisfying the existing range, then rerun. |
| pypa/pip | `>=3.10` | Fails minimum | Range passes | Select a reviewed interpreter satisfying the existing range, then rerun. |

All four default static checks returned exit 2 because interpreter versions remained
unverified. FastAPI's pin/range consistency passed without executing tools: the declared
Python 3.11 family overlaps `>=3.11`. With opt-in probes, system-PATH checks returned
exit 1 for all four; the reviewed-environment checks returned exit 0 for Flask, HTTPX,
and pip, and exit 1 for FastAPI. No false positive was observed for these supported
Python declarations. This small sample does not establish accuracy for other metadata.

A focused offline regression preserves the distinction between a package floor and a
contributor pin with observed Python versions 3.9.6, 3.11.13, and 3.14.7. It uses a
synthetic fixture containing only those declaration facts and does not execute FastAPI.

### Pinned Python inputs

The following are the exact downloaded files. Links identify immutable commit contents;
no complete upstream checkout or upstream dependency environment was created.

| Repository and exact commit | Downloaded paths |
| --- | --- |
| pallets/flask<br>`49943b5a94413a530761350f04e896f76e8d620e` | [pyproject.toml](https://github.com/pallets/flask/blob/49943b5a94413a530761350f04e896f76e8d620e/pyproject.toml), [uv.lock](https://github.com/pallets/flask/blob/49943b5a94413a530761350f04e896f76e8d620e/uv.lock) |
| fastapi/fastapi<br>`8e36534d99c08c75ee1cbaa76c2e902235bfe402` | [.python-version](https://github.com/fastapi/fastapi/blob/8e36534d99c08c75ee1cbaa76c2e902235bfe402/.python-version), [pyproject.toml](https://github.com/fastapi/fastapi/blob/8e36534d99c08c75ee1cbaa76c2e902235bfe402/pyproject.toml), [uv.lock](https://github.com/fastapi/fastapi/blob/8e36534d99c08c75ee1cbaa76c2e902235bfe402/uv.lock) |
| encode/httpx<br>`e347fb5e93b91f7cf63a575f595f33db8d90fe20` | [pyproject.toml](https://github.com/encode/httpx/blob/e347fb5e93b91f7cf63a575f595f33db8d90fe20/pyproject.toml), [requirements.txt](https://github.com/encode/httpx/blob/e347fb5e93b91f7cf63a575f595f33db8d90fe20/requirements.txt) |
| pypa/pip<br>`0d0a297457c29ebde0dad0341ed66ca36ad7db67` | [pyproject.toml](https://github.com/pypa/pip/blob/0d0a297457c29ebde0dad0341ed66ca36ad7db67/pyproject.toml) |

`requirements.txt` was retained as named HTTPX setup metadata; Devflight does not
resolve or validate its dependencies. Root lockfiles establish the sampled root's
lockfile presence; these checks do not prove dependency resolution or lockfile freshness.

## Node projects

The baseline Node checks found local manager mismatches that would otherwise appear
during setup. Node 26.3.1 satisfied the supported ranges it could interpret; that result
does not prove the upstream build or test suite works on this Node release.

| Selected root | Relevant declaration | Baseline observed result | Practical next action |
| --- | --- | --- | --- |
| Vite root | Node `^20.19.0 \|\| >=22.12.0`; pnpm `12.23.0` | Node passes; local pnpm 11.25.0 fails the exact manager pin. | Select the reviewed declared pnpm version before the project's normal locked install. |
| Express root | Node `>= 18` | Baseline parser incorrectly returned unknown for valid comparator whitespace; corrected parser passes Node 26.3.1 in the follow-up. No root lockfile was present. | Use the corrected parser; review the project's lockfile policy before creating a file. |
| Prettier root | Node `>=22`; Yarn `4.19.0` | Node passes; Yarn is absent from PATH. | Select the reviewed declared Yarn version, then rerun. |
| SvelteKit root | pnpm `12.21.0`; `engines.pnpm >=11.0.0` | Local pnpm 11.25.0 fails the exact pin. Follow-up now also checks and passes the manager engine range. | Satisfy the exact pin; the broader engine range does not replace it. |
| SvelteKit `packages/kit` | Node `>=22.17` | Node passes; a missing-lockfile warning reflects the selected nested root. | Review the workspace root and shared lockfile before acting on this warning. |

The Express comparator-whitespace case exposed a Devflight coverage bug. After comparator
whitespace handling was corrected, two retained follow-up checks returned the expected
results: static inspection remained unknown (exit 2), and opt-in Node 26.3.1 inspection
passed the requirement (exit 0, with the lockfile review warning still visible). An
independent npm/node-semver 7.8.1 comparison matched nine supported comparator, hyphen,
and OR results; two malformed expressions remained unknown in Devflight.

The SvelteKit baseline exposed an omitted manager engine check. After adding checks for
the selected npm/pnpm/Yarn/Bun manager, two retained SvelteKit root reruns confirmed that
pnpm 11.25.0 passes `engines.pnpm >=11.0.0` while still failing `packageManager`'s exact
12.21.0 pin. Static inspection left the observed manager comparison unknown (exit 2)
but verified that the pin and range agree. Opt-in inspection retained the useful exact-pin
failure (exit 1). Unselected manager engine fields do not require installing unrelated
managers. No new upstream problem was inferred from this Devflight coverage improvement.

### Pinned Node inputs

| Repository and exact commit | Downloaded paths |
| --- | --- |
| vitejs/vite<br>`c126c33a8bf9d7b7ad0adce2a37d8b434c6a76c3` | [package.json](https://github.com/vitejs/vite/blob/c126c33a8bf9d7b7ad0adce2a37d8b434c6a76c3/package.json), [pnpm-lock.yaml](https://github.com/vitejs/vite/blob/c126c33a8bf9d7b7ad0adce2a37d8b434c6a76c3/pnpm-lock.yaml) |
| expressjs/express<br>`43fca52d28a422c8be48fd489cbd4f2d6152bab6` | [package.json](https://github.com/expressjs/express/blob/43fca52d28a422c8be48fd489cbd4f2d6152bab6/package.json) |
| prettier/prettier<br>`4ee3d36b3fd31532c11f41ce8e75b11dfea1fa2e` | [package.json](https://github.com/prettier/prettier/blob/4ee3d36b3fd31532c11f41ce8e75b11dfea1fa2e/package.json), [yarn.lock](https://github.com/prettier/prettier/blob/4ee3d36b3fd31532c11f41ce8e75b11dfea1fa2e/yarn.lock) |
| sveltejs/kit<br>`dab7fc5bd1e131c43e29f53143fdb64d3b3083b2` | [package.json](https://github.com/sveltejs/kit/blob/dab7fc5bd1e131c43e29f53143fdb64d3b3083b2/package.json), [pnpm-lock.yaml](https://github.com/sveltejs/kit/blob/dab7fc5bd1e131c43e29f53143fdb64d3b3083b2/pnpm-lock.yaml), [packages/kit/package.json](https://github.com/sveltejs/kit/blob/dab7fc5bd1e131c43e29f53143fdb64d3b3083b2/packages/kit/package.json) |

Selecting `packages/kit` intentionally excludes parent workspace context. Devflight does
not infer all monorepo policies by walking upward or recursively scanning packages. The
root's undeclared Node pin and the nested package's absent local lockfile are review
prompts, not evidence that the whole repository lacks those policies.

### Static configuration audit follow-up

Five additional static audits inspected these already downloaded Node metadata slices.
Vite declared `preinstall` and `postinstall` lifecycle hooks, producing a review warning.
These names identify code-execution entry points to review before installation; their
presence is not a vulnerability. The audit did not execute or include their commands.

| Selected root | Actual audit signal | Practical next action |
| --- | --- | --- |
| Vite root | Root lifecycle hook names `preinstall`, `postinstall`; warning. | Review the declared hooks and dependencies before installation; use a disposable environment without secrets for untrusted code. |
| Express root | No supported root lifecycle hook flagged in the sampled file. | This limited result does not clear dependencies, source, or other configuration. |
| Prettier root | No supported root lifecycle hook flagged in the sampled file. | Review the selected workspace and dependency setup separately. |
| SvelteKit root | No supported root lifecycle hook flagged in the sampled file. | Keep the parent workspace context in view when reviewing package setup. |
| SvelteKit `packages/kit` | No supported root lifecycle hook flagged in the sampled file. | Review the parent workspace as well; this root does not include it. |

All five returned exit 0 under the default fail-on-failure policy; Vite's warning remains
visible. These five follow-ups, two Express parser reruns, and two SvelteKit manager-engine
reruns are separate from the 26 baseline reports: 35 retained metadata-validation reports
in total. Each audit
reported one inspected named configuration file, `package.json`, plus root dotenv
metadata in the snapshot. Dependencies' lifecycle hooks, ignored local files, effective
agent permissions, and actual sandbox enforcement were not assessed.

## Method and observed tools

Baseline: Devflight 0.2.0 at commit
`1b59f052880e4091adb0becf6e12442b280a3602`, on macOS arm64.
Eight public repositories supplied 16 named files and nine selected project roots
(four Python roots, four Node roots, and one additional nested Node package). GitHub
commit/tree/blob metadata pinned the inputs; downloaded file hashes were recorded in
private local reports. Upstream source instructions were not followed.

The initial sample contains 26 reports: nine static checks, thirteen explicit local-tool
checks, and four static Python-snapshot configuration audits. The Python subset has
16 reports; the Node subset has 10. Nine follow-up reports are recorded separately:
five Node configuration audits, two Express checks after the comparator fix, and two
SvelteKit checks after manager-engine coverage was added. Synthetic regression tests and
the separate Claude live-client exercise are outside these metadata report counts.

| Locally selected tool | Observed version or state |
| --- | --- |
| Git | 2.54.0 |
| System PATH Python (`/usr/bin/python3`) | 3.9.6 |
| Reviewed existing Devflight environment Python | 3.14.7 |
| uv | 0.11.20 |
| Node | 26.3.1 |
| pnpm | 11.25.0 |
| Yarn | Missing from PATH |

Default inspection locates PATH candidates without executing them. Opt-in
`--probe-tools` runs bounded version probes for the selected trusted tools. These
versions describe that PATH selection. They do not predict the interpreter that uv,
tox, a shell startup script, or a future activated environment may choose. The second
Python run prepended an already reviewed local environment to PATH; it installed or
upgraded nothing. Project-local binaries would require the additional explicit trust flag.

No upstream install, build, test, lifecycle hook, MCP server, or application was run.
No model request or paid cloud call was used for this metadata validation. Downloading
metadata was the only upstream network work; the Devflight checks themselves were local.

The four Python-snapshot audits reported only their limited configuration coverage.
Downloaded slices omit source, dependency environments, CI and container directories,
user/managed agent settings, and ignored local files. These results establish neither
full-project security nor a vulnerability assessment. No upstream exploit was claimed.

## Claude live configuration validation

The separate [Claude validation](claude-live-validation.md) passed the actual client
with synthetic canaries in both home layouts. A capped real-model Bedrock Haiku 5.5
confirmation also completed: actual Bash dotenv reads returned PermissionError, a
synthetic API key was absent, and a permitted workspace write succeeded. These checks
are separate from the 35 metadata reports and do not establish application security.
