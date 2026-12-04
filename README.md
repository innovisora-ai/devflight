<div align="center">

# Devflight

**Check your developer setup. Get an upgrade plan you can review.**

[![CI](https://github.com/innovisora-ai/devflight/actions/workflows/ci.yml/badge.svg)](https://github.com/innovisora-ai/devflight/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)

A local CLI for Python and Node toolchain drift. Offline checks, reproducible findings,
and optional Amazon Ergo explanations through your own AWS account.

</div>

```text
$ devflight demo --offline

DEVFLIGHT | developer environment preflight
Fictional offline demo. No host inspection or model request.
Linux / x86_64 | scope: fictional-demo
1 pass | 2 fail | 1 warn | 0 unknown

[FAIL] Python runtime does not satisfy the project
  Evidence: Observed 3.10.16; pyproject.toml requires >=3.12,<3.14.
  Review: Select Python 3.12 or 3.13 with your existing version manager.

[FAIL] pnpm is missing
  Evidence: package.json declares pnpm@9.15.0, but no pnpm executable was found.

[WARN] Multiple root lockfile families
  Review: Confirm whether this is an intentional migration before changing any file.
```

## Try it

Requires Python 3.11+. With [uv](https://docs.astral.sh/uv/getting-started/installation/):

```sh
uvx --from git+https://github.com/innovisora-ai/devflight@v0.1.0 devflight demo --offline
```

Install the CLI:

```sh
uv tool install git+https://github.com/innovisora-ai/devflight@v0.1.0
devflight check --path /path/to/your/project
devflight plan --path /path/to/your/project
```

Or install the tagged source with `pip` in a virtual environment:

```sh
python -m pip install 'git+https://github.com/innovisora-ai/devflight@v0.1.0'
```

No AWS account is required for checks or deterministic plans. The package is distributed
from this repository; there is currently no official PyPI release.

## What it checks

| Check | Sources and behavior |
| --- | --- |
| Python compatibility | `pyproject.toml` → `project.requires-python`, `.python-version`; PEP 440 ranges and numeric pins |
| Node compatibility | `package.json` → `engines.node`, `.nvmrc`, `.node-version`; npm ranges and numeric pins |
| Package manager version | Exact `packageManager` versions for npm, pnpm, yarn, and bun |
| Required tools | Git, relevant runtimes, managers selected by root lockfiles, uv for `uv.lock`, Docker for `Dockerfile` |
| Lockfile ambiguity | Multiple manager families or mismatch with the declared manager; warnings preserve migration uncertainty |
| Shell overrides | Presence of `PYTHONPATH`/`NODE_OPTIONS`; active virtual environment mismatch; values are omitted |
| Disk space | Free space on the project's volume, with a configurable minimum |
| Check coverage | Malformed, oversized, symlinked, unreadable, or unsupported declarations become `unknown` |

Devflight scans one explicitly selected project root. Run it separately for workspace
packages. Numeric `.nvmrc`/`.node-version` pins are supported; aliases such as `lts/*`
are `unknown`, because an offline check cannot resolve a current release alias.
All supported declarations are checked against the observed PATH runtime. Devflight
accepts Python prereleases only when the version specifier explicitly allows one. It
does not activate version managers, discover every interpreter, or prove that two
declarations have a nonempty intersection when the runtime is missing.

## Reports and CI

```sh
devflight check --format json > report.json
devflight plan --format markdown > plan.md
devflight check --fail-on warn --min-free-gb 5
```

| Exit | Meaning |
| --- | --- |
| `0` | No failures or incomplete checks; warnings are allowed unless `--fail-on warn` |
| `1` | A requirement failed, a required tool is missing, or strict mode found warnings |
| `2` | Incomplete/unknown checks, usage/configuration error, or failed requested AI advice |

If both failures and unknowns exist, `1` takes precedence. The fictional demo always
returns `0`, so it is safe to use as an installation smoke check. Finding IDs and JSON
schema version `1.0` support scripting; human-readable text can change between releases.

To check a trusted repository in CI after installing Devflight:

```yaml
- run: devflight check --path . --format json
```

## Optional Ergo advice

Devflight uses the AWS CLI's existing credential flow. Sign in with an account or role
authorized to invoke Ergo, then inspect exactly what the AI would receive:

```sh
aws login
devflight plan --preview-ai
devflight plan --ai --send-report --region us-east-1
```

The AI payload contains finding IDs/statuses, known tool names/numeric versions, and
coarse OS/architecture. It excludes raw evidence, version constraints, paths, project
names, source code, dependencies, credentials, and environment values. The model therefore
explains priorities and manual steps; the local report remains the source for exact targets.

Ergo is advisory: it cannot change check results or run upgrade commands. Output is
validated against the existing findings. Truncated/invalid responses fail explicitly;
the CLI makes no automatic inference retries.

The default model is `us.amazon.ergo-1.0`, using US cross-region inference. Choose
`--model global.amazon.ergo-1.0` deliberately if global routing is acceptable, and use
`--profile NAME` for a named AWS profile. Model access and availability vary by account.

**Usage is billed to the developer's AWS account.** Eligible AWS credits apply automatically;
Devflight cannot reserve credits or guarantee a credit-only spend limit. The default
response cap is 12,000 tokens, including reasoning. See [AWS setup and pricing](docs/aws.md).
There is no shared API key, public hosted proxy, or connection to Innovisora's AWS credits.

## Safety and limits

Checks invoke installed binaries with fixed version arguments and bounded execution.
Those binaries must be trusted: Devflight is not a sandbox. Probes run in a temporary
directory and suppress `NODE_OPTIONS`/`PYTHONPATH`; some tools may still read their global
configuration. PATH selection may differ from an interpreter selected by your IDE or shell.

Scans do not install packages, run project scripts, upgrade tools, delete lockfiles,
perform cleanup, collect telemetry, or inspect credential files. These checks are
not a vulnerability audit or an assertion that your tools are the latest versions.
Rendered plans escape terminal controls and Markdown/HTML syntax. Review reports before sharing.

The first release is an alpha. CI exercises macOS, Linux, and Windows; that matrix is
not a claim that every version-manager shim or Windows batch wrapper is supported.
See [architecture](docs/architecture.md), [research](docs/research.md), and [security](SECURITY.md).

## Contribute

Useful early contributions: a reproducible failing fixture, fewer false positives,
workspace-root handling, and tests for real version-manager setups. See [CONTRIBUTING.md](CONTRIBUTING.md).

If Devflight is useful in your workflow, a voluntary GitHub star is appreciated.

Built by [Innovisora AI](https://github.com/innovisora-ai). Apache-2.0 licensed.
