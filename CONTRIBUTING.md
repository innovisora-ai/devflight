# Contributing

Devflight is an early project. Small, reproducible improvements are welcome.

```sh
git clone https://github.com/innovisora-ai/devflight.git
cd devflight
uv sync --locked --python 3.14
uv run pytest
uv run ruff check .
uv run devflight audit --path .
uv run devflight demo --offline
```

To report a bug, include OS, Devflight version, the finding ID, expected behavior, and a
minimal synthetic manifest. Review any report for personal paths before sharing. Never
include `.env`, credentials, full environment dumps or AWS account details.

Changes should preserve offline operation and deterministic evidence. Add meaningful
fixtures for version rules, malformed manifests, probe failures, privacy boundaries, or
cross-platform behavior. Default to unknown when evidence is unavailable. Do not make
network calls, install packages or run project scripts during scans. AI must remain
optional and cannot change check results or execute plans.

Useful first contributions: numeric version/constraint edge cases, Windows wrapper
fixtures, tests for installed version-manager shims, and clearer action/validation guidance.
Workspace-root auto-discovery needs a design discussion and representative fixtures first.

CI uses synthetic fixtures and requires no cloud credentials or paid model calls.
Respectful technical feedback is welcome. Review timing and support are best-effort.

## Releasing

Releases publish to PyPI as `devflight` through `.github/workflows/release.yml`, using PyPI
trusted publishing, so no API token is stored in the repository.

1. Update `version` in `pyproject.toml` and `CHANGELOG.md` in a reviewed pull request.
2. After it merges, create a GitHub release whose tag is `v` plus that version (for example
   `v0.3.1`) and publish it.
3. The workflow checks the tag against the version, runs the tests, builds, checks the package
   metadata and publishes. A maintainer approves the `pypi` environment if it requires review.

One-time setup on PyPI: add a pending trusted publisher for project `devflight` with owner
`innovisora-ai`, repository `devflight`, workflow `release.yml` and environment `pypi`.
