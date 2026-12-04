# Devflight development

Devflight inspects developer setup and project agent configuration. It never applies
upgrades or runs model-generated commands. Use the repository's
`$devflight-secure-development` skill for changes to subprocesses, file access,
dependencies, agent settings, or AI data transfer; read its linked workflow as needed.

Keep `audit` and default checks free of child processes and network traffic. Runtime
probes require explicit opt-in and separate trust for project-local tools. Preserve
unknown/incomplete results, bounded I/O, fixed argument lists, minimal child environments,
minimal AI payloads and inert reports. Skills are guidance, not an OS security boundary.

Use synthetic fixtures instead of real credentials. Do not add credentials, generated
private reports or global/live agent settings to the repository. Run meaningful offline
tests and Ruff for code changes. Test commands from a reviewed environment:

```sh
uv sync --locked
uv run --no-sync pytest -q
uv run --no-sync ruff check .
uv run --no-sync devflight audit --path .
```

Cloud smoke tests are explicit opt-in, use the developer's own account, and are never
part of CI. Respect the active user's spending limit; do not encode a maintainer's
credentials or account-wide budget into the public tool.

Main is protected. Push changes to a feature branch and open a reviewable PR; do not
merge or bypass protection without the active user's explicit approval. Agents may
prepare security-review drafts with approved:false. Never impersonate a human reviewer,
fabricate evidence, or claim that evidence hashes prove tests ran or an app is secure.
