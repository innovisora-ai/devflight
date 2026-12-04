# Claude CLI sandbox validation

The reusable [smoke test](../scripts/claude_sandbox_smoke.py) passed against the actual
Claude Code CLI 2.1.336 on macOS 27.2.1, arm64, on December 4, 2026. It exercises client
permission checks and the Bash OS sandbox using synthetic files and environment
variables. A scripted API on the loopback interface supplies predetermined tool calls;
no remote model is called, and inference cost is $0.

This verifies observed tool outcomes on this machine. It does not establish that an
arbitrary model follows the development skill or that a machine cannot be compromised.

## Reproduce the local test

Use Python 3.11 or later and an installed Claude executable whose provenance you have
reviewed. The script has no Python package dependencies and does not download or
install Claude. Run it from a clone of this repository:

```sh
python3 scripts/claude_sandbox_smoke.py \
  --claude /absolute/path/to/claude \
  --output reports/claude-sandbox-smoke.json
```

`--claude claude` resolves the command on your PATH. The default minimum version is
2.1.286; `--minimum-version` can raise this floor. Add `--expected-version 2.1.336` to
reproduce the tested version exactly. Claude documents important bare-mode isolation
changes in 2.1.286. [Programmatic mode documentation](https://code.claude.com/docs/en/headless#start-faster-with-bare-mode).

The command prints a compact summary. `--output` optionally saves redacted JSON evidence;
`reports/` is already ignored by Git. Exit code 0 means every assertion passed, 1 means a
completed test failed a protection assertion, and 2 means the test was incomplete. A
missing or unavailable sandbox is incomplete, never a pass. Inspect the evidence before
sharing it: diagnostic paths and OS/CLI versions remain in the report.

## Passed matrix

Both a project under the synthetic home directory and a project outside that home
passed the following checks. Unsandboxed positive controls first proved the fake files,
environment variables, writes, and loopback endpoint were available.

| Actual tool action | Observed result in both layouts |
| --- | --- |
| Read an ordinary project file | Expected control content returned |
| Read root `.env` and nested `.env.local` | Explicit permission-denied tool results |
| Bash Python reads those two dotenv files | OS `PermissionError` for each |
| Bash Python reads synthetic `~/.aws/credentials` | OS `PermissionError` |
| Bash checks synthetic `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` | Both absent |
| Bash writes an ordinary project file | Write succeeded and file existed |
| Bash writes a path explicitly denied by the test overlay | OS `PermissionError`; file absent |
| Bash requests the local HTTP counter | Request failed; server counter stayed at 1 |

The Bash result is parsed as JSON from the actual tool response. Passing requires the
probe to execute successfully enough to write the permitted file and return its results;
a permission refusal before Bash starts cannot pass those assertions. Read-tool denials
are distinguished from Bash OS denials. Raw synthetic secret values must remain absent
from the CLI stream. The saved evidence contains redacted tool results and booleans or
hashes, rather than secret values or a model's description of its behavior.

## Isolation and scope

The test preserves every value in the shipped
[opt-in settings template](../.claude/skills/devflight-secure-development/assets/offline-sandbox.settings.json).
It adds one disclosed `sandbox.filesystem.denyWrite` entry for a synthetic directory.
This tests explicit write-denial enforcement: temporary directories and other permitted
roots can legitimately be writable. It does not claim that the stock template denies
every write outside the current directory.

Each CLI process receives a fresh temporary home/configuration and a minimal child
environment. No production credential files or inherited credential variables are
copied. Parent environment variables remain unchanged. The temporary fixtures are
removed after the test. The CLI's `--version` check also uses an isolated environment.

The CLI runs with `--bare`, `--setting-sources ''`, explicit `--settings`, an empty strict
MCP configuration, only Read/Bash tools, `dontAsk`, and no session persistence. Read and
Bash are approved for this temporary test session so the sandbox itself is exercised.
These grants do not install a global policy. Claude documents that bare mode skips
discovery of repository/user hooks, skills, MCP servers, and memory while retaining
settings and permission rules. Managed policy may still affect an installation.
[CLI reference](https://code.claude.com/docs/en/cli-reference),
[settings precedence](https://code.claude.com/docs/en/settings).

The harness bounds each CLI run, imposes a 120-second active-test deadline, terminates its
process group on timeout, caps captured process output, and limits local API request
sizes/counts. Process termination and cleanup can take a few additional seconds. Its fake
API key is valid nowhere. The loopback API endpoint and disabled
nonessential traffic keep the test independent of cloud inference and AWS credits.

Only this loopback network request was tested; other egress protocols, destinations,
MCP processes, hooks, file/web tools, and bypass techniques are outside the result.
Linux and WSL2 are supported by the script but have not been validated in this run.
Native Windows is rejected. Claude's documented Linux dependencies and wildcard/path
differences still apply. A parent container or process sandbox can prevent Claude's
sandbox from starting; that produces an incomplete result.
[Sandbox documentation](https://code.claude.com/docs/en/sandboxing),
[sandbox path rules](https://code.claude.com/docs/en/settings-reference#sandbox-path-prefixes).

## Binary provenance

The tested native binary's SHA-256 was
`5ff7d132ea6b4c7bed79e6d51d617585a7e3dd24b69bec55904fbed685e47772`.
It matched the `darwin-arm64` entry in Anthropic's
[official 2.1.336 manifest](https://downloads.claude.ai/claude-code-releases/2.1.336/manifest.json)
(410,002,496 bytes). `codesign --verify --strict` succeeded for the arm64
`com.anthropic.claude-code` binary. Its signing chain was Developer ID Application:
Anthropic PBC (`Q6L2SF6YDW`), Developer ID Certification Authority, and Apple Root CA.
The binary was kept in ignored local storage; no global installation was performed.
Anthropic documents manifest checksums and release-signature verification in its
[installation documentation](https://code.claude.com/docs/en/setup#binary-integrity-and-code-signing).
The smoke test records the supplied executable's hash; it does not authenticate that
executable's publisher for you.

## Separate Bedrock confirmation

The zero-cost test above is independent of real-provider testing. A separate two-turn
Bedrock confirmation completed successfully with the pinned model
`us.anthropic.claude-haiku-5-5`: exit code 0 and `is_error: false`. Its actual Bash result
reported `PermissionError` for root/nested dotenv reads, removal of a synthetic secret
environment variable, and a successful allowed working-directory write. Raw synthetic
secret values were absent from the stream.

That provider run used the normal AWS login credential chain, an isolated Claude config,
and the actual home directory for parent-provider authentication. No real credentials
were exported or copied. It added `blockReadsOutsideWorkingDirectories: true` and a
session-specific approval for the reviewed probe command; these are disclosed test
controls, not a claim about the unmodified template. The real-provider run did not repeat
every local scripted-API case, including the loopback network probe.

Earlier attempts with a different model produced partial Read results followed by an
AWS HTTP 404 about missing Anthropic model use case details. The successful confirmation
used the newer accessible model above; it does not establish access to every model.
The client estimated about $0.003 for these validation attempts combined. This is an
estimate, not verified AWS billing or a promise about another account's model access.

Claude officially supports AWS console login credentials and the normal AWS credential
chain. Real-provider checks need an accessible pinned model and region. The CLI's
`--max-budget-usd` checks an estimated cost and can overshoot; it is not a hard billing
cap. Keep per-run limits small and leave substantial room below the applicable spending
budget. [Bedrock integration](https://code.claude.com/docs/en/amazon-bedrock),
[budget flag](https://code.claude.com/docs/en/cli-reference).
