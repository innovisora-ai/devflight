# Security

Devflight 0.2 defaults to static inspection. `audit` and default `check`/`plan` do not
launch child processes or use the network. Their coverage is limited to the documented
project files and metadata; a clean report is not proof that a machine is secure.

Version probes require `--probe-tools`, with separate `--trust-project-tools` consent for
project-contained binaries. These binaries are not sandboxed and can access files readable
by the current user. Review the executables and their global configuration before opting
in. Optional AWS advice uses your own credentials and trusted credential providers.

The included Codex and Claude skills guide behavior. Their opt-in settings examples need
verification in the actual client and do not make a checkout or system hack-proof.

Please report security issues through GitHub's [private vulnerability reporting](https://github.com/innovisora-ai/devflight/security/advisories/new),
which is enabled for this repository. If unavailable, open a minimal issue requesting
a private reporting channel without disclosing exploit details or secrets. Security
response is currently best-effort for the 0.2 alpha; there is no response-time guarantee.

Never include credentials, AWS login codes, tokens, `.env` contents or private machine
inventories in public issues. Reports can include executable locations: review them before
sharing. See docs/architecture.md for process, file, rendering and AI trust boundaries.

Repository secret scanning, push protection and Dependabot security updates are enabled.
These offer additional detection and review signals; they do not detect every secret or
vulnerability and do not replace local isolation and dependency review.
