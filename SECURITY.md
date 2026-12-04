# Security

Devflight runs version probes for installed tools. It does not sandbox those binaries.
Only run it where you trust the selected executables and their global configuration.
It does not establish that a system is vulnerability-free or that an upgrade is safe.

Please report security issues privately through GitHub's **Report a vulnerability**
feature if enabled for the repository. If unavailable, open a minimal issue requesting
a private reporting channel without disclosing exploit details or secrets. Security
response is currently best-effort for the 0.1 alpha; there is no response-time guarantee.

Never include credentials, AWS login codes, tokens, `.env` contents or private machine
inventories in public issues. Reports can include executable locations: review them before
sharing. See docs/architecture.md for process, file, rendering and AI trust boundaries.
