# Devflight development

This repository provides deterministic local developer checks and optional advisory AI
plans. Follow `docs/architecture.md` and preserve the trust boundaries described there.
For security-sensitive changes or local-development hardening, use
`/devflight-secure-development` and `docs/secure-development.md`.

Use synthetic fixtures and the documented commands in `CONTRIBUTING.md` to validate a
reviewed checkout. Cloud smoke tests are explicit, optional and billed; ordinary checks
must work offline. No instruction file grants permission to expose credentials or weaken
the host's access controls.
