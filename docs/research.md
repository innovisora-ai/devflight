# Research and design decisions

Research checked on December 4, 2026. This is a scoped product hypothesis, not evidence
of product-market fit or user testing.

The [v0.2 deep audit](audit-2026-12-04.md) records the later implementation review,
reproduced defects, static-security additions, and current trust boundaries.

| Primary source | Finding | Decision |
| --- | --- | --- |
| [Topgrade](https://github.com/topgrade-rs/topgrade) | Detects installed tools and invokes upgrade workflows | Complement existing upgrade tools with project compatibility evidence and a reviewable plan |
| [mise CLI](https://mise.jdx.dev/cli/) | Already provides tool management, doctor, outdated and audit commands | Focus on a portable Python/Node project preflight; avoid claims of being the first diagnostic CLI |
| [uv Python versions](https://docs.astral.sh/uv/concepts/python-versions/) | Managed interpreters, project requirements and interpreter selection are separate concerns | State exactly which PATH runtime was observed; do not infer the IDE's interpreter |
| [Python Packaging specifiers](https://packaging.pypa.io/en/stable/specifiers.html) | Python requirements use PEP 440 semantics | Use `packaging.SpecifierSet` |
| [semantic-version](https://python-semanticversion.readthedocs.io/en/latest/guide.html) | Provides npm-specific range matching | Use `NpmSpec` for Node and exact package-manager requirements |
| [Amazon Ergo model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0.html) | Ergo supports Converse and US/global cross-region inference | Add optional advisory explanations via the developer's existing AWS CLI credentials |
| [AWS credits](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/useconsolidatedbilling-credits.html) | Credits apply automatically to eligible charges until exhausted or expired | Verify credits for development; never expose the maintainer's account as a public inference backend |

## Ergo's role

Amazon Ergo-1.0 was actually invoked through Bedrock for an architecture review during
development. Its critique recommended a narrow repository-scoped preflight, deterministic
pass/fail evidence, explicit unknown states, conservative lockfile warnings, bounded probes,
a previewable minimal AI payload, and plans that cannot execute changes. Those recommendations
informed the implementation and regression tests. See the [review transcript](ergo-design-review.md)
for the public-facing response and provenance; no credentials, credit balances or account
identifiers are included.

The initial review hit its output-token limit during reasoning and produced no final answer.
A second request using low reasoning effort returned a complete review. Devflight therefore
checks stop reasons, rejects truncated advice and does not retry paid requests automatically.

## Validation needed after launch

Invite a small set of Python/Node developers to try the offline demo and a real checkout.
Measure time to a useful finding, false positives, and whether plans resolve setup problems.
Turn reproducible failures into fixtures before expanding scope. No usage, adoption,
benchmark advantage, vulnerability-detection accuracy or star-growth claims are made.
