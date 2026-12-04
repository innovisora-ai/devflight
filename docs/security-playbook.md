# Secure application development playbook

Use this for a feature in any language, including work written with an AI coding agent.
Identify the actual framework and deployment environment, then use their maintained
security APIs and official documentation. These are review patterns and inert examples,
not executable setup, permission grants, a universal source-code scanner, or proof that
an application is secure. Read only the sections relevant to the changed boundary.

## Start with one concrete security claim

Before implementing a sensitive feature, describe its users, valuable data, entry points,
and the places where data crosses a trust boundary. Include the browser, API, worker,
database, object store, external service, and AI provider when they exist. Separate local
development credentials from application credentials. Keep the model updated when the
feature changes. [OWASP threat modeling](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html).

Use a small review note:

```text
Feature: download an invoice
Actor and data: signed-in customer; private invoice and storage object
Boundary: browser input -> API authorization -> tenant-scoped DB -> download
Invariant: only a currently authorized member can download this invoice
Allowed case: permitted user downloads their own customer's invoice
Abuse case: another customer changes the invoice ID and requests the same route
Control: verified membership, tenant-scoped lookup, per-object policy, scoped download
Evidence: positive and negative tests through the production authorization path
Rollback: disable the new route while preserving stored data
```

Choose a control and an observable test for each material abuse case. Prioritize effects
such as data disclosure, privilege escalation, financial duplication, and resource
exhaustion; a long generic checklist is less useful than a tested boundary.
[OWASP abuse cases](https://cheatsheetseries.owasp.org/cheatsheets/Abuse_Case_Cheat_Sheet.html).

## Identity, authorization, and tenant isolation

Authentication establishes identity. Authorization decides whether that identity may
perform this operation on this object. Enforce authorization on the server for every
access path, deny unspecified access, and check the actual object/action. A hidden UI,
unguessable identifier, signed-in session, or administrator-looking request field does
not establish permission. [OWASP authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).

For shared applications, a tenant is a customer/account boundary. Treat a tenant ID in
a URL, header, or job as an untrusted selector. Verify current membership or service
authority before establishing tenant context. Scope database access, cache keys, object
storage, search/export endpoints, queues, and workers where data or permissions vary by
tenant. Reset reused request/connection context. Test through the real application role;
a database superuser or an RLS-bypassing role cannot demonstrate row-level isolation.
[OWASP tenant isolation](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html).

Illustrative pseudocode, requiring the framework's real APIs:

```text
actor = verify_session(request)
tenant = require_current_membership(actor, request.tenant_selector)
invoice = query_with_bound_values(
    "SELECT ... FROM invoices WHERE tenant_id = ? AND id = ?",
    [tenant.id, request.invoice_id])
if invoice is absent: return not_found
require_permission(actor, "download", invoice)
return authorized_download(invoice.storage_key)
```

Tenant scoping and parameterization solve different problems. Also enforce permissions
within a tenant, such as whether one employee can access another employee's invoice.
Check bulk/list/export routes, delayed jobs, and signed-download creation as carefully as
the single-object route.

## Inputs reaching queries, commands, browsers, and files

Bind SQL values through the database API. Use application-owned choices for table names,
sort fields, and directions that cannot be bound. Review ORM raw-query escape hatches
and NoSQL operator objects; selecting an ORM does not make interpolated query text safe.
Use a constrained application database role. [OWASP query prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html).

Use argument arrays and fixed executable paths for necessary subprocesses. Avoid a shell
when an API suffices, validate allowed options, and bound input, output, runtime, and
working directories. Treat filenames and model output as data. A generated repair plan
is never permission to execute it. Use the [local-agent workflow](secure-development.md)
to review executable repository/configuration inputs first.

Keep framework template escaping enabled and encode for the actual output context. HTML
text, attributes, JavaScript, and URLs have different rules. Prefer text insertion APIs
over parsing strings as markup; use a maintained sanitizer only when rich HTML is an
explicit requirement. [OWASP XSS prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html).

For file access, prefer application-generated IDs mapped to server-owned paths. When
paths are required, resolve and check containment using path components, account for
absolute paths/symlinks, and use directory-confined filesystem APIs when available.
Do not rely on removing `../` or on a string prefix such as `/uploads` matching
`/uploads-other`. Avoid check/use races when an attacker can change the filesystem.
[OWASP path containment](https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html).

## Outbound requests and uploads

An arbitrary URL can turn your server into a client of internal systems (SSRF). Prefer
known destination identifiers over raw URLs. Where outbound destinations are necessary,
use reviewed scheme/host/port rules, validate resolved IPv4/IPv6 destinations, and enforce
egress policy at the network boundary. Disable redirects or revalidate every target.
Account for DNS changes and block unintended internal, loopback, link-local, and metadata
access. Bound response size and time; never forward incoming credentials by default.
[OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

For uploads, authorize both upload and retrieval; generate storage names and isolate
files from executable web content. Allow only needed types, check content as appropriate,
and distrust client MIME headers and filenames. Bound size, count, decompression, and
processing time. Keep parsers updated; isolate document/media conversion with minimal
filesystem and network access. A file signature or malware scan alone is insufficient.
[OWASP upload controls](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html).

## Sessions, passwords, and cryptography

Prefer the framework's maintained session/authentication facilities. In production,
enforce HTTPS and appropriately scoped `Secure`, `HttpOnly`, explicit `SameSite` cookies.
Rotate session identifiers after login or privilege changes, expire/revoke sessions,
and verify logout/reset behavior. Avoid exposing long-lived credentials to browser
JavaScript. [OWASP sessions](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

For cookie-authenticated state changes, enable the framework's CSRF protection and
appropriate origin validation. Do not mutate state through GET. SameSite and CORS are
not substitutes for authentication or object authorization; SameSite alone has important
deployment-specific gaps. [OWASP CSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).

Use a maintained password-hashing facility with a suitable adaptive algorithm, such as
Argon2id where supported, and current documented parameters. Do not encrypt passwords
for later recovery or use a fast general hash. Keep reset/verification tokens short-lived
and purpose-bound. [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

Use reviewed cryptographic libraries, OS randomness, authenticated encryption where
needed, and scoped key-management services. Do not invent encryption, hand-roll RSA
padding, reuse nonces, or put encryption keys beside ciphertext without an appropriate
key boundary. Choose algorithms and migration plans from current standards and the
application's requirements. [OWASP cryptographic storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html).

## Safe defaults, secrets, errors, and abuse resistance

Production defaults should disable debug consoles and verbose exception pages, use
least-privileged identities, and leave optional administrative endpoints unavailable
until explicitly configured. Return useful generic errors with a correlation identifier;
keep restricted diagnostic detail on the server. [OWASP error handling](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html).

Use structured security logs with access/retention controls. Record relevant actions and
denials without credentials, session tokens, request bodies, or unnecessary personal
data. Sanitize untrusted log fields and test that failures do not dump secrets.
[OWASP logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).

Keep production secrets out of developer fixtures, AI prompts, repositories, and build
artifacts. Prefer scoped workload identities and short-lived credentials; document
rotation and revocation. Redaction is a final safeguard, not permission to collect a
secret. [OWASP secrets lifecycle](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html).

Bound expensive operations with deadlines, concurrency/queue limits, and appropriate
per-user/tenant plus service-wide quotas. Test repeated and concurrent state changes;
use transactions and scoped idempotency where the business operation requires them.
Include resource exhaustion and replay in the feature's abuse cases.

## Dependencies and delivery

Review package provenance, exact source/registry, lockfile changes, install hooks, build
tools, agent skills, MCP servers, and CI actions. Pin/reproduce reviewed versions and
keep a process for updates; a pinned malicious package stays malicious. Verify available
artifact provenance against expected signer, builder/source identity, and digest.
Signature presence alone does not establish those expectations.
[OWASP supply-chain security](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html),
[SLSA verification](https://slsa.dev/spec/v1.2/verifying-artifacts).

Run appropriate framework/language security, dependency, and regression checks after
reviewing their execution. Isolate untrusted PR builds from secrets and privileged
runners; use minimal CI token permissions. Review workflow changes as code. Keep main
behind required checks and human review, invalidate stale approvals as appropriate, and
require authorization for production deployment. Never enable auto-merge or bypass this
repository's user-approved merge boundary.
[OWASP CI/CD](https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html),
[GitHub protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches).

## Evidence that earns review

For each changed boundary, pair one intended success with a denied or failed case:

| Boundary | Useful negative case | Observable assertion |
| --- | --- | --- |
| Object/tenant access | Authorized test user requests another tenant's object | No data returned; no write occurred |
| Query handling | Input contains query punctuation/operators | Values remain data; authorization still applies |
| Files/uploads | Traversal, absolute path, mismatched type, oversized content | Request rejected; nothing escapes the storage boundary |
| Outbound request | Redirect/resolution targets a synthetic denied address | No request reaches the controlled counter |
| Sessions/CSRF | Revoked session or missing valid CSRF proof | State unchanged |
| Logging | Synthetic secret appears in a rejected input | Secret absent from user-visible errors and captured logs |
| Business operation | Duplicate or concurrent request | Defined business invariant remains true |

Use owned fixtures and synthetic secrets; never probe unrelated systems or production
credentials. Check observable state/tool outcomes, not a model's claim that a control
worked. Record the actual test command, result, evidence location/digest, limitations,
and rollback. A skipped or unavailable check remains unknown. Keep the final diff small
enough for a reviewer to assess.

The [portable review gate](security-gate.md) binds review metadata to the declared change
and policy. It does not run test-command strings, validate a test's quality, authenticate
the reviewer, or replace GitHub's required review. An agent may prepare an unapproved
draft and attach real evidence; it must never manufacture a human approval. The user
approves the final PR before merge, and auto-merge stays disabled.

These practices follow a lifecycle approach rather than a one-time security score.
See the final [NIST SSDF 1.1](https://csrc.nist.gov/pubs/sp/800/218/final) for organizing
secure development and remediation work. Sources checked December 4, 2026.
