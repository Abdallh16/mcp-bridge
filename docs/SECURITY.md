# Security model and Stage 8 release gate

This document updates the original architecture threat model
(`ARCHITECTURE_THREAT_MODEL.md`, Phase 1) with what Stages 1–8 actually
implemented, what was verified at the Stage 8 gate, and what residual
risk remains. Claims here are limited to tested deployment modes; see
`docs/RELEASE_READINESS.md` for the exact claim boundary.

## Original top risks: current status

| ID | Risk (Phase 1) | Status after Stages 1–8 |
|---|---|---|
| T01 | Model/client self-approves writes via `confirm_write` | **Closed in product mode.** `confirm_write` is a deprecated no-op. Writes need a human approval bound to tenant/user/session/server/tool/arguments digest/catalog digest/policy version/expiry/nonce, consumed atomically once; the requesting token/session can never decide; destructive tools need two distinct approvers by default (Stage 3). Legacy mode restricts writes by default. |
| T02 | Upstream lies about `readOnlyHint` | **Closed.** Product mode: operator classification bound to the catalog digest decides; unknown/stale requires approval or deny. Legacy mode: annotations are never authorization; reads need operator `policy.readTools` classification and a destructive hint vetoes read treatment. |
| T03 | No tenant isolation boundary | **Closed structurally.** `tenant_id` on every tenant-owned row, composite keys/FKs, tenant-scoped repositories/cache keys/jobs, cross-tenant ID-guessing tests (Stages 1–2, 5). PostgreSQL RLS is deliberately not enabled (single owner role; see `docs/TENANCY.md`) — isolation is application-enforced, not DB-enforced. |
| T04 | Static plaintext bearer tokens | **Closed in product mode.** Hashed tokens with scopes, expiry, rotation overlap, immediate revocation + session invalidation (Stage 2); gateway OAuth/OIDC external + embedded (Stage 4). Legacy static tokens remain only in legacy mode. |
| T05 | Proxy-mode SSRF / open-proxy authority | **Mitigated, residual trust documented.** Egress profiles (port 443 default, exact-origin allowlists, dynamic-server governance) are enforced before CONNECT with normalized authority; local/metadata/literal/single-label/zone-ID targets blocked direct and via proxy (Stage 5, Stage 8 zone-ID fix). The proxy's own DNS answers remain outside gateway visibility: production product mode requires operator attestation after `egress verify-proxy`. |
| T06 | In-memory security state | **Closed in product mode.** PostgreSQL is authoritative for identity, sessions, approvals, quotas, OAuth state, credentials and audit; Redis is optional coordination only and its outage degrades bounded or fails closed, never grants access (Stages 1, 6). |
| T07 | Shared upstream credential/OAuth races | **Closed in product mode.** Per-user credential vault, explicit org service credentials only, envelope encryption, advisory-lock refresh serialization, revocation wipes secrets (Stage 4). |
| T08 | Prompt/tool poisoning | **Mitigated, not eliminable.** Tool metadata/results are untrusted: size caps, secret non-reflection, provenance via server origin, approval summaries from structured fields, classification independent of upstream prose. A model can still be steered by tool text within the authority policy grants it; approvals and read-only roles are the containment. |
| T09 | OAuth discovery/callback weaknesses | **Closed to tested scope.** Issuer byte-exact pinning, endpoint origin pinning for every metadata endpoint field (Stage 8 extended this to registration/PAR/introspection/end-session/device), PKCE S256, exact redirects, state/nonce/browser binding, refresh rotation with reuse detection, code-replay revocation (Stage 4, Stage 8 metadata hygiene). No DPoP/mTLS/PAR/device flows. |
| T10 | Resource exhaustion / noisy neighbor | **Mitigated.** Durable tenant quotas, bulkheads, circuit breakers, bounded queues, incremental SSE with caps, backpressure, load harness (Stages 5–6). Synthetic load numbers are not a capacity claim. |

## Stage 8 parser hardening (fuzz-verified)

Every parser facing untrusted bytes now has deterministic fuzz/abuse
coverage in `test/security-gate.test.js` (seeded PRNG, split-invariance
at every byte boundary where applicable):

- **JSON** (`src/security/json.js`): duplicate object keys — including
  escaped-key collisions (`"id"` vs `"\u0069d"`) — are rejected in
  client bodies, config JSON and upstream JSON-RPC/SSE messages, so two
  parsers in the chain cannot disagree about method/id/arguments.
  JSON-RPC ids must be string/number/null and are never reflected
  otherwise; batch arrays are rejected; `__proto__`-shaped arguments
  do not pollute prototypes.
- **SSE** (`src/security/sse.js`): spec line rules (CRLF/LF/CR, split
  CRLF across chunks, BOM, comments, single-space value rule),
  per-event/total/count caps, duplicate-key messages never match.
- **Proxy HTTP response parser** (`src/security/proxy-http.js`): the one
  raw-HTTP parser in the gateway (inside the CONNECT tunnel) is now
  strict anti-smuggling — duplicate framing headers, CL+TE together,
  non-`chunked` transfer-encoding, obs-fold, control bytes, bare LF,
  chunk-extension/trailer validation, framing headers in trailers,
  1xx skipping (101 rejected), no-body status framing, bytes after the
  body, and decoded-body accounting inside the parser with downstream
  backpressure pausing socket reads.
- **URL/hostname egress**: IPv6 zone IDs are blocked (previously a
  public address with `%zone` passed normalization), surrounding
  whitespace is rejected instead of trimmed, port 0 is invalid,
  ambiguous numeric IP forms are classified after URL normalization,
  IDNA/punycode normalization is shared by policy, CONNECT authority,
  TLS SNI/identity and Host.
- **OAuth metadata**: raw-string hygiene (tabs/newlines/spaces that the
  URL parser would silently strip are rejected), fragments rejected,
  issuer query rejected, endpoints returned normalized, capability
  arrays type-checked (`code_challenge_methods_supported` must be an
  array containing `S256`; a string previously passed by substring),
  approved cross-origin entries must be exact origins (paths are no
  longer silently discarded), scope/client-id character validation.
- **External OIDC**: JWKS URI hygiene, claim type validation
  (`sub`/`jti` strings, finite `exp`/`iat`, `iat` not in the future),
  non-string scopes dropped.
- **Form bodies** (OAuth interaction, upstream start): content-type
  enforced, body deadline, duplicate fields rejected.

## Dependency, license, SBOM and secret gate

`npm run security-scan` (offline, lockfile-based) verifies: exact-pinned
direct dependencies, sha512 integrity and registry origin for every
lockfile package, permissive-license allowlist, install-script flags,
and a repository secret scan (high-confidence key shapes everywhere
including tests; generic assignments outside fixtures; operator
config/`.env`/key files must not be in the tree). `npm run sbom`
writes a deterministic CycloneDX 1.5 SBOM.

At the Stage 8 gate: 62 production + 75 development lockfile packages,
licenses MIT/ISC/BSD-2-Clause/BSD-3-Clause/Apache-2.0 only (dev-only
PGlite is the Apache-2.0 entry), no findings.

**`npm audit` could not be run** in the build environment: the registry
policy denies the audit endpoint (`403 policy_denied`), as in Stages
1–7. The lockfile checks above are not a vulnerability-database check.
Run `npm audit` (and review its output) in an environment where the
endpoint is reachable before making a public release claim.

## Residual risks (explicit)

1. **Proxy DNS trust** (T05 above): a compromised or misconfigured
   egress proxy can resolve public names to private space. Attestation
   plus proxy-side policy is required; direct mode does not have this
   gap.
2. **No PostgreSQL RLS**: a future application bug that drops a tenant
   filter is not caught by the database. Composite FKs and scoped
   repositories are the defense; RLS needs DB role separation first.
3. **Prompt injection within granted authority** (T08): approvals gate
   writes, but a read-scoped agent can still be steered to read and
   exfiltrate what its grants allow.
4. **Legacy mode** keeps static tokens and in-memory state by design;
   it is a migration path, not the multi-tenant product.
5. **Embedded OAuth login** exchanges an existing API token (no
   password/MFA portal); approval login is a dedicated token + cookie
   session. External IdP mode is the stronger identity story.
6. **Audit chain** detects tampering but cannot prevent a host/DB
   insider from truncating the tail; signed checkpoints exported to
   operator storage bound that window.
7. **Upstream results** may themselves contain secrets or personal
   data; the gateway does not persist arguments/results by default,
   but the calling model/client receives them.

## Reporting

Report vulnerabilities privately to the repository owner; do not open
public issues with exploit details or live credentials. Include the
gateway version (`mcp-bridge version`), deployment mode
(legacy/product, single-node/scaled, direct/proxy egress) and a
minimal reproduction against a local mock upstream where possible.
