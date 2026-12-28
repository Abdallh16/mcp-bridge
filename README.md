# MCP Bridge

MCP Bridge is a secure, self-hosted **multi-server MCP gateway**. Standard MCP clients connect to one Streamable HTTP endpoint; the gateway connects lazily to many remote MCP servers and exposes only compact meta-tools, so upstream tool schemas do not flood the model context.

## What it does

- Standard MCP over `POST /mcp`: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, plus resource/prompt discovery. Session IDs are random, principal-bound and expirable; `DELETE /mcp` terminates a session. Server-initiated SSE streams are not offered (`GET /mcp` returns 405); upstream JSON and SSE responses are both parsed.
- Lazy discovery meta-tools: `list_servers`, `search_tools`, `describe_tool`, `call_tool`, `list_resources`, `read_resource`, `list_prompts`, `get_prompt`, `manage_server`, and opt-in `add_dynamic_server`.
- Multiple configured remote servers with per-server timeout/concurrency, connection state, reconnect/catalog refresh, and a bounded TTL catalog cache.
- Per-user Bearer principals with isolated sessions, dynamic servers, catalogs, policies and audit identity. The legacy single-token mode and legacy `connect_mcp`/`discover_mcp_tools`/`call_mcp_tool`/`mcp_status`/`disconnect_mcp` methods remain for migration; dynamic legacy connects are disabled in configured product mode unless policy allows them.
- Policies: server/tool allowlists and denylists (globs, `server:tool` supported) and read-only mode. In product mode, operator tool classification (`read`/`write`/`destructive`/`unknown`, bound to the catalog digest) plus grant write policy decide execution: write/destructive/unknown tools require a human approval bound to tenant/user/session/server/tool/arguments digest/catalog digest/policy version/expiry/nonce, consumed atomically once, with two distinct approvers for destructive tools by default. `confirm_write` is a deprecated no-op and upstream `readOnlyHint` is only a hint. In legacy mode writes are restricted by default (upstream hints are never trusted; reads need operator `policy.readTools` classification, and only explicit `writePolicy: "allow"` with no veto at any layer is permissive). See [`docs/APPROVALS.md`](docs/APPROVALS.md).
- OAuth both directions in product mode (Stage 4, see [`docs/OAUTH.md`](docs/OAUTH.md)): gateway-facing OAuth/OIDC via an external IdP (resource-server mode, `jose`) and/or an embedded authorization server (`oidc-provider`: authorization code + PKCE S256, exact redirects, refresh rotation with reuse detection, revocation/introspection, protected-resource metadata, Postgres persistence), plus a per-tenant/user upstream credential vault (`openid-client` over the SSRF-pinned egress, encrypted tokens/flows, refresh locking). Legacy mode keeps in-memory shared-config upstream OAuth.
- Structured audit events (principal, server, tool, outcome, duration, response size, error type) to a callback, stdout, or append-only file. Arguments, headers and secrets are not logged.
- Egress profiles (Stage 5, see [`docs/TENANCY.md`](docs/TENANCY.md)): `public-https` allows public destinations on port 443 only unless the operator explicitly adds ports; `allowlisted` requires exact origins. Profiles can be global, per-server, or per-tenant. Dynamic servers are off unless policy allows, and in product mode require a tenant admin plus an admin exact-origin allowlist, quota and audit. Optional explicit egress proxy: set `MCP_BRIDGE_HTTPS_PROXY` to an operator-trusted HTTP(S) CONNECT proxy for corporate/fake-IP DNS environments; profile/port/origin/literal/metadata policy is enforced before CONNECT with a normalized authority, and the proxy must block private/metadata space after its own DNS resolution (verify with `admin.js egress verify-proxy`; production product mode requires attestation).
- Tenant quotas and noisy-neighbor isolation (Stage 5): durable PostgreSQL fixed-window counters per tenant/user/server for requests, tool calls, catalog refreshes, search fanout, approvals, OAuth flows, dynamic servers, response bytes and cost units, plus standing caps and fail-fast concurrency bulkheads. One tenant exhausting a quota does not starve another. Audit checkpoints are signed over the verified chain range with export/offline verification, and a tenant-scoped durable job queue runs checkpoint/cleanup work.
- Transient upstream closes are retried up to three attempts for idempotent initialize/list/read/get requests only; `tools/call` and OAuth writes are never automatically retried.
- Scaling/observability (Stage 6, see [`docs/SCALING.md`](docs/SCALING.md)): optional Redis coordination for replicas (shared rate limits, catalog cache/single-flight lock, bulkhead leases, legacy sessions, pub/sub invalidation) with PostgreSQL still authoritative for approvals/revocation/quotas; Redis outage degrades bounded or fails sessions closed, never grants access. Incremental upstream SSE parsing with early termination and idle/event caps, slow-consumer chunked responses, per-tenant-server circuit breakers, bounded bulkhead queues, Prometheus `/metrics` (loopback or token, no identity labels), structured logs, W3C traceparent + OTLP/HTTP span export, readiness/liveness and graceful drain. Local load/soak harness: `npm run load-test`.
- CLI/Admin API/DX (Stage 7, see [`docs/OPERATIONS.md`](docs/OPERATIONS.md), [`docs/ADMIN_API.md`](docs/ADMIN_API.md), [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md)): unified `mcp-bridge` CLI (`init`/`migrate`/`doctor`/`org`/`user`/`token`/`policy`/`approval`/`audit`/`server test|classify`/`import`/`export`/`backup`/`restore`), versioned Admin API with OpenAPI 3.1, cursor pagination, durable `Idempotency-Key` (refused on secret-issuing endpoints), ETag/`If-Match` optimistic concurrency, secret-free import/export bundles with tenant/egress/secret-reference validation, Docker/Compose self-hosted packaging, Claude Code/Cursor/ChatGPT protocol-shaped examples, and official MCP SDK compatibility tests (live public servers gated behind `MCP_BRIDGE_LIVE_COMPAT=1`). Claude Code, Cursor and ChatGPT themselves were not live-tested.
- Security release gate (Stage 8, see [`docs/SECURITY.md`](docs/SECURITY.md), [`docs/RELEASE_READINESS.md`](docs/RELEASE_READINESS.md)): strict duplicate-key JSON parsing, spec-rule SSE, anti-smuggling proxy HTTP parser, OAuth metadata origin pinning for every endpoint field, deterministic fuzz/abuse tests, data lifecycle (`mcp-bridge data export|purge|delete-tenant`, retention floors, tombstone deletion, audit never purged), offline dependency/license/secret scan (`npm run security-scan`) and CycloneDX SBOM (`npm run sbom`). `npm audit` could not run in the build environment (registry policy denies the audit endpoint) and Claude Code/Cursor/ChatGPT/Docker build remain not live-verified — the readiness report states the exact claim boundary.
- Hardened transport: HTTPS-only by default, every non-global IPv4/IPv6 range blocked, mixed DNS answers rejected, DNS pinning with TLS SNI/certificate identity on the original hostname, redirect rejection, secret non-reflection, body/response/JSON/SSE limits, rate/concurrency caps, and end-to-end cancellation without abort-listener accumulation.

## Quick start

Requires Node.js ^20.19.0 || ^22.12.0 || >=23 (ESM OAuth libraries via require(esm)).

```bash
node scripts/cli.js init --mode legacy   # or --mode product (PostgreSQL)
# Edit mcp-bridge.config.json: add servers. Keep it out of git.
node scripts/cli.js doctor
npm start
curl http://127.0.0.1:10000/health
```

`npm run setup` creates `mcp-bridge.config.json` and `.env.local` with mode `0600`, generates an owner token, and refuses to overwrite existing files. See [`mcp-bridge.config.example.json`](mcp-bridge.config.example.json) and [`.env.example`](.env.example). Put upstream secrets in environment variables and reference them with `headersEnv` / `clientSecretEnv`; do not put them in the example config.

For public use, terminate TLS at a reverse proxy/hosting platform and expose only the HTTPS URL. ChatGPT custom MCP servers require a public HTTPS endpoint and OAuth or no auth at the ChatGPT layer; this gateway's per-user Bearer tokens fit clients that can send an Authorization header. Do not expose an unauthenticated gateway.

## Client examples

Claude Code:

```bash
claude mcp add --transport http mcp-bridge https://gateway.example.com/mcp \
  --header "Authorization: Bearer YOUR_USER_TOKEN"
```

Cursor (`~/.cursor/mcp.json`):

```json
{"mcpServers":{"mcp-bridge":{"url":"https://gateway.example.com/mcp","headers":{"Authorization":"Bearer YOUR_USER_TOKEN"}}}}
```

ChatGPT: add a custom MCP server/plugin with URL `https://gateway.example.com/mcp` where your workspace/plan allows it. In product mode with `MCP_BRIDGE_OAUTH_MODE=embedded` (or an external IdP), the gateway serves protected-resource metadata and the OAuth authorization flow ChatGPT-shaped clients expect. This was verified locally end-to-end, not live-tested against ChatGPT, Claude Code or Cursor.

Typical agent flow: `list_servers` → `search_tools` → `describe_tool` → `call_tool`.

## OAuth

Gateway-facing (product mode): set `MCP_BRIDGE_PUBLIC_URL` and
`MCP_BRIDGE_OAUTH_MODE=embedded|external|both`. Embedded mode serves
discovery, `/auth`, `/token`, `/jwks`, introspection/revocation and a
login/consent interaction; external mode validates IdP JWTs against a
pinned issuer/audience/JWKS and admin-managed tenant mappings. See
[`docs/OAUTH.md`](docs/OAUTH.md).

Upstream (gateway → MCP server): in product mode each user authorizes
their own upstream account (`GET /oauth/upstream/start?server_id=...`
browser flow, or authenticated `POST /oauth/start` + `POST /oauth/callback`);
tokens persist envelope-encrypted in the credential vault. Shared config
credentials are used only when declared an organization service account
(`oauth.credentialMode: "service"`). Legacy mode keeps the in-memory
shared-config flow with the same endpoints.

## Configuration

Environment: `MCP_BRIDGE_CONFIG` or `MCP_BRIDGE_CONFIG_JSON`, `MCP_BRIDGE_USERS_JSON`, legacy `MCP_BRIDGE_TOKEN`, optional `MCP_BRIDGE_HTTPS_PROXY`, catalog/audit/limit variables in `.env.example`. Production refuses unauthenticated startup unless explicitly allowed for a private deployment.

Config shape: `{policy, quotas, egress, users:[{id,token,policy}], servers:[{id,name,description,endpoint,headersEnv,oauth,timeoutMs,maxConcurrent,egress,policy}]}`.

## Product mode: foundation + identity + approvals + OAuth + tenancy

Product mode adds a durable PostgreSQL foundation (tenant-scoped envelope-encrypted secrets, append-only hash-chained audit, migrations, structured redacted logging, `/health/live` + `/health/ready`) and durable identity: organizations, memberships with owner/admin/member/readonly roles, hashed API tokens with scopes/server restrictions/expiry/rotation/revocation, revocable gateway sessions, per-server grants, a versioned admin API (`/api/v1`) and an operator CLI (`scripts/admin.js`) with one-time bootstrap and a legacy JSON-user importer that forces token rotation. In product mode only database API tokens (and gateway OAuth tokens when enabled) authenticate; static JSON/env gateway tokens are rejected, MCP sessions are durable and mandatory, and configured servers are deny-by-default until granted. Legacy JSON/env mode remains the default compatibility path when `DATABASE_URL` is absent. Stage 3 adds operator tool classification, a real approval workflow (built-in web UI at `/approvals`, admin API, operator CLI), atomic one-time approval consumption, execution records with `execution_unknown` on ambiguous upstream outcomes, and legacy write restrictions. Stage 4 adds gateway OAuth/OIDC (external resource-server and/or embedded authorization server) and per-tenant/user upstream credential isolation. Stage 5 adds multi-tenancy hardening: durable tenant quotas, egress profiles with port/origin policy, dynamic-server governance, signed audit checkpoints with export/verification, and tenant-scoped jobs. Stage 6 adds scaling/reliability/observability: optional Redis replica coordination, streaming/backpressure, circuit breakers, metrics/tracing and graceful drain. Stage 7 adds the CLI/Admin API/DX and compatibility layer above. Stage 8 completes the security release gate (parser fuzzing, abuse tests, drills, SBOM/license/secret scan, incident runbook, data lifecycle, release-readiness report). The claim boundary is explicit in `docs/RELEASE_READINESS.md`: self-hosted product mode is the tested shape; live Claude Code/Cursor/ChatGPT, Docker image build, managed-Postgres behavior and `npm audit` remain unverified. See [`docs/FOUNDATION.md`](docs/FOUNDATION.md), [`docs/IDENTITY.md`](docs/IDENTITY.md), [`docs/APPROVALS.md`](docs/APPROVALS.md), [`docs/OAUTH.md`](docs/OAUTH.md), [`docs/TENANCY.md`](docs/TENANCY.md), [`docs/SCALING.md`](docs/SCALING.md), [`docs/ADMIN_API.md`](docs/ADMIN_API.md), [`docs/OPERATIONS.md`](docs/OPERATIONS.md), [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) and [`docs/RELEASE.md`](docs/RELEASE.md), [`docs/SECURITY.md`](docs/SECURITY.md), [`docs/INCIDENT_RUNBOOK.md`](docs/INCIDENT_RUNBOOK.md), [`docs/DATA_LIFECYCLE.md`](docs/DATA_LIFECYCLE.md) and [`docs/RELEASE_READINESS.md`](docs/RELEASE_READINESS.md).

## Limits

- Remote Streamable HTTP MCP servers only; no stdio subprocess servers.
- In legacy mode sessions/catalogs/dynamic servers/upstream OAuth tokens are in memory in single-node mode; with Redis (Stage 6) legacy sessions, catalogs, rate limits and bulkheads are shared across replicas (dynamic `connect_mcp` sessions only with a session encryption key, stored encrypted). In product mode identity, API tokens, gateway sessions, grants, approvals, OAuth provider state, upstream credentials/flows, encrypted secrets and audit persist in PostgreSQL; catalogs are Redis-shared when configured, while dynamic-server definitions, upstream sessions and circuit-breaker state remain per-replica (see `docs/SCALING.md` limits).
- Egress is port 443 by default; non-standard ports and dynamic-server origins must be explicitly allowlisted by an operator/admin. In proxy mode the gateway cannot see the proxy's DNS answers, so the proxy must block private/metadata space after resolution (see `docs/TENANCY.md`).
- `dns.lookup` cannot be cancelled; on abort/deadline its result is abandoned and never connected to.
- Local tests cover mock/integration MCP and OAuth servers, TLS/SSE, CONNECT proxying, catalog concurrency and retry policy. Live compatibility was also checked with the official TypeScript MCP SDK against Microsoft Learn, Context7 and DeepWiki through an explicit egress proxy (Stage 7 gated suite `MCP_BRIDGE_LIVE_COMPAT=1`); ChatGPT, Claude Code and Cursor themselves were not live-tested, and the Docker image build was not run locally.

## Development

```bash
npm run check
npm run security-scan
npm run sbom
```

## License

MIT. See [`LICENSE`](LICENSE). Note: with a public MIT repository, a paid skill cannot rely on exclusive access to this code; its value must be packaging, setup, support and updates. Decide the license/positioning before commercial release.
