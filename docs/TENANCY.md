# Multi-tenancy hardening, quotas and egress profiles (Stage 5)

Stage 5 adds tenant quotas/rate limits, egress profiles, dynamic-server
governance, audit checkpoints/export/verification, tenant-scoped jobs and
a cross-tenant isolation review on top of Stage 4. It does not add Redis,
replica-safe in-memory state, streaming, or a private-connector; those
remain later stages. This is still not a production-ready claim.

## Quotas and noisy-neighbor isolation

Fixed-window counters (default 60s) are enforced per **tenant**, per
**user** (tenant+user), and per **server** (tenant+server) for:

| Metric | Consumed by |
|---|---|
| `requests` | authenticated `/mcp`, admin API and OAuth start/callback HTTP requests |
| `tool_calls` | `call_tool`, legacy `call_mcp_tool`, `read_resource`, `get_prompt` |
| `catalog_refreshes` | an actual catalog fetch (cached/single-flight hits are free) |
| `search_fanout` | server-units fanned out by search/list and `list_servers` refresh |
| `approvals` | approval creation (plus standing pending caps) |
| `oauth_flows` | upstream OAuth flow starts, API and browser (plus active-flow caps) |
| `dynamic_servers` | dynamic server creation / legacy `connect_mcp` |
| `response_bytes` | upstream result bytes, per tenant/user/server |
| `cost_units` | weighted cost: read 1, write/unknown 5, destructive 10, catalog 5, search 1/server, approval 2, OAuth flow 5, dynamic 10 |

In product mode counters live in PostgreSQL (`quota_counters`) and are
incremented with atomic conditional upserts inside one transaction across
all scopes/metrics: a denied dimension consumes nothing, concurrent
replicas cannot race past a limit, and quota state survives restart.
Legacy mode uses the same semantics in bounded memory. Denials return
`QUOTA_EXCEEDED` (429) with `metric`, `retry_after_ms` and a
`Retry-After` header, and are audited as `quota_exceeded` without
arguments or destinations.

Standing caps (live state, tenant-scoped queries): dynamic servers per
tenant/user, pending approvals per tenant/user, active OAuth flows per
tenant/user, gateway sessions per tenant/user, and search fanout servers
per request (extra servers are reported as `truncated_servers`, never
silently fanned out).

Concurrency bulkheads are fail-fast (no queue to exhaust): per tenant,
per user, per tenant+server, a global per-server bulkhead protecting the
shared upstream from all tenants combined, plus the existing per-client
and per-server-definition caps. Bulkheads and catalogs/dynamic servers
are per-process memory in this stage; counters/profiles/jobs/audit are
durable. Redis-coordinated bulkheads are Stage 6.

Response-byte budgets: read/catalog/search results are withheld when the
budget is exhausted. A write that may already have executed upstream is
always reported truthfully; the exhausted budget blocks subsequent work.

Defaults are generous (tenant: 5000 requests, 2000 tool calls,
256 MiB response bytes, 100k cost units per minute). Tune globally with
`quotas` in the JSON config or `MCP_BRIDGE_QUOTA_*` env vars, per server
with the server scope, and per tenant at runtime:

```bash
curl -H "Authorization: Bearer <admin-token>" https://gateway.example.com/api/v1/quotas
curl -X PUT -H "Authorization: Bearer <admin-token>" -H 'content-type: application/json' \
  -d '{"tenant":{"tool_calls":500},"maxPendingApprovalsPerTenant":50}' \
  https://gateway.example.com/api/v1/quotas
node scripts/admin.js quota show --org acme
node scripts/admin.js quota set --org acme --file quotas.json
```

Quota/egress profile changes require tenant owner/admin plus the
`admin:servers` scope and are audited transactionally. The window length
is deployment-global so counters stay aligned; tenant profiles tune
limits and caps inside it.

## Egress profiles

Every outbound destination (MCP endpoints, OAuth discovery/token/JWKS,
dynamic servers) is checked **before DNS or proxy CONNECT** against an
egress profile, on the IDNA-normalized hostname:

- `public-https` (default): public hostnames/IPs only, **port 443 only**
  unless the operator explicitly adds ports (`allowedPorts` /
  `MCP_BRIDGE_EGRESS_ALLOWED_PORTS`). Non-standard ports are denied by
  default — this is a behavior change from earlier stages.
- `allowlisted`: the exact origin (`scheme://host[:port]`, normalized:
  lower-case, punycode, trailing dot stripped, default port dropped)
  must be listed in `allowedOrigins`. Subdomains and other ports do not
  match.

Profiles can be set globally (`egress` in JSON config or
`MCP_BRIDGE_EGRESS_*` env), per configured server (`servers[].egress`),
and per tenant at runtime (`PUT /api/v1/egress-profile`,
`admin.js egress set`). A per-server profile wins over the tenant
profile, which wins over the global profile. Upstream OAuth traffic is
additionally confined to the issuer origin plus admin-approved exact
endpoint origins on the credential.

Always blocked, direct and via proxy: private/reserved/metadata IP
ranges (including IPv4-mapped/NAT64/6to4 forms), `localhost`, `.local`,
`.internal`, `.home.arpa`, `metadata.google.internal`, single-label
names, underscores, percent/zone-ID hostnames, embedded credentials,
and redirects (never followed, including to metadata locations). Direct
mode keeps DNS validation + socket pinning with TLS SNI/certificate
identity on the normalized hostname.

### Dynamic servers

Off unless policy allows them. In product mode additionally: tenant
owner/admin only, an **admin exact-origin allowlist is required by
default** (`dynamicAllowedOrigins` / `MCP_BRIDGE_DYNAMIC_ALLOWED_ORIGINS`,
or per-tenant egress profile), creation quota + standing caps, audit on
add and on denial (origin only, never path/query), and rollback if the
first catalog fetch fails. Set
`MCP_BRIDGE_REQUIRE_DYNAMIC_ALLOWLIST=false` only if you deliberately
want policy-gated dynamic servers under the public-https port profile.

### Proxy mode and its explicit limit

With `MCP_BRIDGE_HTTPS_PROXY`, the gateway still enforces profile, port,
exact origin, literal/local/metadata targets and sends CONNECT only to
the normalized `host:port` authority it approved. What it **cannot** see
is the proxy's own DNS answer: a public hostname could resolve inside
the proxy to private/metadata space. The proxy must block that after
resolution. Verify it with CONNECT-only probes (no data is sent;
accepted tunnels are closed immediately):

```bash
node scripts/admin.js egress verify-proxy
# then attest in production product mode:
MCP_BRIDGE_PROXY_EGRESS_POLICY_VERIFIED=true
```

Production product mode refuses to start with a proxy that has not been
attested, and refuses `MCP_BRIDGE_ALLOW_PRIVATE_ENDPOINTS=true` (dev/test
only; use an allowlisted profile or a separate private connector for
private MCP servers — there is no global allow-private flag in
multi-tenant operation).

## Audit checkpoints, export and verification

The hash-chained audit log now verifies the **whole** chain in pages
(the previous verifier stopped at 10,000 events). Checkpoints record the
verified range (`first_sequence`, `event_count`, `through_sequence`,
head hash, key ID) and an HMAC signature over that range with the master
keyring's active key.

```bash
node scripts/admin.js audit verify
node scripts/admin.js audit checkpoint
node scripts/admin.js audit export --out audit-export.json          # full chain, operator only
node scripts/admin.js audit export --org acme --out acme.json      # one tenant
node scripts/admin.js audit verify-export --file audit-export.json # offline, signature checked
curl -H "Authorization: Bearer <admin-token>" https://gateway.example.com/api/v1/audit/verify
curl -X POST -H "Authorization: Bearer <admin-token>" https://gateway.example.com/api/v1/audit/checkpoints
curl -H "Authorization: Bearer <admin-token>" https://gateway.example.com/api/v1/audit/export
```

`verify-export` recomputes every event hash, checks order and (for
complete exports) chain linkage, checkpoint head/count and signature:
edited, deleted, reordered or inserted events and forged checkpoints
fail closed. Tenant exports contain only that tenant's events; linkage
gaps where other tenants' events sit between them are expected and the
export is marked `chain_complete: false`. Export files contain audit
metadata (actors, tools, outcomes, sizes) — treat them as sensitive
operational data; they never contain arguments, headers or secrets.

## Background jobs

`background_jobs` is a durable tenant-scoped queue (claim with
`FOR UPDATE SKIP LOCKED`, bounded retries with backoff, payload tenant
must match the row tenant or the job is refused). Built-in kinds:
`audit.checkpoint`, `quota.cleanup`.

```bash
node scripts/admin.js job enqueue --org acme --kind audit.checkpoint
node scripts/admin.js job list --org acme
node scripts/admin.js job run-once
curl -H "Authorization: Bearer <admin-token>" https://gateway.example.com/api/v1/jobs
```

## Cross-tenant isolation review (Stage 5)

Reviewed and, where needed, fixed: registry/catalog/dynamic-server cache
keys are explicitly `tenant:<id>:user:<id>:server:<id>`; catalogs are
single-flight per that key and never shared across tenants; the upstream
OAuth browser callback now resets only the completing tenant/user's
registry entry (it previously searched every tenant's registry for a
colliding server ID); legacy sessions carry tenant/user and are checked
against both; quota scope keys, job rows, credentials, approvals,
sessions and audit exports are tenant-prefixed/scoped; search fanout and
bulkheads are tenant-bounded.

**RLS is deferred, deliberately.** The application still connects as one
database owner role and runs system work with no single tenant context
(global audit chain, job claiming, bootstrap, operator CLI). Enabling
row-level security without separate DB roles and a per-transaction
tenant setting would be cosmetic or break system paths. Isolation here
is structural: `tenant_id` on every tenant row, composite
keys/foreign keys, tenant-prefixed scope/cache keys, and scoped queries
with cross-tenant tests. RLS as defense-in-depth belongs with the
role-separation work in Stage 6/8.

## Migration and rollback

Migration 5 adds `tenant_quotas`, `tenant_egress_profiles`,
`quota_counters`, `background_jobs` and checkpoint range columns. It is
additive; rolling the application back to Stage 4 leaves the tables
unused. Behavior changes to plan for: non-443 egress denied by default,
dynamic servers need an admin origin allowlist in product mode, and
production product mode requires proxy attestation. Add explicit ports /
origins / allowlists before upgrading a deployment that relies on them.
