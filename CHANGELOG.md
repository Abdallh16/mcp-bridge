# Changelog

## 2.8.0-security.1 — Stage 8: security release gate

- Strict trust-boundary parsers with deterministic fuzz/abuse coverage
  (`test/security-gate.test.js`): duplicate-JSON-key rejection for
  client bodies/config/upstream messages, spec-rule SSE parser,
  anti-smuggling proxy HTTP response parser (duplicate framing, CL+TE,
  obs-fold, bare LF, trailer rules, in-parser body cap, backpressure),
  IPv6 zone-ID and port-0 egress fixes, OAuth metadata hygiene
  (fragment/control-character rejection, all endpoint fields
  origin-pinned, capability type checks, exact-origin approvals),
  external-OIDC claim validation, form-body deadline/duplicate rules,
  JSON-RPC id shape validation.
- Data lifecycle (`src/lifecycle/service.js`, `mcp-bridge data …`,
  `GET /api/v1/data-export`): retention purge with audit-window floors
  (audit events never purged), full tenant data export without
  secrets/hashes, operator tenant deletion with scrubbed tombstone,
  shared-user preservation and audit-chain integrity.
- Release gate tooling: `npm run security-scan` (lockfile
  dependency/license/integrity scan + repository secret scan, offline)
  and `npm run sbom` (deterministic CycloneDX 1.5). `npm audit` still
  cannot run where the registry audit endpoint is policy-denied; see
  `docs/RELEASE_READINESS.md`.
- Docs: `docs/SECURITY.md` (threat-model update + residual risks),
  `docs/INCIDENT_RUNBOOK.md`, `docs/DATA_LIFECYCLE.md`,
  `docs/RELEASE_READINESS.md` (explicit claim boundary).
- Drills in tests: restore, key rotation, revocation, audit tamper,
  upgrade idempotence, DB outage fail-closed, retention purge, tenant
  deletion. MIT unchanged; nothing published to Agensi or npm.

## 2.7.0-dx.1 — Stage 7: CLI/Admin API/DX + compatibility

- Admin API contract: OpenAPI 3.1 at `GET /api/v1/openapi.json`,
  `GET /api/v1/version` with deprecations, explicit unsupported-version
  errors, cursor pagination on all lists, durable `Idempotency-Key`
  (migration 6; refused on secret-issuing endpoints), ETag/`If-Match`
  optimistic concurrency on quotas/egress/grants/classifications/
  membership, sanitized `GET /api/v1/servers`, `GET /api/v1/export`,
  `POST /api/v1/import` (dry-run, tenant-mismatch guard).
- Import/export bundles (`mcp-bridge.export/v1`) never contain secrets;
  inline secret material is rejected on import; tenant/egress/secret-ref
  validation; user subjects re-mapped by email.
- Unified `mcp-bridge` CLI: `init` (legacy/product), `migrate`, `doctor`,
  `org/user/token/policy/approval/audit` delegation, `server
  list/test/classify` with classification suggestions and live catalog
  digests, `import`/`export`, logical `backup`/`restore` plus physical
  pg_dump/pg_restore guidance/execution.
- Docker/Compose self-hosted packaging (no default secrets, non-root,
  healthcheck), operations guide, Claude Code/Cursor/ChatGPT
  protocol-shaped examples, compatibility matrix, release/deprecation
  policy.
- Official MCP TypeScript SDK added as a devDependency for compatibility
  regression tests (local always-on; live public servers gated).
- Not live-tested: Claude Code, Cursor, ChatGPT, Docker image build.
  Not production-ready; Stage 8 security gate still ahead.

## 2.6.0-scaling.1 — Stage 6: scaling/Redis/observability
## 2.5.0 — Stage 5: tenancy/quotas/egress hardening
## 2.4.0 — Stage 4: gateway OAuth + credential isolation
## 2.3.0 — Stage 3: policy classification + approval workflow
## 2.2.0 — Stage 2: identity/organizations/roles/tokens
## 2.1.0 — Stage 1: PostgreSQL foundation/secrets/audit
