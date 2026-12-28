# Changelog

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
