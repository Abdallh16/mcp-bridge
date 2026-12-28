# Release, versioning and deprecation policy (Stage 7)

## Versioning

- Gateway releases use SemVer with a stage suffix while pre-1.0-product:
  `2.8.0-security.1` (package.json `version` and `VERSION` in
  `src/server.js` must match; a test enforces it). Stage 8 completed the
  security gate, but the suffix stays until the operator decisions in
  `docs/RELEASE_READINESS.md` (merge, license/positioning, live client
  verification, `npm audit`, Docker build) are taken — the gate report
  deliberately does not make an unqualified production-ready claim.
- Admin API is path-versioned (`/api/v1`). Breaking changes require a new
  path version; additive fields/endpoints may land in v1. Clients should
  read `GET /api/v1/version` and tolerate unknown fields.
- Database schema is migration-versioned (currently 6). Migrations are
  expand-first and checksummed; the app refuses readiness on an
  incompatible schema.
- MCP protocol versions supported: `2025-06-18`, `2025-03-26`,
  `2024-11-05`.

## Deprecation

Deprecated surfaces keep working for at least one minor release after
being marked deprecated here and in `GET /api/v1/version`, and are only
removed in a major release. Current deprecations:

| Surface | Replacement | Removal |
|---|---|---|
| Legacy MCP methods `connect_mcp`/`discover_mcp_tools`/`call_mcp_tool`/`mcp_status`/`disconnect_mcp` | Standard `tools/list` + meta-tools | Next major |
| `confirm_write` on `call_tool` | Human approval workflow | Kept as no-op; never authorizes |
| `writePolicy: "confirm"` | `write_policy: "require_approval"` | Next major |

Security fixes may restrict a deprecated surface earlier (as Stage 3 did
for legacy writes); that is announced in the changelog, not silent.

## Packaging

- `npm pack` ships an allowlist (`files` in package.json): runtime code,
  scripts, docs, examples, Dockerfile/Compose, example config. Tests,
  operator config and `.env.local` never ship (test-enforced).
- The Docker image installs production dependencies only; dev tools
  (PGlite, MCP SDK) are excluded. Pin the image by digest in production.
- No mandatory paid service for self-hosting. License is MIT and
  unchanged by Stage 7; commercial packaging/positioning is an operator
  decision after Stage 8 (see `docs/RELEASE_READINESS.md`), and nothing here publishes to Agensi or npm.

## Upgrade / rollback

1. Logical + physical backup first (`docs/OPERATIONS.md`).
2. Deploy the new version, run `mcp-bridge migrate` as a separate step
   (advisory-locked), then `mcp-bridge doctor`.
3. Rollback = previous image/package against the same schema when the
   migration was expand-only; destructive down-migrations are not
   promised after data writes. Restore-from-backup is the fallback and
   must be drilled, not assumed.
4. Approval/execution/audit records are never deleted by rollback. If an
   identity/approval defect appears, fail closed for writes and admin
   mutations while preserving read-only MCP access where safe.
