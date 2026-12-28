# Foundation stage: PostgreSQL, secrets and audit

This stage adds the durable foundation for product mode. Identity/
organizations/roles/API tokens landed in the next stage (see
[`IDENTITY.md`](IDENTITY.md)); gateway OAuth/OIDC, quotas
and horizontal scaling are later stages (approvals landed in Stage 3).

## Modes

- `legacy` (default when `DATABASE_URL` is absent): existing JSON/env users and
  servers, in-memory sessions/catalogs/OAuth, local audit sinks. This is the
  compatibility path, not the commercial multi-tenant target.
- `product`: PostgreSQL is mandatory and is the system of record for the
  foundation tables. A master keyring outside the database is mandatory.
  JSON/env configuration still supplies configured upstream servers; gateway
  users authenticate with database API tokens (identity stage). Do not
  describe this as complete multi-tenancy.

Redis is not required in either mode at this stage.

## Self-hosted product-mode setup

Create a PostgreSQL database and a least-privilege application role. Generate a
32-byte master key and keep it outside the database and outside Git:

```bash
openssl rand -base64 32
export MCP_BRIDGE_MODE=product
export DATABASE_URL='postgres://mcp_bridge:CHANGE_ME@127.0.0.1:5432/mcp_bridge?sslmode=disable'
export MCP_BRIDGE_MASTER_KEY='BASE64_32_BYTE_KEY'
npm ci
npm run migrate
npm start
curl http://127.0.0.1:10000/health/live
curl http://127.0.0.1:10000/health/ready
```

For a remote database use TLS. `MCP_BRIDGE_DATABASE_SSL=verify-full` is the
strict option; `require` also verifies certificates in this implementation.
Pool and timeout controls are documented in `.env.example`.

Product mode auto-migrates on startup by default under a PostgreSQL advisory
lock. Set `MCP_BRIDGE_AUTO_MIGRATE=false` to run `npm run migrate` as a separate
deployment job; readiness then fails until the schema matches the application.

## Schema and migrations

Migration 1 creates:

- `organizations`: tenant root for later identity/tenancy stages.
- `encrypted_secrets`: tenant-scoped envelope-encrypted secret records. The
  unique key is `(tenant_id, purpose, owner_type, owner_id)` and repository
  methods require a `TenantContext`.
- `audit_events`: append-only hash-chained events. Database triggers reject
  updates/deletes through ordinary application paths.
- `audit_checkpoints`: signed checkpoints over the audit head.
- `schema_migrations`: version, name and checksum. Re-running migrations is a
  no-op; checksum drift fails closed.

Migrations are expand-first. Rollback of this stage is: stop the new
application, restore the previous application version/config, and leave the
foundation tables in place. Do not run destructive down-migrations after data
has been written. If the database itself must be rolled back, restore the
pre-upgrade backup and accept the documented data-loss window.

## Secret encryption and key rotation

Each secret gets a random data-encryption key. Secret data and the wrapped
data key use AES-256-GCM with unique nonces and authenticated associated data
binding tenant, purpose, owner and key ID. Plaintext secrets are not stored.

Keyring formats:

```bash
# Single key
MCP_BRIDGE_MASTER_KEY='BASE64_32_BYTE_KEY'

# Rotation-ready keyring
MCP_BRIDGE_MASTER_KEYS_JSON='{"active":"2026-12","keys":{"2026-12":"BASE64_32_BYTE_KEY","2026-11":"BASE64_32_BYTE_OLD_KEY"}}'
# or MCP_BRIDGE_MASTER_KEYS_FILE=/run/secrets/mcp-bridge-master-keys.json
```

Rotation procedure:

1. Add the new key and make it active while retaining the old key.
2. Restart/redeploy so new writes use the new key.
3. Run the repository rotation method for each tenant (`rotateSecrets`, currently programmatic only — there is no operator CLI yet) until no
   non-active key IDs remain.
4. Verify secret reads and audit integrity.
5. Remove the old key only after backup/rollback windows expire.

Losing every master key makes encrypted secrets unrecoverable. Back up keys in
a separate secret manager/HSM/KMS or offline escrow, never with the database
backup alone.

## Audit

Upstream request audit events are written to the durable hash chain in product
mode in addition to the existing local sink. Arguments, headers and secrets are
not recorded; details are redacted before storage. Audit append uses a
transaction and advisory lock so concurrent writers cannot fork the chain.
Verification recomputes every event hash and previous-hash link. Checkpoints
are HMAC-signed with the active master key at this stage; external anchoring is
a later hardening option.

The application database role should not own the audit tables in production.
Grant `INSERT`/`SELECT` on audit tables and revoke `UPDATE`/`DELETE`; run
migrations with a separate owner role. Triggers are defense in depth, not a
substitute for database privileges or external anchoring.

## Backup and restore

Back up PostgreSQL and master keys separately. Example logical backup:

```bash
node scripts/cli.js backup --physical --out ./mcp-bridge.dump  # libpq env, no password in argv
```

Restore drill into an isolated database:

```bash
createdb mcp_bridge_restore
DATABASE_URL=<scratch-database-url> node scripts/cli.js restore --physical --file ./mcp-bridge.dump --yes
DATABASE_URL='postgres://USER:PASSWORD@HOST/mcp_bridge_restore' npm run migrate
```

After restore, verify `/health/ready`, audit-chain verification, and a known
secret read through an operator-only test harness before pointing traffic at
the restored database. Managed deployments should use PITR where available.

## Dependency and license notes

Runtime dependency added: `pg` 8.23.1 (MIT), with MIT/ISC transitive packages
recorded in `package-lock.json`. Development-only `@electric-sql/pglite`
0.6.4 (Apache-2.0) runs a real PostgreSQL engine compiled to WASM for tests;
it is not the production database and does not prove managed-Postgres network,
TLS, failover or backup behavior.

## Limits of this stage

- Configured servers/catalogs/upstream OAuth tokens are not yet migrated into
  PostgreSQL (identity, tokens, gateway sessions and grants are).
- Tool classification and approvals landed in Stage 3 (see
  [`APPROVALS.md`](APPROVALS.md)); do not market this as production-ready
  multi-tenant software.
- Audit writes for upstream telemetry are asynchronous from the request path;
  security-critical transactional audit arrives with identity/approval stages.
- No Redis, quotas, gateway OAuth/OIDC or horizontal-scaling claim is made
  here. The minimum admin API/CLI arrived with the identity stage.
