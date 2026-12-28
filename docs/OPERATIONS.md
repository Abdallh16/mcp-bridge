# Self-hosted operations guide (Stages 7–8)

Acceptance walkthrough: a new operator can install, create a
tenant/user/server, classify tools, approve a write, back up, restore
and upgrade from this document alone. Commands use the unified CLI
(`node scripts/cli.js …`, installed as `mcp-bridge` when packaged).

## 1. Install

Node.js `^20.19 || ^22.12 || >=23` and PostgreSQL for product mode.

```bash
npm ci --omit=dev
node scripts/cli.js init --mode product     # config + .env.local (0600)
# Edit .env.local: real DATABASE_URL. Back up MCP_BRIDGE_MASTER_KEY
# separately from the database — losing it makes encrypted secrets
# unrecoverable. Never commit .env.local or mcp-bridge.config.json.
node scripts/cli.js migrate
node scripts/cli.js bootstrap --slug acme --name "Acme" --email owner@acme.test
# Store the owner token now: shown once, only its hash is kept.
node scripts/cli.js doctor
npm start
curl http://127.0.0.1:10000/health
```

Docker Compose alternative (gateway + PostgreSQL, optional scaled Redis,
no default secrets, loopback bind — terminate TLS at your reverse proxy
and expose only the HTTPS URL):

```bash
cp .env.example .env
# Fill POSTGRES_PASSWORD (openssl rand -hex 32), MCP_BRIDGE_MASTER_KEY
# (openssl rand -base64 32) and, for scaled mode, REDIS_PASSWORD.
docker compose up -d --build --wait
docker compose run --rm gateway node scripts/cli.js bootstrap --slug acme --name Acme --email owner@acme.test
# Scaled: docker compose -f docker-compose.yml -f docker-compose.scaled.yml --profile scaled up -d --build --wait
```

The gateway starts with a safe built-in config (no shared servers,
approval required). Set `MCP_BRIDGE_CONFIG_JSON` in `.env` for shared
servers, or mount your own config via a Compose override. Upgrade note:
`./mcp-bridge.config.json` is no longer bind-mounted automatically.
Redis exists only in the scaled override, always authenticated, on the
internal backend network; its password is written to a container-local
config file, never passed in `redis-server` argv. Database settings use
component environment variables (`DATABASE_HOST`/`PORT`/`USER`/
`PASSWORD`/`NAME`), so credentials never need URL-escaping. Container
healthchecks are liveness (`/health/live`); gate traffic on
`/health/ready` at the proxy/load balancer so a database outage does
not restart-loop the gateway. CI runs a literal Compose smoke test
(`scripts/ci/verify-compose.js`).

Legacy single-node mode (no PostgreSQL): `init --mode legacy`, add
servers/users to the JSON config, `doctor`, `npm start`. Static tokens
do not authenticate in product mode.

## 2. Tenant, users, tokens

```bash
node scripts/cli.js org create --slug globex --name "Globex" --owner-email owner@globex.test
node scripts/cli.js user create --org acme --email member@acme.test --role member
node scripts/cli.js user list --org acme
node scripts/cli.js token create --org acme --user-id <uuid> --name laptop \
  --scopes mcp:read,mcp:call,mcp:write:request --expires-days 90
node scripts/cli.js token rotate --org acme --token-id <uuid> --overlap-seconds 86400
node scripts/cli.js token revoke --org acme --token-id <uuid>
```

Roles: `owner`/`admin`/`member`/`readonly`. The same operations exist in
the Admin API (`docs/ADMIN_API.md`) with pagination, idempotency and
ETag support for automation.

## 3. Servers and classification

Server definitions live in `mcp-bridge.config.json`; secrets are env
references, never inline values:

```json
{ "servers": [{ "id": "docs", "name": "Documentation",
  "endpoint": "https://docs.example.com/mcp",
  "headersEnv": { "authorization": "DOCS_MCP_AUTHORIZATION" } }] }
```

Egress defaults to public HTTPS on port 443 only. Non-443 ports and
dynamic-server origins need explicit allowlists (`docs/TENANCY.md`).

```bash
node scripts/cli.js server list
node scripts/cli.js server test --server docs
# initialize + tools/list probe: per-tool catalog_digest and a
# classification *suggestion* (hints are untrusted; you decide).
node scripts/cli.js policy grant set --org acme --server docs \
  --subject-type role --subject-id member --write-policy require_approval
node scripts/cli.js server classify --org acme --server docs \
  --tool search_docs --classification read
node scripts/cli.js server classify --org acme --server docs \
  --tool delete_doc --classification destructive
node scripts/cli.js policy classify list --org acme --server docs
```

`server classify` probes the live catalog and binds the classification
to the exact catalog digest; if the upstream tool changes, the
classification goes stale and writes fall back to approval/deny.

## 4. Approve a write

Write/destructive/unclassified tools return `APPROVAL_REQUIRED` with an
approval id + nonce. A human (never the requester; two distinct
approvers for destructive by default) decides out-of-band:

```bash
node scripts/cli.js approval list --org acme --status pending
node scripts/cli.js approval show --org acme --approval-id <uuid>
node scripts/cli.js approval decide --org acme --approval-id <uuid> \
  --user-id <approver-uuid> --decision approve --reason "ticket 123"
```

…or via the web channel at `/approvals` with an `approvals:decide`
token, or `POST /api/v1/approvals/{id}/decide`. The client then retries
`call_tool` with the same arguments plus `approval_id`/`approval_nonce`;
consumption is atomic and one-time.

## 5. Backup and restore

Logical (configuration/policy, no secrets):

```bash
node scripts/cli.js backup --org acme --out ./backup-acme
node scripts/cli.js restore --org acme --in ./backup-acme --dry-run
node scripts/cli.js restore --org acme --in ./backup-acme
node scripts/cli.js export --org acme --out bundle.json
node scripts/cli.js import --org acme --file bundle.json --dry-run
```

Physical (full disaster recovery):

```bash
node scripts/cli.js backup --physical --out ./mcp-bridge.dump   # pg_dump 16
node scripts/cli.js restore --physical --file ./mcp-bridge.dump --yes
# In Compose: docker compose exec gateway node scripts/cli.js backup --physical --out /tmp/mcp-bridge.dump
# Connection settings reach pg_dump/pg_restore via a minimal libpq PG*
# environment (allowlisted base env only: no DATABASE_URL, master key or
# stale PG* overrides are inherited); the password is never placed in argv.
# Unsupported DATABASE_URL parameters are rejected by name, never dropped.
node scripts/cli.js migrate && node scripts/cli.js doctor
node scripts/cli.js audit verify
```

Rules that do not bend: the master keyring is backed up separately from
the database and restored with the same keys; API tokens/OAuth secrets/
upstream credentials are re-issued after a logical restore, never
recovered from a bundle; audit events are verified, not re-inserted.
Drill restores into a scratch tenant/database before you need them.

## 6. Upgrade

1. Logical + physical backup (above).
2. Deploy the new version; `node scripts/cli.js migrate`;
   `node scripts/cli.js doctor`; check `/health/ready` and `/metrics`.
3. Rollback to the previous package/image against the same schema when
   the migration was expand-only; otherwise restore from backup.
   See `docs/RELEASE.md`.

## 7. Day-2 checks

```bash
node scripts/cli.js doctor --url https://gateway.example.com
node scripts/cli.js audit verify
node scripts/cli.js audit checkpoint
node scripts/cli.js quota show --org acme
node scripts/cli.js egress show --org acme
```

`doctor` reports config/permission/secret-reference/database/schema/
Redis/public-URL problems by name and never prints secret values.

## 8. Data lifecycle and incidents (Stage 8)

```bash
node scripts/cli.js data export --org acme --out ./acme-data.json
node scripts/cli.js data purge --org acme          # dry-run counts
node scripts/cli.js data purge --org acme --yes    # execute + audit
node scripts/cli.js data delete-tenant --org acme  # dry-run plan
node scripts/cli.js data delete-tenant --org acme --confirm-slug acme --yes
npm run security-scan && npm run sbom
```

Retention defaults/floors, export shapes and deletion semantics
(tombstone, shared users, backups, audit retention) are in
`docs/DATA_LIFECYCLE.md`. Compromise/outage procedures and the drill
list are in `docs/INCIDENT_RUNBOOK.md`. Schedule `data purge`, audit
export/checkpoint archival and the security scan; review dry-run
output after any retention-policy change.
