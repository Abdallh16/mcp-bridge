# Identity stage: organizations, roles, API tokens and server grants

Stage 2 replaces static JSON/env gateway users with durable identity in
**product mode**. Legacy mode is unchanged: static users/token, in-memory
sessions, no admin API. In product mode static gateway tokens are **not**
accepted; only database API tokens authenticate. Configured upstream servers
still come from the JSON config in this stage (server definitions and upstream
credentials move to PostgreSQL in later stages), but who may use them is now
decided by organization membership, token scopes/restrictions and server
grants.

This is not yet gateway OAuth/OIDC and not a complete multi-tenancy
hardening claim. Tool classification and the approval workflow landed in
Stage 3 (see [`APPROVALS.md`](APPROVALS.md)): `confirm_write` is a
deprecated no-op and `readOnlyHint` is only a hint in product mode.

## Model

Migration 2 adds:

- `users`: global identity (unique lowercase email, or `legacy_id` for
  imported users), `active|disabled`. No passwords are stored; login/OIDC is a
  later stage.
- `organization_memberships`: composite primary key `(tenant_id, user_id)`,
  role `owner|admin|member|readonly`, `active|disabled`.
- `api_tokens`: composite key `(tenant_id, id)`, composite foreign keys to the
  membership for both the token owner and `created_by`, recognizable
  `token_prefix`, SHA-256 `token_hash` (plaintext is shown exactly once),
  `scopes`, optional `server_restrictions` (`null` = every granted server,
  `[]` = none), `expires_at`, `last_used_at`, `revoked_at/reason`,
  `force_rotation`.
- `gateway_sessions`: hashed session id, tenant/user/token composite foreign
  keys, idle + absolute expiry, `revoked_at/reason`. Product-mode MCP is
  stateful: `initialize` creates a durable session and later standard MCP
  requests must present it. Revoking a token, disabling a membership/user, or
  changing a role revokes sessions (and, for disable/role-change, tokens)
  immediately; authentication re-checks the database on every request, so
  revocation does not wait for session expiry.
- `server_grants`: `(tenant_id, server_id, subject_type, subject_id)` where the
  subject is a user id or a role and `server_id` may be `*`.
  `allowed_tools`/`denied_tools` are glob lists (`null` allowed = all tools),
  plus grant policy fields (`write_policy`, `unknown_tool_policy`,
`required_approvers`, `policy_version`; see [`APPROVALS.md`](APPROVALS.md)). The most specific grant wins:
  exact user > exact role > wildcard user > wildcard role. No grant means no
  access to that configured server in product mode (deny by default).
  Dynamic servers remain an owner/admin capability (`admin:servers` scope).

Token format is `mb_<32 hex token id>_<43-char base64url secret>` (256-bit
secret). Authentication looks up the prefix and compares SHA-256 hashes with
`crypto.timingSafeEqual`, including a dummy comparison for unknown prefixes.
Default expiry is 90 days, maximum 366; only an owner (or the operator CLI)
can create a non-expiring token. Rotation issues a replacement with the same
scopes/restrictions and either revokes the old token immediately
(`overlap_seconds: 0`, sessions invalidated) or shortens its expiry to the
overlap window (default 24h, maximum 7 days).

Scopes: `mcp:read`, `mcp:call`, `mcp:write:request`, `admin:users`,
`admin:tokens`, `admin:servers`, `admin:policies`, `approvals:decide`
(the last two arrived with Stage 3; existing tokens do not gain them). Enforcement is layered: role, token scope,
token server restrictions, server grant, then the existing server/tool
policy. Read-only role can never hold call/write/admin scopes; members cannot
hold admin scopes; nobody can mint a token with scopes beyond their own;
admins cannot create/promote/manage owners or mint tokens for owners; the
last active owner cannot be demoted or disabled; you cannot demote/disable
your own membership. Creating a new organization (admin API) makes the caller
its owner and returns a one-time owner token for that organization, because
tokens are tenant-scoped.

Identity mutations and their audit events commit in one transaction
(fail-closed). Auth failures are audited with a reason category; successful
auth is audited at most once a minute per token together with the
`last_used_at` update. Plaintext tokens and session ids never appear in
database rows, audit details, list responses or logs.

## Bootstrap and operator CLI

Product mode needs PostgreSQL + master keyring (see
[`FOUNDATION.md`](FOUNDATION.md)). Bootstrap is one-time and refuses to run
once any organization exists:

```bash
export MCP_BRIDGE_MODE=product
export DATABASE_URL='postgres://USER:PASSWORD@HOST:5432/mcp_bridge'
export MCP_BRIDGE_MASTER_KEY='BASE64_32_BYTE_KEY'
npm run migrate
node scripts/admin.js bootstrap --slug acme --name "Acme" --email owner@acme.test
# -> JSON with the owner token, shown once. Store it in a secret manager.
node scripts/admin.js grant set --org acme --server docs --subject-type role --subject-id member
node scripts/admin.js user create --org acme --email member@acme.test --role member
node scripts/admin.js token create --org acme --user-id <uuid> --name laptop \
  --scopes mcp:read,mcp:call,mcp:write:request --servers docs --expires-days 90
npm start
```

The CLI talks directly to the database; whoever can run it with
`DATABASE_URL` and the master keyring is the deployment operator. Commands:
`bootstrap`, `org create|list`, `user create|list|set-role|
disable-membership|enable-membership|disable|enable` (global disable is
operator-only), `token create|list|rotate|revoke`,
`grant set|list|delete`, `import-legacy`. Run
`node scripts/admin.js help` for exact flags. Bootstrap creates a wildcard
grant for the owner role; members/read-only users get nothing until an admin
grants a server.

## Admin API

Versioned minimum control plane, product mode only, Bearer API-token auth.
Every route is scoped to the token's organization; IDs from another
organization return 404.

| Route | Who | Notes |
|---|---|---|
| `GET /api/v1/me` | any token | tenant/user/role/scopes, no secrets |
| `GET/POST /api/v1/organizations` | owner/admin + `admin:users` | POST creates an org, caller becomes owner, returns one-time token |
| `GET/POST /api/v1/users` | owner/admin + `admin:users` | create is new-email only (generic 409, no cross-tenant oracle) |
| `PATCH /api/v1/users/:id` `{role,status}` | owner/admin + `admin:users` | role change revokes that user's tokens/sessions |
| `POST /api/v1/users/:id/disable|enable` | owner/admin + `admin:users` | membership scope; disable revokes tokens/sessions |
| `GET/POST /api/v1/tokens` | self, or owner/admin + `admin:tokens` | POST returns plaintext once |
| `POST /api/v1/tokens/:id/rotate` | self or admin | `{overlap_seconds}` |
| `DELETE /api/v1/tokens/:id` | self or admin | immediate revoke + session invalidation |
| `GET/POST/DELETE /api/v1/server-grants` | owner/admin + `admin:servers` | POST upserts |

Invitations, password/OIDC login, and a full OpenAPI surface are later stages.

## Legacy migration

```bash
node scripts/admin.js import-legacy --file mcp-bridge.config.json \
  --slug acme --name "Acme" --owner-id alice --expires-days 30
```

Imports JSON `users` into a new organization: `readOnly` users become
`readonly`, others `member`, `--owner-id` becomes owner. Legacy tokens are
stored only as SHA-256 hashes with `force_rotation=true`: they can call only
the token endpoints of the admin API (`GET /api/v1/tokens`,
`POST /api/v1/tokens/:id/rotate`, revoke) and MCP/OAuth requests return
`403 TOKEN_ROTATION_REQUIRED` until rotated. `allowServers` becomes token
server restrictions plus per-user grants carrying `allowTools`, `denyTools`
and `writePolicy`; without `allowServers` the grant is wildcard.
`denyServers` cannot be represented as grants and is reported as an import
warning to review manually. The whole import is one transaction; a slug or
legacy-id collision aborts it. Configured servers themselves stay in JSON
for this stage.

Upgrading an existing product-mode deployment: run migrations, bootstrap (or
import), grant servers to roles/users, then switch clients to the new tokens.
Static JSON users stop authenticating in product mode by design; keep legacy
mode if you still need them.

## Limits of this stage

- No gateway OAuth 2.1/OIDC, invitations, passwords, or MFA.
- Approval workflow: see [`APPROVALS.md`](APPROVALS.md). Do not market
  this as production-ready multi-tenancy.
- Server definitions, upstream credentials/OAuth tokens, catalogs and dynamic
  servers are still process/config state, shared definitions copied per
  principal; tenant-owned server/credential storage is a later stage.
- No quotas, Redis, row-level security, or horizontal-scaling claim.
  Revocation is database-checked per request, but catalogs/registries remain
  per-process.
- Auth success audit is throttled (once/minute/token); auth failure audit is
  best-effort so a broken audit store cannot turn a denial into an allow.
