# Data retention, export and deletion (Stage 8)

What the gateway stores, how long it keeps it, how a tenant gets its
data out, and how a tenant is deleted. Implementation:
`src/lifecycle/service.js`, operator CLI `mcp-bridge data …`, Admin API
`GET /api/v1/data-export`.

## What is stored

Product mode (PostgreSQL): organizations, users, memberships, hashed
API tokens, hashed gateway/approval-web sessions, server grants, tool
classifications, approvals (arguments **digest** + redacted summary,
never full arguments by default), executions (digest/outcome, never
full results), envelope-encrypted upstream credentials and OAuth
state, external-identity mappings, quotas/egress profiles, background
jobs, admin idempotency records, and the append-only audit chain.

Not stored by default: tool arguments, tool results, plaintext tokens,
plaintext upstream secrets, request/response bodies. Legacy mode keeps
sessions/catalogs/dynamic servers in process memory (Redis-shared when
configured; dynamic sessions encrypted).

## Retention and purge

`mcp-bridge data purge [--org SLUG] [--yes]` — dry-run counts by
default; `--yes` executes and audits the purge. Defaults (days after
the record becomes terminal/expired):

| Record | Default | Floor |
|---|---:|---:|
| Gateway sessions (revoked/expired) | 30 | — |
| Approval web sessions | 30 | — |
| Upstream OAuth flows (consumed/expired) | 7 | — |
| Admin idempotency keys (expired) | 1 | — |
| Quota counters | 90 | — |
| Background jobs (terminal) | 90 | — |
| Embedded OAuth models (expired, global runs only) | 7 | — |
| External JWT denylist (expired) | 30 | — |
| Approvals (terminal) | 365 | 30 |
| Executions (terminal) | 365 | 30 |
| API tokens (revoked/expired) | 365 | 30 |
| Encrypted secrets (revoked) | 90 | — |

Floors exist so a configuration typo cannot purge approvals,
executions or tokens inside their audit window. Schedule the purge
from cron/systemd-timer in production; it is idempotent and
tenant-scopable.

**Audit events and checkpoints are never purged by this tool.** They
are append-only and hash-chained; retention for audit is an archival
decision (export + signed checkpoint to operator storage), not a
delete. If a regulator requires audit erasure, that is a deliberate,
documented, chain-breaking operation outside this tool — plan it with
legal counsel and a checkpoint boundary, not a cron job.

## Export

Two different exports, do not confuse them:

- **Configuration bundle** (`mcp-bridge export --org …`,
  `GET /api/v1/export`, Stage 7): restorable tenant configuration and
  policy. Never contains secrets; import re-issues credentials.
- **Tenant data export** (`mcp-bridge data export --org … --out FILE`,
  `GET /api/v1/data-export`, Stage 8): subject-access style dump of
  every tenant-owned record class — users/memberships, token metadata
  (prefix/scopes, **no hashes**), grants, classifications, approvals,
  executions, credential metadata (`has_secret` only), external
  identities, quotas/egress, audit event count. Tenant-admin or
  operator only; every export is audited. Audit events themselves are
  exported separately so the chain stays verifiable.

## Tenant deletion

`mcp-bridge data delete-tenant --org SLUG` is a dry-run plan.
Execution requires `--confirm-slug SLUG --yes` and is operator-only:

1. Embedded-OAuth clients registered by the tenant are deleted first
   (a failure aborts before tenant rows are touched).
2. `data.tenant_deletion_started` is appended to the audit chain.
3. In one transaction: all tenant-owned rows are deleted (flows,
   external identities, web sessions, executions, decisions,
   approvals, gateway sessions, idempotency keys, jobs, quota
   counters, quotas, egress profile, classifications, grants, policy
   state, upstream credentials, encrypted secrets, denylist entries,
   API tokens, memberships) and embedded-OAuth models for the tenant's
   users are removed.
4. Users are global: a user with no remaining membership anywhere is
   anonymized (`Deleted user`, scrubbed email, disabled); a user who
   belongs to other tenants keeps those memberships untouched.
5. The organization row becomes a **tombstone**: slug and name
   scrubbed, status `deleted`. The row is retained because audit
   events reference it and the hash chain must keep verifying.
   `data.tenant_deleted` closes the record.

What deletion does **not** reach, by design or by physics:

- **Audit events** under the tombstone (see above).
- **Physical backups**: deleted data remains in database backups until
  they expire on the operator's backup schedule. State that schedule
  in your privacy notice; crypto-shredding per-tenant keys is not
  implemented (the keyring is deployment-wide).
- **Upstream systems**: deleting the gateway tenant does not delete
  data already written to upstream MCP servers through approved
  tools, nor revoke upstream accounts — revoke credentials first if
  that is required (deletion wipes the stored ciphertext but does not
  call upstream revocation endpoints).
- **Client-side copies**: exports, logs and model transcripts outside
  the gateway.

## Operator checklist

- [ ] Retention purge scheduled; dry-run reviewed after policy changes.
- [ ] Audit export + checkpoint archived on a schedule; restore tested.
- [ ] Backup retention window documented and consistent with the
      deletion promise you make to tenants.
- [ ] Data export path tested with a tenant admin token.
- [ ] Deletion rehearsed on a scratch tenant (dry-run, then execute,
      then audit verify).
