# Incident runbook

Operator procedures for the failure and compromise cases the gateway is
designed to survive. Commands use the unified CLI
(`node scripts/cli.js …`, installed as `mcp-bridge`). General rule:
**fail closed for writes and admin mutations first**, preserve read-only
MCP access only where it is clearly safe, and write down what you did —
the audit chain is evidence, not a substitute for notes.

## 1. Suspected token compromise (API token or legacy token)

1. Revoke immediately; revocation invalidates live gateway sessions in
   the same transaction:
   `mcp-bridge token revoke --org <slug> --token-id <uuid>`
   (list first: `mcp-bridge token list --org <slug>`).
2. If the user may be compromised, disable the membership (revokes all
   their tokens/sessions in that tenant):
   `mcp-bridge user set-role …` / membership disable via Admin API, or
   global disable via operator CLI for all tenants.
3. Review audit for the token's activity:
   `mcp-bridge audit export` (tenant-scoped) and look for
   `approval.*`, `execution` and admin events you do not recognize.
4. Check pending approvals the token requested; cancel anything
   unrecognized: `mcp-bridge approval list --org <slug> --status pending`,
   `mcp-bridge approval cancel …`.
5. Re-issue with narrower scopes/server restrictions and a short expiry.
   Legacy mode: rotate the token in config/env and restart; there is no
   revocation list in legacy mode.

## 2. Suspected upstream credential compromise

1. Revoke the credential (wipes ciphertext, attempts upstream
   revocation): Admin API / `mcp-bridge credential …` (see admin help).
2. Rotate the credential at the upstream provider; re-authorize the
   user (`/oauth/upstream/start`) or recreate the service credential.
3. If a shared service credential leaked, treat every tenant user who
   could invoke that server as exposed to its upstream authority and
   review executions for that server in the audit export.

## 3. Master keyring exposure or loss

- **Exposure:** assume every encrypted secret in the database is
  readable by whoever has both. Rotate the keyring (add new active
  key, re-encrypt with the repository rotation method (`rotateSecrets`; no operator CLI yet), then remove the old key),
  and rotate the underlying upstream credentials/tokens themselves —
  re-encryption does not un-leak plaintext.
- **Loss:** encrypted secrets are unrecoverable by design. Restore the
  keyring from its separate backup; without it, re-issue API tokens
  (hashes survive), re-authorize upstream OAuth, and recreate static
  credentials. Identity, grants, classifications and audit survive.

## 4. Approval/write ambiguity (`execution_unknown`)

An `execution_unknown` execution means the write was sent upstream and
the outcome could not be confirmed. **Never auto-retry it.**

1. `mcp-bridge approval list --org <slug> --status execution_unknown`
   and inspect the execution record (arguments digest, server, tool).
2. Verify state at the upstream system directly (did the write land?).
3. Record the resolution in your incident notes; if the write must be
   re-issued, create a fresh approval — the consumed approval cannot
   be replayed.

## 5. Database outage / corruption

1. `/health/ready` reports `database: unavailable` and product auth
   fails closed; do not fall back to legacy/static tokens.
2. Restore PostgreSQL (managed failover, or physical restore into a
   scratch database first — `docs/OPERATIONS.md` §5), restore the
   **same** master keyring, then `mcp-bridge migrate`,
   `mcp-bridge doctor`, `mcp-bridge audit verify`.
3. If audit verification fails, stop and preserve the database as-is:
   a broken chain means tampering or corruption. Compare against the
   latest exported signed checkpoint
   (`mcp-bridge audit verify-export`) to bound the damage window.

## 6. Redis outage (scaled mode)

Expected behavior, no action needed for correctness: readiness reports
`redis: degraded` (503 only if `MCP_BRIDGE_REDIS_REQUIRED=true`), rate
limits/quotas degrade to bounded local counters, catalog cache misses
fetch upstream, legacy session creation fails closed. PostgreSQL state
(approvals, revocation, quotas) is unaffected. Restore Redis and watch
readiness return to `redis: ok`; no data migration is needed.

## 7. Egress proxy misbehavior

Symptoms: upstream connects fail, or destinations resolve somewhere
unexpected. The gateway enforces profile/port/origin before CONNECT,
but the proxy's DNS answers are trusted (see `docs/SECURITY.md`).

1. Re-run `mcp-bridge egress verify-proxy` (admin CLI) against the
   proxy; confirm private/metadata/non-allowlisted-port targets are
   refused by the proxy itself.
2. If the proxy may have resolved to private space, treat it as a
   potential SSRF incident: review proxy logs for CONNECT authorities,
   rotate any credentials reachable from that network segment, and do
   not re-attest (`MCP_BRIDGE_PROXY_EGRESS_POLICY_VERIFIED`) until the
   proxy policy is fixed and re-verified.

## 8. Gateway compromise / host intrusion

1. Isolate the host; revoke tokens and upstream credentials from a
   clean machine (database access is enough for token revocation;
   upstream revocation needs provider access).
2. Rotate: master keyring, OAuth signing/cookie keys
   (`oauth signing-key rotate` via admin CLI), metrics token, proxy
   credentials, database password.
3. Rebuild from a known-good image/package; restore the database from
   a backup that predates the intrusion if integrity is in doubt, and
   verify the audit chain against an exported checkpoint.
4. Notify affected tenants with what data classes were exposed
   (tokens are hashed, upstream secrets encrypted, arguments/results
   are not persisted by default — say exactly that, no more).

## 9. Denial of service / quota exhaustion

1. `/metrics` (loopback or token) shows request/rate/quota/bulkhead
   counters without identity labels; audit `quota_exceeded` events
   name the tenant/metric.
2. Tighten the offending tenant's quotas/egress profile via Admin API
   (`PUT /api/v1/quotas`, `PUT /api/v1/egress-profile`) — changes are
   audited and take effect without restart.
3. A single tenant exhausting its quota must not starve others; if it
   does, that is a bug — capture metrics + audit and treat as an
   incident, not a tuning issue.

## Drills (run before you need them)

Each drill is exercised in `test/security-gate.test.js` and should be
rehearsed against a scratch deployment quarterly:

- logical restore (bundle import + audit export verification),
- physical restore into a scratch database,
- key rotation (encrypt → rotate → decrypt; wrong key fails),
- token revocation with a live session,
- audit tamper detection (edited export fails verification),
- upgrade (migrate is idempotent) and rollback to the previous package
  against the same expand-only schema,
- database outage (readiness 503, auth fails closed),
- Redis outage (degraded, sessions fail closed),
- approval ambiguity (`execution_unknown`, no retry).
