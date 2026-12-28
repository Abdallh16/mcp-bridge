'use strict';
// Stage 8 data lifecycle: retention purge, full tenant data export and
// tenant deletion. Design constraints that shape this module:
//
// - Audit events are append-only and hash-chained; they are NEVER purged
//   or rewritten here. Tenant deletion therefore leaves a tombstone
//   organization row (scrubbed slug/name, status 'deleted') so audit
//   foreign keys and chain verification keep working, while every
//   secret-bearing and personal row is deleted or anonymized.
// - Exports contain metadata and configuration only: no token hashes,
//   no ciphertext, no OAuth secrets. Re-issuance is the restore path,
//   exactly as with the Stage 7 configuration bundle.
// - Deletion is an operator (system actor) action with slug
//   confirmation, dry-run counts first, and an audit record written
//   before any row is removed.
const crypto = require('node:crypto');

class LifecycleError extends Error {
  constructor(code, message, status = 400) {
    super(message); this.code = code; this.type = code; this.status = status;
  }
}
function fail(code, message, status) { throw new LifecycleError(code, message, status); }

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Retention defaults in days. Floors are enforced so an operator typo
// cannot purge approvals/executions/tokens inside their audit window.
const RETENTION_DEFAULTS = {
  gateway_sessions: 30,
  approval_web_sessions: 30,
  upstream_oauth_flows: 7,
  admin_idempotency_keys: 1,
  quota_counters: 90,
  background_jobs: 90,
  oidc_models_expired: 7,
  oauth_revoked_tokens: 30,
  approvals: 365,
  executions: 365,
  api_tokens: 365,
  encrypted_secrets_revoked: 90,
};
const RETENTION_FLOORS = {
  approvals: 30, executions: 30, api_tokens: 30,
};

function normalizeRetention(raw = {}) {
  const out = { ...RETENTION_DEFAULTS };
  for (const [key, value] of Object.entries(raw || {})) {
    if (!Object.hasOwn(RETENTION_DEFAULTS, key)) {
      fail('INVALID_ARGUMENTS', `Unknown retention key: ${key}`);
    }
    const days = Number(value);
    if (!Number.isInteger(days) || days < 0 || days > 3650) {
      fail('INVALID_ARGUMENTS', `retention.${key} must be whole days between 0 and 3650.`);
    }
    if (days < (RETENTION_FLOORS[key] || 0)) {
      fail('INVALID_ARGUMENTS',
        `retention.${key} must be at least ${RETENTION_FLOORS[key]} days (audit window floor).`);
    }
    out[key] = days;
  }
  return out;
}

const DAY_MS = 24 * 60 * 60 * 1000;

class LifecycleService {
  constructor(database, audit, { oauthStore = null, now = () => new Date() } = {}) {
    this.database = database;
    this.audit = audit;
    this.oauthStore = oauthStore;
    this.now = now;
  }

  assertOperator(actor) {
    if (!actor?.system) {
      fail('FORBIDDEN', 'Data lifecycle operations are operator (CLI) actions.', 403);
    }
  }

  // Ordered purge rules: [table, whereClause, retentionKey]. Order
  // respects foreign keys (executions/decisions before approvals,
  // sessions before tokens). $1 = cutoff timestamp, $2 = tenant or null.
  purgeRules(retention, now) {
    const cutoff = (key) => new Date(now.getTime() - retention[key] * DAY_MS);
    const tenant = (column = 'tenant_id') =>
      `($2::uuid IS NULL OR ${column} = $2::uuid)`;
    return [
      ['executions',
        `status IN ('succeeded','failed','execution_unknown')
           AND COALESCE(finished_at, started_at) < $1 AND ${tenant()}`,
        cutoff('executions')],
      ['approval_decisions',
        `approval_id IN (SELECT id FROM approvals
           WHERE status IN ('denied','expired','consumed','cancelled','execution_unknown')
             AND updated_at < $1 AND ${tenant()}) AND ${tenant()}`,
        cutoff('approvals')],
      ['approvals',
        `status IN ('denied','expired','consumed','cancelled','execution_unknown')
           AND updated_at < $1 AND ${tenant()}`,
        cutoff('approvals')],
      ['approval_web_sessions',
        `(revoked_at IS NOT NULL OR expires_at < $1) AND ${tenant()}`,
        cutoff('approval_web_sessions')],
      ['gateway_sessions',
        `(revoked_at IS NOT NULL AND revoked_at < $1
           OR absolute_expires_at < $1) AND ${tenant()}`,
        cutoff('gateway_sessions')],
      ['upstream_oauth_flows',
        `(consumed_at IS NOT NULL OR expires_at < $1) AND ${tenant()}`,
        cutoff('upstream_oauth_flows')],
      ['admin_idempotency_keys',
        `expires_at < $1 AND ${tenant()}`,
        cutoff('admin_idempotency_keys')],
      ['quota_counters',
        `window_start < $1 AND ${tenant()}`,
        cutoff('quota_counters')],
      ['background_jobs',
        `status IN ('succeeded','failed')
           AND COALESCE(finished_at, updated_at) < $1 AND ${tenant()}`,
        cutoff('background_jobs')],
      ['oauth_revoked_tokens',
        `expires_at IS NOT NULL AND expires_at < $1 AND ${tenant()}`,
        cutoff('oauth_revoked_tokens')],
      ['encrypted_secrets',
        `revoked_at IS NOT NULL AND revoked_at < $1 AND ${tenant()}`,
        cutoff('encrypted_secrets_revoked')],
      ['api_tokens',
        `((revoked_at IS NOT NULL AND revoked_at < $1)
           OR (expires_at IS NOT NULL AND expires_at < $1)) AND ${tenant()}`,
        cutoff('api_tokens')],
    ];
  }

  async purgeExpired(actor, { tenantId = null, dryRun = true, retention } = {}) {
    this.assertOperator(actor);
    if (tenantId !== null && !UUID_RE.test(tenantId)) {
      fail('INVALID_ARGUMENTS', 'tenantId must be a UUID or null.');
    }
    const policy = normalizeRetention(retention);
    const now = this.now();
    const rules = this.purgeRules(policy, now);
    const counts = {};
    const run = async (tx) => {
      for (const [table, where, cutoff] of rules) {
        if (dryRun) {
          const { rows } = await tx.query(
            `SELECT count(*)::bigint AS n FROM ${table} WHERE ${where}`,
            [cutoff, tenantId]);
          counts[table] = Number(rows[0].n);
        } else {
          const result = await tx.query(
            `DELETE FROM ${table} WHERE ${where}`, [cutoff, tenantId]);
          counts[table] = result.rowCount || 0;
        }
      }
      // Expired embedded-OAuth models are deployment-global (no tenant
      // column); only purge them on a global run.
      if (!tenantId) {
        const cutoff = new Date(now.getTime() -
          policy.oidc_models_expired * DAY_MS);
        if (dryRun) {
          const { rows } = await tx.query(
            `SELECT count(*)::bigint AS n FROM oidc_models
              WHERE expires_at IS NOT NULL AND expires_at < $1`, [cutoff]);
          counts.oidc_models = Number(rows[0].n);
        } else {
          const result = await tx.query(
            `DELETE FROM oidc_models
              WHERE expires_at IS NOT NULL AND expires_at < $1`, [cutoff]);
          counts.oidc_models = result.rowCount || 0;
        }
      }
      if (!dryRun && this.audit) {
        await this.audit.append({
          tenantId, actorType: 'operator', eventType: 'data.retention_purge',
          resourceType: 'tenant', resourceId: tenantId, outcome: 'ok',
          details: { counts, retention_days: policy },
        }, tx);
      }
    };
    if (dryRun) await run(this.database);
    else await this.database.transaction(run);
    return {
      dry_run: dryRun,
      tenant_id: tenantId,
      retention_days: policy,
      counts,
      total: Object.values(counts).reduce((sum, n) => sum + n, 0),
      audit_events_purged: 0,
      note: 'Audit events/checkpoints are append-only and are never purged; ' +
        'archive them via audit export + signed checkpoints.',
    };
  }

  async tenantRow(tenantId) {
    const { rows } = await this.database.query(
      'SELECT id, slug, name, status, created_at, updated_at FROM organizations WHERE id=$1',
      [tenantId]);
    return rows[0] || null;
  }

  // Full tenant data export (subject-access style): every tenant-owned
  // record class, secrets and hashes excluded by construction.
  async exportTenantData(actor, tenantId) {
    if (!UUID_RE.test(tenantId || '')) fail('INVALID_ARGUMENTS', 'tenantId is required.');
    const isOperator = Boolean(actor?.system);
    const isTenantAdmin = actor?.tenantId === tenantId &&
      ['owner', 'admin'].includes(actor.role) &&
      (actor.scopes || []).some((scope) => scope.startsWith('admin:'));
    if (!isOperator && !isTenantAdmin) {
      fail('FORBIDDEN', 'Tenant data export requires an operator or a tenant admin.', 403);
    }
    const org = await this.tenantRow(tenantId);
    if (!org) fail('NOT_FOUND', 'Organization not found.', 404);
    const q = async (sql, params = [tenantId]) =>
      (await this.database.query(sql, params)).rows;
    const iso = (rows) => rows.map((row) => Object.fromEntries(
      Object.entries(row).map(([k, v]) =>
        [k, v instanceof Date ? v.toISOString() : v])));
    const bundle = {
      format: 'mcp-bridge.tenant-data-export/v1',
      exported_at: this.now().toISOString(),
      organization: iso([org])[0],
      users: iso(await q(
        `SELECT u.id, u.email, u.display_name, u.status, m.role,
                m.status AS membership_status, m.created_at AS member_since
           FROM organization_memberships m JOIN users u ON u.id = m.user_id
          WHERE m.tenant_id = $1 ORDER BY m.created_at`)),
      api_tokens: iso(await q(
        `SELECT id, user_id, name, token_prefix, scopes, server_restrictions,
                force_rotation, expires_at, last_used_at, revoked_at, created_at
           FROM api_tokens WHERE tenant_id = $1 ORDER BY created_at`)),
      server_grants: iso(await q(
        'SELECT * FROM server_grants WHERE tenant_id = $1 ORDER BY server_id')),
      tool_classifications: iso(await q(
        `SELECT server_id, tool_name, classification, catalog_digest,
                reviewed_by, reviewed_at, created_at, updated_at
           FROM tool_classifications WHERE tenant_id = $1
          ORDER BY server_id, tool_name`)),
      approvals: iso(await q(
        `SELECT id, requester_user_id, server_id, server_origin, tool_name,
                classification, arguments_digest, argument_summary, status,
                required_approvals, expires_at, decided_at, consumed_at,
                cancelled_at, created_at
           FROM approvals WHERE tenant_id = $1 ORDER BY created_at`)),
      executions: iso(await q(
        `SELECT id, approval_id, requester_user_id, server_id, tool_name,
                classification, arguments_digest, status, outcome_error_type,
                response_bytes, response_digest, started_at, finished_at
           FROM executions WHERE tenant_id = $1 ORDER BY started_at`)),
      upstream_credentials: iso(await q(
        `SELECT id, server_id, owner_type, owner_user_id, name, kind, status,
                metadata, created_at, updated_at, revoked_at,
                (ciphertext IS NOT NULL) AS has_secret
           FROM upstream_credentials WHERE tenant_id = $1 ORDER BY created_at`)),
      external_identities: iso(await q(
        `SELECT issuer, subject, user_id, scopes, server_restrictions, status,
                created_at, updated_at
           FROM external_identities WHERE tenant_id = $1 ORDER BY created_at`)),
      quotas: iso(await q(
        'SELECT profile, updated_at FROM tenant_quotas WHERE tenant_id = $1')),
      egress_profile: iso(await q(
        'SELECT profile, updated_at FROM tenant_egress_profiles WHERE tenant_id = $1')),
      audit_event_count: Number((await q(
        'SELECT count(*)::bigint AS n FROM audit_events WHERE tenant_id = $1'))[0].n),
      secrets_included: false,
      notes: [
        'Token hashes, session hashes, ciphertext and OAuth secrets are never exported.',
        'Audit events are exported separately (audit export) so the hash chain stays verifiable.',
        'Configuration restore uses the Stage 7 bundle (export/import), not this file.',
      ],
    };
    if (this.audit) {
      await this.audit.append({
        tenantId, actorType: isOperator ? 'operator' : 'user',
        actorId: actor?.userId || null, eventType: 'data.tenant_export',
        resourceType: 'tenant', resourceId: tenantId, outcome: 'ok',
        details: { users: bundle.users.length, approvals: bundle.approvals.length },
      });
    }
    return bundle;
  }

  async deleteTenant(actor, tenantId, { confirmSlug, dryRun = true } = {}) {
    this.assertOperator(actor);
    if (!UUID_RE.test(tenantId || '')) fail('INVALID_ARGUMENTS', 'tenantId is required.');
    const org = await this.tenantRow(tenantId);
    if (!org) fail('NOT_FOUND', 'Organization not found.', 404);
    if (org.status === 'deleted') fail('CONFLICT', 'Organization is already deleted.', 409);
    if (!dryRun && confirmSlug !== org.slug) {
      fail('INVALID_ARGUMENTS',
        'confirmSlug must exactly match the organization slug to delete it.');
    }
    const tables = [
      'upstream_oauth_flows', 'external_identities', 'approval_web_sessions',
      'executions', 'approval_decisions', 'approvals', 'gateway_sessions',
      'admin_idempotency_keys', 'background_jobs', 'quota_counters',
      'tenant_quotas', 'tenant_egress_profiles', 'tool_classifications',
      'server_grants', 'tenant_policy_state', 'upstream_credentials',
      'encrypted_secrets', 'oauth_revoked_tokens', 'api_tokens',
      'organization_memberships',
    ];
    const counts = {};
    for (const table of tables) {
      const { rows } = await this.database.query(
        `SELECT count(*)::bigint AS n FROM ${table} WHERE tenant_id = $1`,
        [tenantId]);
      counts[table] = Number(rows[0].n);
    }
    const { rows: oidcRows } = await this.database.query(
      `SELECT count(*)::bigint AS n FROM oidc_models WHERE uid LIKE $1`,
      [`${tenantId}:%`]);
    counts.oidc_models = Number(oidcRows[0].n);
    const { rows: memberRows } = await this.database.query(
      'SELECT user_id FROM organization_memberships WHERE tenant_id = $1',
      [tenantId]);
    if (dryRun) {
      return { dry_run: true, tenant_id: tenantId, slug: org.slug, counts,
        members: memberRows.length,
        note: 'Re-run with confirmSlug and dryRun=false. Audit events and a ' +
          'scrubbed tombstone organization row are retained for chain integrity.' };
    }
    // Embedded-OAuth clients registered by this tenant carry encrypted
    // payloads; delete them through the store first so a failure aborts
    // before tenant rows are removed.
    let deletedClients = 0;
    if (this.oauthStore) {
      const clients = await this.oauthStore.listClients({ system: true });
      for (const client of clients) {
        if (client.tenant_id === tenantId) {
          await this.oauthStore.deleteClient({ system: true }, client.client_id);
          deletedClients += 1;
        }
      }
    }
    if (this.audit) {
      await this.audit.append({
        tenantId, actorType: 'operator', eventType: 'data.tenant_deletion_started',
        resourceType: 'tenant', resourceId: tenantId, outcome: 'ok',
        details: { counts, oauth_clients: deletedClients },
      });
    }
    const deleted = {};
    let anonymizedUsers = 0;
    await this.database.transaction(async (tx) => {
      await tx.query(
        "UPDATE organizations SET status='disabled', updated_at=now() WHERE id=$1",
        [tenantId]);
      await tx.query('DELETE FROM oidc_models WHERE uid LIKE $1', [`${tenantId}:%`]);
      for (const table of tables) {
        const result = await tx.query(
          `DELETE FROM ${table} WHERE tenant_id = $1`, [tenantId]);
        deleted[table] = result.rowCount || 0;
      }
      // Users are global: anonymize only those with no remaining
      // membership anywhere; shared users keep their other tenants.
      for (const { user_id: userId } of memberRows) {
        const { rows } = await tx.query(
          'SELECT count(*)::bigint AS n FROM organization_memberships WHERE user_id=$1',
          [userId]);
        if (Number(rows[0].n) === 0) {
          const result = await tx.query(
            `UPDATE users SET email=$2, legacy_id=NULL,
                    display_name='Deleted user', status='disabled',
                    disabled_at=COALESCE(disabled_at, now()), updated_at=now()
              WHERE id=$1`,
            [userId, `deleted+${userId}@deleted.invalid`]);
          anonymizedUsers += result.rowCount || 0;
        }
      }
      // Tombstone: slug/name scrubbed, row kept for audit FK + chain.
      await tx.query(
        `UPDATE organizations
            SET slug=$2, name='Deleted organization', status='deleted',
                updated_at=now()
          WHERE id=$1`,
        [tenantId, `deleted-${tenantId.slice(0, 8)}-${crypto.randomBytes(3).toString('hex')}`]);
      if (this.audit) {
        await this.audit.append({
          tenantId, actorType: 'operator', eventType: 'data.tenant_deleted',
          resourceType: 'tenant', resourceId: tenantId, outcome: 'ok',
          details: { deleted, anonymized_users: anonymizedUsers,
            oauth_clients: deletedClients },
        }, tx);
      }
    });
    return { dry_run: false, tenant_id: tenantId, deleted,
      anonymized_users: anonymizedUsers, oauth_clients_deleted: deletedClients,
      tombstone: true,
      note: 'Audit events retained under the tombstone; physical backups ' +
        'expire on the operator backup schedule (docs/DATA_LIFECYCLE.md).' };
  }
}

module.exports = {
  LifecycleService, LifecycleError, RETENTION_DEFAULTS, normalizeRetention,
};
