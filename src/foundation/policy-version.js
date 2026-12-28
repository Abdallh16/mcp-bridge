'use strict';
// Tenant-wide monotonic policy version. Every classification or grant change
// bumps it in the same transaction, so an approval bound to an older version
// can never execute after policy changed underneath it.
async function currentPolicyVersion(db, tenantId) {
  const { rows } = await db.query(
    `INSERT INTO tenant_policy_state (tenant_id) VALUES ($1)
     ON CONFLICT (tenant_id) DO NOTHING RETURNING version`, [tenantId]);
  if (rows[0]) return Number(rows[0].version);
  const existing = await db.query('SELECT version FROM tenant_policy_state WHERE tenant_id=$1', [tenantId]);
  return Number(existing.rows[0].version);
}
async function bumpPolicyVersion(tx, tenantId) {
  const { rows } = await tx.query(
    `INSERT INTO tenant_policy_state (tenant_id, version) VALUES ($1, 2)
     ON CONFLICT (tenant_id) DO UPDATE
       SET version = tenant_policy_state.version + 1, updated_at = now()
     RETURNING version`, [tenantId]);
  return Number(rows[0].version);
}
module.exports = { currentPolicyVersion, bumpPolicyVersion };
