'use strict';
const { PgDatabase, databaseConfigFromEnv } = require('./database');
const { migrate, LATEST_SCHEMA_VERSION } = require('./migrations');
const { loadKeyring, SecretCipher } = require('./secrets');
const { FoundationRepository, AuditService } = require('./repositories');
const { createLogger } = require('./logger');
const { IdentityService } = require('../identity/service');
const { ApprovalService } = require('../approvals/service');

function foundationConfigFromEnv(env = process.env) {
  const mode = (env.MCP_BRIDGE_MODE || (env.DATABASE_URL ? 'product' : 'legacy')).toLowerCase();
  if (!['legacy', 'product'].includes(mode)) throw new Error('MCP_BRIDGE_MODE must be legacy or product.');
  const database = databaseConfigFromEnv(env);
  const keyring = loadKeyring(env);
  if (mode === 'product' && !database) throw new Error('DATABASE_URL is required in product mode.');
  if (mode === 'product' && !keyring) throw new Error('A master keyring is required in product mode.');
  const approvalTtlMs = Number.parseInt(env.MCP_BRIDGE_APPROVAL_TTL_MS, 10);
  return {
    mode, database, keyring,
    approvalTtlMs: Number.isFinite(approvalTtlMs) && approvalTtlMs > 0
      ? Math.max(30000, Math.min(approvalTtlMs, 30 * 60000)) : 5 * 60000,
    autoMigrate: env.MCP_BRIDGE_AUTO_MIGRATE === undefined ? mode === 'product'
      : ['1', 'true', 'yes', 'on'].includes(String(env.MCP_BRIDGE_AUTO_MIGRATE).toLowerCase()),
  };
}
async function createFoundation(config, { database = null, logger = createLogger() } = {}) {
  if (!config || config.mode === 'legacy') {
    return { mode: 'legacy', database: null, repository: null, audit: null, identity: null, approvals: null, logger,
      async readiness() { return { ok: true, mode: 'legacy', database: 'not_configured' }; },
      async close() {} };
  }
  const db = database || new PgDatabase(config.database);
  try {
    if (config.autoMigrate) await migrate(db);
    const cipher = new SecretCipher(config.keyring);
    const repository = new FoundationRepository(db, cipher);
    const signingKey = config.keyring.keys.get(config.keyring.activeKeyId);
    const audit = new AuditService(db, { signingKey });
    const identity = new IdentityService(db, audit);
    const approvals = new ApprovalService(db, audit, { approvalTtlMs: config.approvalTtlMs });
    const health = await db.health();
    if (!health.ok) throw new Error(`Database schema version ${health.schemaVersion} does not match expected ${LATEST_SCHEMA_VERSION}. Run migrations.`);
    logger.info('foundation_ready', { mode: 'product', schema_version: health.schemaVersion });
    return { mode: 'product', database: db, repository, audit, identity, approvals, cipher, logger,
      async readiness() {
        try { const result = await db.health(); return { ok: result.ok, mode: 'product', database: result.ok ? 'ok' : 'schema_mismatch', schema_version: result.schemaVersion }; }
        catch { return { ok: false, mode: 'product', database: 'unavailable' }; }
      },
      async close() { await db.close(); } };
  } catch (error) {
    try { await db.close(); } catch { /* preserve startup error */ }
    throw error;
  }
}
module.exports = { foundationConfigFromEnv, createFoundation };
