'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PGlite } = require('@electric-sql/pglite');
const { migrate, LATEST_SCHEMA_VERSION } = require('../src/foundation/migrations');
const { SecretCipher } = require('../src/foundation/secrets');
const { FoundationRepository, AuditService } = require('../src/foundation/repositories');
const { foundationConfigFromEnv, createFoundation } = require('../src/foundation');
const { createLogger } = require('../src/foundation/logger');
const { configFromEnv, createGateway } = require('../src/server');

class PGliteDatabase {
  constructor(db) { this.db = db; }
  async query(text, params = []) { return this.db.query(text, params); }
  async exec(sql) { return this.db.exec(sql); }
  async transaction(callback) {
    return this.db.transaction(async (tx) => callback({
      query: (text, params = []) => tx.query(text, params),
      exec: (sql) => tx.exec(sql),
    }));
  }
  async health() {
    await this.query('SELECT 1');
    const { rows } = await this.query('SELECT COALESCE(MAX(version),0)::int AS version FROM schema_migrations');
    return { ok: rows[0].version === LATEST_SCHEMA_VERSION, schemaVersion: rows[0].version };
  }
  async close() { await this.db.close(); }
}
function keyring(active = 'old') {
  return { activeKeyId: active, keys: new Map([
    ['old', crypto.randomBytes(32)],
    ['new', crypto.randomBytes(32)],
  ]) };
}
async function openDb(dir) {
  const db = await PGlite.create(dir);
  return new PGliteDatabase(db);
}

test('foundation migrations, encrypted secrets, audit chain, restart and rotation', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-bridge-pglite-'));
  const keys = keyring('old');
  let database = await openDb(dir);
  try {
    const first = await migrate(database);
    assert.deepEqual(first.newlyApplied, [1, 2, 3, 4, 5, 6]);
    const second = await migrate(database);
    assert.deepEqual(second.newlyApplied, []);
    assert.equal(second.version, LATEST_SCHEMA_VERSION);

    const cipher = new SecretCipher(keys);
    const repo = new FoundationRepository(database, cipher);
    const orgA = await repo.createOrganization({ slug: 'tenant-a', name: 'Tenant A' });
    const orgB = await repo.createOrganization({ slug: 'tenant-b', name: 'Tenant B' });
    const ctxA = { tenantId: orgA.id };
    const ctxB = { tenantId: orgB.id };
    const canary = 'canary-secret-value-never-store-plaintext';
    const stored = await repo.putSecret(ctxA, {
      purpose: 'upstream-oauth', ownerType: 'server', ownerId: 'docs', plaintext: canary,
      metadata: { token: canary, label: 'docs' },
    });
    assert.equal(stored.keyId, 'old');
    assert.equal(await repo.getSecret(ctxA, { purpose: 'upstream-oauth', ownerType: 'server', ownerId: 'docs' }), canary);
    assert.equal(await repo.getSecret(ctxB, { purpose: 'upstream-oauth', ownerType: 'server', ownerId: 'docs' }), null);
    const raw = await database.query('SELECT * FROM encrypted_secrets');
    assert.equal(JSON.stringify(raw.rows, (k, v) => Buffer.isBuffer(v) ? v.toString('base64') : v).includes(canary), false);
    assert.equal(raw.rows[0].metadata.token, '[redacted]');

    const audit = new AuditService(database, { signingKey: keys.keys.get('old') });
    await audit.append({ tenantId: orgA.id, actorType: 'user', actorId: 'alice', eventType: 'secret.created',
      resourceType: 'secret', resourceId: stored.id, details: { authorization: `Bearer ${canary}`, ok: true } });
    await audit.append({ tenantId: orgB.id, actorType: 'user', actorId: 'bob', eventType: 'server.tested', outcome: 'denied' });
    assert.deepEqual(await audit.verify(), { ok: true, checked: 2, firstSequence: 1, lastSequence: 2, headHash: (await audit.verify()).headHash });
    const checkpoint = await audit.checkpoint();
    assert.equal(Number(checkpoint.through_sequence), 2);
    assert.match(checkpoint.signature, /^[0-9a-f]{64}$/);
    await assert.rejects(() => database.query("UPDATE audit_events SET outcome='ok' WHERE sequence=1"), /append-only/);
    const auditRows = await database.query('SELECT details FROM audit_events ORDER BY sequence');
    assert.equal(JSON.stringify(auditRows.rows).includes(canary), false);

    await database.close();
    database = await openDb(dir);
    const reopenedRepo = new FoundationRepository(database, cipher);
    assert.equal(await reopenedRepo.getSecret(ctxA, { purpose: 'upstream-oauth', ownerType: 'server', ownerId: 'docs' }), canary);
    assert.equal((await new AuditService(database).verify()).ok, true);

    keys.activeKeyId = 'new';
    const rotated = await reopenedRepo.rotateSecrets(ctxA);
    assert.deepEqual(rotated, { scanned: 1, rotated: 1 });
    const record = await reopenedRepo.getSecretRecord(ctxA, { purpose: 'upstream-oauth', ownerType: 'server', ownerId: 'docs' });
    assert.equal(record.keyId, 'new');
    assert.equal(await reopenedRepo.getSecret(ctxA, { purpose: 'upstream-oauth', ownerType: 'server', ownerId: 'docs' }), canary);

    const tampered = { ...record, ciphertext: Buffer.from(record.ciphertext) };
    tampered.ciphertext[0] ^= 1;
    assert.throws(() => cipher.decrypt(tampered,
      { tenant_id: orgA.id, purpose: 'upstream-oauth', owner_type: 'server', owner_id: 'docs' }));
    assert.throws(() => cipher.decrypt(record,
      { tenant_id: orgB.id, purpose: 'upstream-oauth', owner_type: 'server', owner_id: 'docs' }));
    const wrongKeys = { activeKeyId: 'new', keys: new Map([['new', crypto.randomBytes(32)]]) };
    assert.throws(() => new SecretCipher(wrongKeys).decrypt(record,
      { tenant_id: orgA.id, purpose: 'upstream-oauth', owner_type: 'server', owner_id: 'docs' }));

    await database.query('ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only');
    await database.query("UPDATE audit_events SET outcome='ok' WHERE sequence=2");
    const tamperCheck = await new AuditService(database).verify();
    assert.equal(tamperCheck.ok, false);
    assert.equal(tamperCheck.failedSequence, 2);
  } finally {
    try { await database.close(); } catch {}
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('product mode requires database and master keys; legacy remains compatible', () => {
  assert.equal(foundationConfigFromEnv({}).mode, 'legacy');
  assert.throws(() => foundationConfigFromEnv({ MCP_BRIDGE_MODE: 'product' }), /DATABASE_URL/);
  assert.throws(() => foundationConfigFromEnv({
    MCP_BRIDGE_MODE: 'product', DATABASE_URL: 'postgres://user:pass@localhost/db',
  }), /master keyring/);
  const key = crypto.randomBytes(32).toString('base64');
  const config = configFromEnv({
    MCP_BRIDGE_MODE: 'product', DATABASE_URL: 'postgres://user:pass@localhost/db',
    MCP_BRIDGE_MASTER_KEY: key, MCP_BRIDGE_TOKEN: 'x'.repeat(32),
  });
  assert.equal(config.foundation.mode, 'product');
  assert.equal(config.foundation.keyring.activeKeyId, 'primary');
});

test('readiness reflects database failure and logger redacts secrets', async () => {
  const lines = [];
  const logger = createLogger({ sink: line => lines.push(line) });
  logger.error('db_failed', { database_url: 'postgres://user:canary-pass@localhost/db', token: 'canary-token' });
  assert.equal(lines.join('').includes('canary'), false);

  const failingDb = {
    async query() { throw new Error('down'); },
    async health() { throw new Error('down'); },
    async close() {},
  };
  const keys = keyring('old');
  await assert.rejects(() => createFoundation(
    { mode: 'product', autoMigrate: false, keyring: keys }, { database: failingDb, logger }), /down/);

  const foundation = {
    mode: 'product', audit: null, logger,
    async readiness() { return { ok: false, mode: 'product', database: 'unavailable' }; },
  };
  const gateway = createGateway({ token: 'x'.repeat(32), foundation });
  await new Promise(resolve => gateway.server.listen(0, '127.0.0.1', resolve));
  try {
    const port = gateway.server.address().port;
    const live = await fetch(`http://127.0.0.1:${port}/health/live`);
    assert.equal(live.status, 200);
    const ready = await fetch(`http://127.0.0.1:${port}/health/ready`);
    assert.equal(ready.status, 503);
    assert.equal((await ready.json()).database, 'unavailable');
  } finally {
    await new Promise(resolve => gateway.server.close(resolve));
  }
});
