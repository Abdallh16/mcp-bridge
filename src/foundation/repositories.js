'use strict';
const crypto = require('node:crypto');
const { canonicalJson, sha256Hex } = require('./canonical');
const { redactValue } = require('./redaction');

function requireTenantContext(context) {
  if (!context || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(context.tenantId || '')) {
    throw new Error('A valid TenantContext is required.');
  }
  return context;
}
function secretContext(context, purpose, ownerType, ownerId) {
  return { tenant_id: context.tenantId, purpose, owner_type: ownerType, owner_id: ownerId };
}
function mapSecret(row) {
  if (!row) return null;
  return {
    id: row.id, tenantId: row.tenant_id, purpose: row.purpose, ownerType: row.owner_type, ownerId: row.owner_id,
    keyId: row.key_id, wrappedKey: row.wrapped_key, wrappedKeyNonce: row.wrapped_key_nonce,
    wrappedKeyTag: row.wrapped_key_tag, ciphertext: row.ciphertext, nonce: row.nonce, authTag: row.auth_tag,
    metadata: row.metadata, createdAt: row.created_at, updatedAt: row.updated_at, revokedAt: row.revoked_at,
  };
}
class FoundationRepository {
  constructor(database, cipher) { this.database = database; this.cipher = cipher; }
  async createOrganization({ slug, name }) {
    const id = crypto.randomUUID();
    const { rows } = await this.database.query(
      'INSERT INTO organizations (id, slug, name) VALUES ($1,$2,$3) RETURNING id, slug, name, status, created_at',
      [id, slug, name]);
    return rows[0];
  }
  async putSecret(context, { purpose, ownerType, ownerId, plaintext, metadata = {} }) {
    requireTenantContext(context);
    const encrypted = this.cipher.encrypt(plaintext, secretContext(context, purpose, ownerType, ownerId));
    const { rows } = await this.database.query(`
      INSERT INTO encrypted_secrets
        (id, tenant_id, purpose, owner_type, owner_id, key_id, wrapped_key, wrapped_key_nonce, wrapped_key_tag,
         ciphertext, nonce, auth_tag, metadata)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb)
      ON CONFLICT (tenant_id, purpose, owner_type, owner_id) DO UPDATE SET
        key_id=EXCLUDED.key_id, wrapped_key=EXCLUDED.wrapped_key, wrapped_key_nonce=EXCLUDED.wrapped_key_nonce,
        wrapped_key_tag=EXCLUDED.wrapped_key_tag, ciphertext=EXCLUDED.ciphertext, nonce=EXCLUDED.nonce,
        auth_tag=EXCLUDED.auth_tag, metadata=EXCLUDED.metadata, revoked_at=NULL, updated_at=now()
      RETURNING *`,
    [crypto.randomUUID(), context.tenantId, purpose, ownerType, ownerId, encrypted.keyId, encrypted.wrappedKey,
      encrypted.wrappedKeyNonce, encrypted.wrappedKeyTag, encrypted.ciphertext, encrypted.nonce, encrypted.authTag,
      JSON.stringify(redactValue(metadata))]);
    return mapSecret(rows[0]);
  }
  async getSecretRecord(context, { purpose, ownerType, ownerId }) {
    requireTenantContext(context);
    const { rows } = await this.database.query(
      `SELECT * FROM encrypted_secrets
       WHERE tenant_id=$1 AND purpose=$2 AND owner_type=$3 AND owner_id=$4 AND revoked_at IS NULL`,
      [context.tenantId, purpose, ownerType, ownerId]);
    return mapSecret(rows[0]);
  }
  async getSecret(context, ref) {
    const record = await this.getSecretRecord(context, ref);
    if (!record) return null;
    return this.cipher.decrypt(record, secretContext(context, ref.purpose, ref.ownerType, ref.ownerId));
  }
  async rotateSecrets(context, { limit = 100 } = {}) {
    requireTenantContext(context);
    const bounded = Math.max(1, Math.min(Number(limit) || 100, 1000));
    const { rows } = await this.database.query(
      `SELECT * FROM encrypted_secrets WHERE tenant_id=$1 AND revoked_at IS NULL AND key_id<>$2 ORDER BY created_at LIMIT $3`,
      [context.tenantId, this.cipher.keyring.activeKeyId, bounded]);
    let rotated = 0;
    for (const row of rows) {
      const record = mapSecret(row);
      const next = this.cipher.rotate(record, secretContext(context, record.purpose, record.ownerType, record.ownerId));
      const result = await this.database.query(
        `UPDATE encrypted_secrets SET key_id=$1, wrapped_key=$2, wrapped_key_nonce=$3, wrapped_key_tag=$4,
          ciphertext=$5, nonce=$6, auth_tag=$7, updated_at=now()
         WHERE tenant_id=$8 AND id=$9 AND key_id=$10 AND revoked_at IS NULL`,
        [next.keyId, next.wrappedKey, next.wrappedKeyNonce, next.wrappedKeyTag, next.ciphertext, next.nonce,
          next.authTag, context.tenantId, record.id, record.keyId]);
      rotated += result.rowCount || 0;
    }
    return { scanned: rows.length, rotated };
  }
}
const ZERO_HASH = '0'.repeat(64);
function auditHash(event) {
  return sha256Hex(canonicalJson({
    id: event.id, tenant_id: event.tenant_id, actor_type: event.actor_type, actor_id: event.actor_id,
    event_type: event.event_type, resource_type: event.resource_type, resource_id: event.resource_id,
    outcome: event.outcome, details: event.details, previous_hash: event.previous_hash,
    created_at: new Date(event.created_at).toISOString(),
  }));
}
class AuditService {
  constructor(database, { signingKey = null } = {}) { this.database = database; this.signingKey = signingKey; }
  async append({ tenantId = null, actorType = 'system', actorId = null, eventType, resourceType = null,
    resourceId = null, outcome = 'ok', details = {}, createdAt = new Date() }, existingTx = null) {
    if (!eventType) throw new Error('eventType is required.');
    const event = {
      id: crypto.randomUUID(), tenant_id: tenantId, actor_type: actorType, actor_id: actorId,
      event_type: eventType, resource_type: resourceType, resource_id: resourceId, outcome,
      details: redactValue(details), created_at: createdAt,
    };
    const run = async (tx) => {
      await tx.query('SELECT pg_advisory_xact_lock($1)', [918273646]);
      const { rows } = await tx.query('SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1');
      event.previous_hash = rows[0]?.event_hash || ZERO_HASH;
      event.event_hash = auditHash(event);
      const inserted = await tx.query(`
        INSERT INTO audit_events
          (id, tenant_id, actor_type, actor_id, event_type, resource_type, resource_id, outcome, details,
           previous_hash, event_hash, created_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12)
        RETURNING sequence, id, event_hash, previous_hash, created_at`,
      [event.id, event.tenant_id, event.actor_type, event.actor_id, event.event_type, event.resource_type,
        event.resource_id, event.outcome, JSON.stringify(event.details), event.previous_hash, event.event_hash,
        event.created_at]);
      return inserted.rows[0];
    };
    return existingTx ? run(existingTx) : this.database.transaction(run);
  }
  async verify({ limit = 10000 } = {}) {
    const bounded = Math.max(1, Math.min(Number(limit) || 10000, 100000));
    const { rows } = await this.database.query('SELECT * FROM audit_events ORDER BY sequence ASC LIMIT $1', [bounded]);
    let previous = ZERO_HASH;
    for (const row of rows) {
      if (row.previous_hash !== previous || auditHash(row) !== row.event_hash) {
        return { ok: false, checked: rows.length, failedSequence: Number(row.sequence) };
      }
      previous = row.event_hash;
    }
    return { ok: true, checked: rows.length, headHash: previous };
  }
  async checkpoint() {
    const verification = await this.verify();
    if (!verification.ok || verification.checked === 0) throw new Error('Audit chain is empty or invalid.');
    const { rows } = await this.database.query('SELECT sequence, event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1');
    const signature = this.signingKey
      ? crypto.createHmac('sha256', this.signingKey).update(`${rows[0].sequence}:${rows[0].event_hash}`).digest('hex')
      : null;
    const inserted = await this.database.query(
      `INSERT INTO audit_checkpoints (id, through_sequence, event_hash, signature) VALUES ($1,$2,$3,$4)
       ON CONFLICT (through_sequence) DO NOTHING RETURNING *`,
      [crypto.randomUUID(), rows[0].sequence, rows[0].event_hash, signature]);
    return inserted.rows[0] || null;
  }
}
module.exports = { FoundationRepository, AuditService, requireTenantContext, ZERO_HASH };
