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
  constructor(database, { signingKey = null, signingKeyId = null } = {}) {
    this.database = database; this.signingKey = signingKey; this.signingKeyId = signingKeyId;
  }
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
  // Verify the whole chain in pages (the pre-Stage-5 version silently
  // stopped at 10,000 events, so a checkpoint could sign an unverified
  // tail). Detects edited, deleted, reordered and inserted events via
  // previous_hash linkage + per-event hash recomputation.
  async verify({ throughSequence = null, pageSize = 5000 } = {}) {
    const page = Math.max(1, Math.min(Number(pageSize) || 5000, 50000));
    let previous = ZERO_HASH;
    let checked = 0;
    let firstSequence = null;
    let lastSequence = null;
    let after = 0;
    for (;;) {
      const { rows } = await this.database.query(
        `SELECT * FROM audit_events WHERE sequence > $1
           AND ($2::bigint IS NULL OR sequence <= $2::bigint)
         ORDER BY sequence ASC LIMIT $3`,
        [after, throughSequence, page]);
      if (!rows.length) break;
      for (const row of rows) {
        if (row.previous_hash !== previous || auditHash(row) !== row.event_hash) {
          return { ok: false, checked, failedSequence: Number(row.sequence),
            firstSequence, lastSequence, headHash: previous };
        }
        if (firstSequence === null) firstSequence = Number(row.sequence);
        lastSequence = Number(row.sequence);
        previous = row.event_hash;
        checked += 1;
      }
      after = Number(rows[rows.length - 1].sequence);
      if (rows.length < page) break;
    }
    return { ok: true, checked, firstSequence, lastSequence, headHash: previous };
  }
  checkpointSignature({ throughSequence, eventHash, eventCount, firstSequence }) {
    if (!this.signingKey) return null;
    return crypto.createHmac('sha256', this.signingKey)
      .update(canonicalJson({ through_sequence: Number(throughSequence),
        event_hash: eventHash, event_count: Number(eventCount),
        first_sequence: firstSequence === null ? null : Number(firstSequence) }))
      .digest('hex');
  }
  // Verify first, then sign the exact verified prefix. Re-checkpointing
  // the same head returns the existing checkpoint.
  async checkpoint() {
    const verification = await this.verify();
    if (!verification.ok || verification.checked === 0) {
      throw new Error('Audit chain is empty or invalid.');
    }
    const signature = this.checkpointSignature({
      throughSequence: verification.lastSequence, eventHash: verification.headHash,
      eventCount: verification.checked, firstSequence: verification.firstSequence });
    const inserted = await this.database.query(
      `INSERT INTO audit_checkpoints
         (id, through_sequence, event_hash, signature, first_sequence, event_count, key_id)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       ON CONFLICT (through_sequence) DO NOTHING RETURNING *`,
      [crypto.randomUUID(), verification.lastSequence, verification.headHash, signature,
        verification.firstSequence, verification.checked, this.signingKeyId || null]);
    if (inserted.rows[0]) return publicCheckpoint(inserted.rows[0]);
    const { rows } = await this.database.query(
      'SELECT * FROM audit_checkpoints WHERE through_sequence = $1',
      [verification.lastSequence]);
    return publicCheckpoint(rows[0]);
  }
  async listCheckpoints({ limit = 50 } = {}) {
    const bounded = Math.max(1, Math.min(Number(limit) || 50, 500));
    const { rows } = await this.database.query(
      'SELECT * FROM audit_checkpoints ORDER BY through_sequence DESC LIMIT $1', [bounded]);
    return rows.map(publicCheckpoint);
  }
  // Export events (optionally one tenant's) plus the latest checkpoint.
  // A full export is chain-verifiable offline; a tenant export proves
  // each event's hash but linkage gaps are expected where other tenants'
  // events sit between them, and it is marked as such.
  async exportAudit({ tenantId = null, fromSequence = 0, limit = 10000 } = {}) {
    const bounded = Math.max(1, Math.min(Number(limit) || 10000, 100000));
    const { rows } = await this.database.query(
      `SELECT * FROM audit_events WHERE sequence > $1::bigint
         AND ($2::uuid IS NULL OR tenant_id = $2::uuid)
       ORDER BY sequence ASC LIMIT $3::int`,
      [Number(fromSequence) || 0, tenantId, bounded]);
    const checkpoints = await this.listCheckpoints({ limit: 1 });
    return {
      format: 'mcp-bridge-audit-export-v1',
      exported_at: new Date().toISOString(),
      tenant_id: tenantId,
      chain_complete: !tenantId && (Number(fromSequence) || 0) === 0,
      events: rows.map(publicAuditEvent),
      checkpoint: checkpoints[0] || null,
    };
  }
}
function publicCheckpoint(row) {
  return row && { id: row.id, through_sequence: Number(row.through_sequence),
    event_hash: row.event_hash, signature: row.signature,
    first_sequence: row.first_sequence === null || row.first_sequence === undefined
      ? null : Number(row.first_sequence),
    event_count: row.event_count === null || row.event_count === undefined
      ? null : Number(row.event_count),
    key_id: row.key_id || null,
    created_at: row.created_at ? new Date(row.created_at).toISOString() : null };
}
function publicAuditEvent(row) {
  return { sequence: Number(row.sequence), id: row.id, tenant_id: row.tenant_id,
    actor_type: row.actor_type, actor_id: row.actor_id, event_type: row.event_type,
    resource_type: row.resource_type, resource_id: row.resource_id,
    outcome: row.outcome, details: row.details,
    previous_hash: row.previous_hash, event_hash: row.event_hash,
    created_at: new Date(row.created_at).toISOString() };
}
// Offline verification of an export file: recomputes every event hash,
// checks linkage/order when the export claims a complete chain, and
// checks the checkpoint head/count/signature when present. Any tamper
// (edit, delete, reorder, insert, forged checkpoint) fails closed.
function verifyAuditExport(exported, { signingKey = null } = {}) {
  const fail = (reason, sequence = null) => ({ ok: false, reason, failed_sequence: sequence });
  if (!exported || exported.format !== 'mcp-bridge-audit-export-v1' ||
      !Array.isArray(exported.events)) return fail('invalid_format');
  let previous = ZERO_HASH;
  let lastSequence = 0;
  for (const event of exported.events) {
    if (!Number.isInteger(event.sequence) || event.sequence <= lastSequence) {
      return fail('sequence_order', event.sequence ?? null);
    }
    if (exported.tenant_id && event.tenant_id !== exported.tenant_id) {
      return fail('tenant_mismatch', event.sequence);
    }
    if (auditHash(event) !== event.event_hash) return fail('event_hash', event.sequence);
    if (exported.chain_complete && event.previous_hash !== previous) {
      return fail('chain_linkage', event.sequence);
    }
    previous = event.event_hash;
    lastSequence = event.sequence;
  }
  const checkpoint = exported.checkpoint;
  if (checkpoint) {
    const covered = exported.events.filter(
      (event) => event.sequence <= checkpoint.through_sequence);
    const head = covered[covered.length - 1];
    if (exported.chain_complete) {
      if (!head || head.sequence !== checkpoint.through_sequence ||
          head.event_hash !== checkpoint.event_hash) return fail('checkpoint_head');
      if (checkpoint.event_count !== null && checkpoint.event_count !== undefined &&
          Number(checkpoint.event_count) !== covered.length) return fail('checkpoint_count');
    }
    if (signingKey) {
      if (!checkpoint.signature) return fail('checkpoint_unsigned');
      const expected = crypto.createHmac('sha256', signingKey)
        .update(canonicalJson({ through_sequence: Number(checkpoint.through_sequence),
          event_hash: checkpoint.event_hash,
          event_count: checkpoint.event_count === null || checkpoint.event_count === undefined
            ? null : Number(checkpoint.event_count),
          first_sequence: checkpoint.first_sequence === null ||
            checkpoint.first_sequence === undefined ? null : Number(checkpoint.first_sequence) }))
        .digest('hex');
      const a = Buffer.from(expected, 'hex');
      const b = Buffer.from(String(checkpoint.signature), 'hex');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return fail('checkpoint_signature');
      }
    }
  }
  return { ok: true, checked: exported.events.length,
    chain_complete: Boolean(exported.chain_complete),
    head_hash: exported.events.length ? previous : ZERO_HASH,
    checkpoint_verified: Boolean(checkpoint && signingKey) };
}
module.exports = { FoundationRepository, AuditService, requireTenantContext, ZERO_HASH,
  verifyAuditExport, publicCheckpoint, publicAuditEvent };
