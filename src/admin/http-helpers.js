'use strict';
// Stage 7 Admin API contract helpers: cursor pagination, ETag optimistic
// concurrency and durable Idempotency-Key handling. These wrap the existing
// tenant-scoped handlers; they never widen authorization — every list or
// mutation still goes through the service layer's own role/scope checks.
const { canonicalJson, sha256Hex } = require('../foundation/canonical');

class AdminContractError extends Error {
  constructor(code, message, status = 400) {
    super(message); this.code = code; this.type = code; this.status = status;
  }
}
const fail = (code, message, status) => { throw new AdminContractError(code, message, status); };

// ---- Pagination -----------------------------------------------------------
// Opaque offset cursor bound to a filter fingerprint, so a cursor minted
// for one list/filter cannot be replayed against another. Offset paging is
// honest about its limits: concurrent inserts can shift pages; the cursor
// is for operator browsing, not for exactly-once export (use /export).
const MAX_LIMIT = 200;
function parsePagination(query) {
  const rawLimit = query.get('limit');
  let limit = 100;
  if (rawLimit !== null) {
    if (!/^\d+$/.test(rawLimit)) fail('INVALID_ARGUMENTS', 'limit must be a positive integer.');
    limit = Number(rawLimit);
    if (limit < 1 || limit > MAX_LIMIT) fail('INVALID_ARGUMENTS', `limit must be between 1 and ${MAX_LIMIT}.`);
  }
  return { limit, cursor: query.get('cursor') || null };
}
function encodeCursor(offset, fingerprint) {
  return Buffer.from(JSON.stringify({ v: 1, o: offset, f: fingerprint }), 'utf8').toString('base64url');
}
function decodeCursor(cursor, fingerprint) {
  let parsed;
  try { parsed = JSON.parse(Buffer.from(String(cursor), 'base64url').toString('utf8')); }
  catch { fail('INVALID_ARGUMENTS', 'cursor is invalid.'); }
  if (!parsed || parsed.v !== 1 || !Number.isInteger(parsed.o) || parsed.o < 0 || parsed.f !== fingerprint) {
    fail('INVALID_ARGUMENTS', 'cursor does not belong to this list; restart pagination without it.');
  }
  return parsed.o;
}
// Wrap a full in-memory list (service methods already cap their own reads)
// into one page plus a `pagination` block. Existing array keys are kept, so
// pre-Stage-7 clients keep working; they simply see the first page.
function paginate(items, query, fingerprintSeed) {
  const { limit, cursor } = parsePagination(query);
  const fingerprint = sha256Hex(canonicalJson(fingerprintSeed)).slice(0, 16);
  const offset = cursor ? decodeCursor(cursor, fingerprint) : 0;
  const page = items.slice(offset, offset + limit);
  const nextOffset = offset + page.length;
  return {
    page,
    pagination: {
      limit,
      count: page.length,
      total: items.length,
      next_cursor: nextOffset < items.length ? encodeCursor(nextOffset, fingerprint) : null,
    },
  };
}

// ---- Optimistic concurrency ----------------------------------------------
// Strong ETag over the canonical JSON of the resource as the API returns
// it. Mutations that accept If-Match compare against the current resource
// before writing; a mismatch is 412 and nothing is written. If-Match: *
// means "must exist". Absent If-Match keeps last-writer-wins for
// compatibility, which the docs call out explicitly.
function etagFor(value) {
  return `"${sha256Hex(canonicalJson(value === undefined ? null : value))}"`;
}
function assertIfMatch(headers, currentValue, { exists = true } = {}) {
  const header = headers?.['if-match'];
  if (header === undefined) return;
  const candidates = String(header).split(',').map((v) => v.trim()).filter(Boolean);
  if (!exists) fail('PRECONDITION_FAILED', 'If-Match precondition failed: resource does not exist.', 412);
  if (candidates.includes('*')) return;
  const current = etagFor(currentValue);
  // Weak validators never match a strong comparison.
  if (!candidates.some((candidate) => candidate === current)) {
    fail('PRECONDITION_FAILED',
      'If-Match precondition failed: the resource changed since it was read. Re-read it and retry.', 412);
  }
}

// ---- Idempotency ----------------------------------------------------------
// Durable claim/complete over admin_idempotency_keys (migration 6), scoped
// to (tenant, actor, key). Same key + same request digest replays the
// stored response; same key + different request is 422; a concurrent
// in-flight duplicate is 409. Secret-issuing endpoints refuse the header
// outright: persisting a plaintext token/secret for replay would undo the
// hash-only storage guarantee, so the client must not retry those blindly.
const SECRET_ISSUING = [
  /^POST \/api\/v1\/organizations$/,
  /^POST \/api\/v1\/tokens$/,
  /^POST \/api\/v1\/tokens\/[^/]+\/rotate$/,
  /^POST \/api\/v1\/oauth-clients$/,
  /^POST \/api\/v1\/upstream-credentials$/,
];
function isSecretIssuing(method, pathname) {
  return SECRET_ISSUING.some((pattern) => pattern.test(`${method} ${pathname}`));
}
function actorKey(principal) {
  return String(principal.tokenId || principal.userId || principal.id || 'unknown').slice(0, 256);
}
async function claimIdempotency(database, principal, { key, method, pathname, body }) {
  if (typeof key !== 'string' || !key || key.length > 200 || /[\u0000-\u001f\u007f]/.test(key)) {
    fail('INVALID_ARGUMENTS', 'Idempotency-Key must be 1-200 printable characters.');
  }
  if (isSecretIssuing(method, pathname)) {
    fail('IDEMPOTENCY_NOT_SUPPORTED',
      'Idempotency-Key is not accepted on secret-issuing endpoints because the secret is shown once and never stored for replay. List the resource to check whether the original request succeeded.');
  }
  const digest = sha256Hex(canonicalJson({ method, pathname, body: body ?? {} }));
  // Opportunistic expiry cleanup, bounded to this tenant.
  await database.query(
    'DELETE FROM admin_idempotency_keys WHERE tenant_id=$1 AND expires_at <= now()',
    [principal.tenantId]).catch(() => {});
  const inserted = await database.query(
    `INSERT INTO admin_idempotency_keys
       (tenant_id, actor_key, idempotency_key, method, path, request_digest)
     VALUES ($1,$2,$3,$4,$5,$6)
     ON CONFLICT (tenant_id, actor_key, idempotency_key) DO NOTHING
     RETURNING idempotency_key`,
    [principal.tenantId, actorKey(principal), key, method, pathname.slice(0, 512), digest]);
  if (inserted.rows.length) return { claimed: true, key, digest };
  const { rows } = await database.query(
    `SELECT method, path, request_digest, status, response_status, response_body
       FROM admin_idempotency_keys
      WHERE tenant_id=$1 AND actor_key=$2 AND idempotency_key=$3`,
    [principal.tenantId, actorKey(principal), key]);
  const row = rows[0];
  if (!row) fail('IDEMPOTENCY_CONFLICT', 'Idempotency-Key claim raced; retry the request.', 409);
  if (row.request_digest !== digest || row.method !== method || row.path !== pathname) {
    fail('IDEMPOTENCY_KEY_REUSED',
      'This Idempotency-Key was already used for a different request.', 422);
  }
  if (row.status !== 'completed') {
    fail('IDEMPOTENCY_IN_PROGRESS',
      'A request with this Idempotency-Key is still in progress; retry shortly.', 409);
  }
  return { claimed: false, key, digest,
    replay: { status: row.response_status, body: row.response_body } };
}
async function completeIdempotency(database, principal, claim, result) {
  await database.query(
    `UPDATE admin_idempotency_keys
        SET status='completed', response_status=$4, response_body=$5::jsonb, completed_at=now()
      WHERE tenant_id=$1 AND actor_key=$2 AND idempotency_key=$3`,
    [principal.tenantId, actorKey(principal), claim.key, result.status,
      JSON.stringify(result.body ?? {})]);
}
async function releaseIdempotency(database, principal, claim) {
  // A failed handler must not burn the key: the client may fix and retry.
  await database.query(
    `DELETE FROM admin_idempotency_keys
      WHERE tenant_id=$1 AND actor_key=$2 AND idempotency_key=$3 AND status='in_progress'`,
    [principal.tenantId, actorKey(principal), claim.key]).catch(() => {});
}

module.exports = {
  AdminContractError, paginate, parsePagination, etagFor, assertIfMatch,
  isSecretIssuing, claimIdempotency, completeIdempotency, releaseIdempotency,
  MAX_LIMIT,
};
