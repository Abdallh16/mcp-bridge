'use strict';
const crypto = require('node:crypto');
const { canonicalJson, sha256Hex } = require('../foundation/canonical');
const { redactValue } = require('../foundation/redaction');
const { currentPolicyVersion, bumpPolicyVersion } = require('../foundation/policy-version');

const CLASSIFICATIONS = ['read', 'write', 'destructive', 'unknown'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SERVER_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const DIGEST_RE = /^[0-9a-f]{64}$/;

class ApprovalError extends Error {
  constructor(code, message, status = 400) { super(message); this.code = code; this.type = code; this.status = status; }
}
function fail(code, message, status) { throw new ApprovalError(code, message, status); }
function iso(value) { return value ? new Date(value).toISOString() : null; }

// The catalog digest binds one tool's catalog entry (name, description,
// input schema, annotations) on one server. If the upstream changes any of
// it, prior classifications go stale and prior approvals stop matching.
function catalogDigestForTool(serverId, tool, serverOrigin = null) {
  return sha256Hex(canonicalJson({
    server_id: serverId,
    server_origin: serverOrigin,
    name: tool?.name || null,
    description: tool?.description || null,
    inputSchema: tool?.inputSchema || null,
    annotations: tool?.annotations || null,
  }));
}
function argumentsDigest(args) { return sha256Hex(canonicalJson(args ?? {})); }

// Human-readable but secret-safe argument summary for the approval UI.
// Full arguments are never stored; the client resubmits them and the digest
// is verified at consumption time.
function summarizeArguments(args, depth = 0) {
  const redacted = redactValue(args ?? {});
  const walk = (value, d) => {
    if (typeof value === 'string') {
      const clean = value.replace(/\bmb_[0-9a-f]{32}_[A-Za-z0-9_-]{20,}\b/g, '[redacted]');
      return clean.length > 80 ? `${clean.slice(0, 80)}…[len=${clean.length}]` : clean;
    }
    if (Array.isArray(value)) {
      if (d > 4) return `[array len=${value.length}]`;
      return value.slice(0, 20).map((v) => walk(v, d + 1));
    }
    if (value && typeof value === 'object') {
      if (d > 4) return '[object]';
      const out = {};
      for (const [k, v] of Object.entries(value).slice(0, 50)) out[k.slice(0, 128)] = walk(v, d + 1);
      return out;
    }
    return value;
  };
  const summary = walk(redacted, depth);
  const text = JSON.stringify(summary);
  return text && text.length <= 8192 ? summary : { truncated: true, bytes: text ? text.length : 0 };
}

function publicClassification(row) {
  return row && { tenant_id: row.tenant_id, server_id: row.server_id, tool_name: row.tool_name,
    classification: row.classification, catalog_digest: row.catalog_digest,
    upstream_read_only_hint: row.upstream_read_only_hint, upstream_destructive_hint: row.upstream_destructive_hint,
    source: row.source, reviewed_by: row.reviewed_by, reviewed_at: iso(row.reviewed_at),
    notes: row.notes, created_at: iso(row.created_at), updated_at: iso(row.updated_at) };
}
function publicApproval(row) {
  return row && { id: row.id, tenant_id: row.tenant_id, requester_user_id: row.requester_user_id,
    requester_token_id: row.requester_token_id, gateway_session_id: row.gateway_session_id,
    server_id: row.server_id, server_origin: row.server_origin, tool_name: row.tool_name,
    classification: row.classification, catalog_digest: row.catalog_digest,
    policy_version: Number(row.policy_version), arguments_digest: row.arguments_digest,
    argument_summary: row.argument_summary, required_approvals: row.required_approvals,
    approvals_received: row.approvals_received === undefined ? undefined : Number(row.approvals_received),
    status: row.status, expires_at: iso(row.expires_at), decided_at: iso(row.decided_at),
    consumed_at: iso(row.consumed_at), cancelled_at: iso(row.cancelled_at),
    created_at: iso(row.created_at), updated_at: iso(row.updated_at) };
}
function publicExecution(row) {
  return row && { id: row.id, tenant_id: row.tenant_id, approval_id: row.approval_id,
    requester_user_id: row.requester_user_id, gateway_session_id: row.gateway_session_id,
    server_id: row.server_id, tool_name: row.tool_name, classification: row.classification,
    arguments_digest: row.arguments_digest, catalog_digest: row.catalog_digest,
    policy_version: Number(row.policy_version), idempotency_key: row.idempotency_key,
    status: row.status, outcome_error_type: row.outcome_error_type,
    response_bytes: row.response_bytes, response_digest: row.response_digest,
    started_at: iso(row.started_at), finished_at: iso(row.finished_at) };
}

class ApprovalService {
  constructor(database, audit, { now = () => new Date(), approvalTtlMs = 5 * 60000, webSessionTtlMs = 30 * 60000 } = {}) {
    if (!database) throw new Error('ApprovalService requires a database.');
    this.database = database; this.auditService = audit || null; this.now = now;
    this.approvalTtlMs = Math.max(30000, Math.min(Number(approvalTtlMs) || 5 * 60000, 30 * 60000));
    this.webSessionTtlMs = Math.max(60000, Math.min(Number(webSessionTtlMs) || 30 * 60000, 12 * 3600000));
  }
  async audit(tx, actor, tenantId, eventType, resourceType, resourceId, details = {}, outcome = 'ok') {
    if (!this.auditService) return null;
    return this.auditService.append({
      tenantId: tenantId || null,
      actorType: actor?.system ? 'system' : actor?.userId ? 'user' : 'anonymous',
      actorId: actor?.userId || (actor?.system ? 'system' : null),
      eventType, resourceType, resourceId: resourceId ? String(resourceId) : null, outcome,
      details: { ...details, ...(actor?.tokenId ? { token_id: actor.tokenId } : {}),
        ...(actor?.role ? { actor_role: actor.role } : {}) },
      createdAt: this.now(),
    }, tx);
  }
  requireTenantActor(actor) {
    if (!actor || !UUID_RE.test(actor.tenantId || '')) fail('UNAUTHORIZED', 'A tenant-scoped identity is required.', 401);
    if (!actor.system && !UUID_RE.test(actor.userId || '')) fail('UNAUTHORIZED', 'A tenant-scoped identity is required.', 401);
    return actor;
  }
  assertPolicyAdmin(actor) {
    this.requireTenantActor(actor);
    if (actor.system) return;
    if (!['owner', 'admin'].includes(actor.role) || !(actor.scopes || []).includes('admin:policies')) {
      fail('FORBIDDEN', 'Administrator role and admin:policies scope are required.', 403);
    }
  }
  async policyVersion(tenantId) { return currentPolicyVersion(this.database, tenantId); }

  // ---- Tool classification (operator-owned; upstream hints are not authority)
  async setClassification(actor, { serverId, toolName, classification, catalogDigest,
    readOnlyHint, destructiveHint, notes, reviewedBy } = {}) {
    this.assertPolicyAdmin(actor);
    if (!SERVER_ID_RE.test(serverId || '')) fail('INVALID_ARGUMENTS', 'serverId is invalid.');
    if (typeof toolName !== 'string' || !toolName || toolName.length > 256) fail('INVALID_ARGUMENTS', 'toolName is invalid.');
    if (!CLASSIFICATIONS.includes(classification)) fail('INVALID_ARGUMENTS', `classification must be one of ${CLASSIFICATIONS.join(', ')}.`);
    if (!DIGEST_RE.test(catalogDigest || '')) {
      fail('INVALID_ARGUMENTS', 'catalogDigest (from describe_tool) is required so the review binds to the exact catalog entry.');
    }
    const reviewer = actor.system ? (reviewedBy || null) : actor.userId;
    if (reviewer !== null && !UUID_RE.test(reviewer)) fail('INVALID_ARGUMENTS', 'reviewedBy must be a user id.');
    return this.database.transaction(async (tx) => {
      if (reviewer) {
        const member = await tx.query(
          'SELECT 1 FROM organization_memberships WHERE tenant_id=$1 AND user_id=$2 AND status=$3',
          [actor.tenantId, reviewer, 'active']);
        if (!member.rows.length) fail('NOT_FOUND', 'Reviewer is not an active member of this organization.', 404);
      }
      const { rows } = await tx.query(
        `INSERT INTO tool_classifications
           (tenant_id, server_id, tool_name, classification, catalog_digest,
            upstream_read_only_hint, upstream_destructive_hint, source, reviewed_by, reviewed_at, notes)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'operator',$8,$9,$10)
         ON CONFLICT (tenant_id, server_id, tool_name) DO UPDATE SET
           classification=EXCLUDED.classification, catalog_digest=EXCLUDED.catalog_digest,
           upstream_read_only_hint=EXCLUDED.upstream_read_only_hint,
           upstream_destructive_hint=EXCLUDED.upstream_destructive_hint,
           source='operator', reviewed_by=EXCLUDED.reviewed_by, reviewed_at=EXCLUDED.reviewed_at,
           notes=EXCLUDED.notes, updated_at=now()
         RETURNING *`,
        [actor.tenantId, serverId, toolName, classification, catalogDigest,
          typeof readOnlyHint === 'boolean' ? readOnlyHint : null,
          typeof destructiveHint === 'boolean' ? destructiveHint : null,
          reviewer, this.now(), notes ? String(notes).slice(0, 500) : null]);
      const version = await bumpPolicyVersion(tx, actor.tenantId);
      await this.audit(tx, actor, actor.tenantId, 'tool_classification.updated', 'tool_classification',
        `${serverId}:${toolName}`, { classification, catalog_digest: catalogDigest, policy_version: version });
      return { classification: publicClassification(rows[0]), policy_version: version };
    });
  }
  async deleteClassification(actor, { serverId, toolName } = {}) {
    this.assertPolicyAdmin(actor);
    return this.database.transaction(async (tx) => {
      const result = await tx.query(
        'DELETE FROM tool_classifications WHERE tenant_id=$1 AND server_id=$2 AND tool_name=$3',
        [actor.tenantId, serverId, toolName]);
      if (!result.rowCount) fail('NOT_FOUND', 'Classification not found.', 404);
      const version = await bumpPolicyVersion(tx, actor.tenantId);
      await this.audit(tx, actor, actor.tenantId, 'tool_classification.deleted', 'tool_classification',
        `${serverId}:${toolName}`, { policy_version: version });
      return { deleted: true, policy_version: version };
    });
  }
  async listClassifications(actor, { serverId } = {}) {
    this.requireTenantActor(actor);
    if (!actor.system && !(['owner', 'admin'].includes(actor.role) &&
        ((actor.scopes || []).includes('admin:policies') || (actor.scopes || []).includes('admin:servers'))) &&
        !(actor.scopes || []).includes('approvals:decide')) {
      fail('FORBIDDEN', 'Classification listing requires admin:policies, admin:servers or approvals:decide.', 403);
    }
    const { rows } = serverId
      ? await this.database.query(
          'SELECT * FROM tool_classifications WHERE tenant_id=$1 AND server_id=$2 ORDER BY tool_name',
          [actor.tenantId, serverId])
      : await this.database.query(
          'SELECT * FROM tool_classifications WHERE tenant_id=$1 ORDER BY server_id, tool_name',
          [actor.tenantId]);
    return rows.map(publicClassification);
  }
  async getClassification(tenantId, serverId, toolName) {
    const { rows } = await this.database.query(
      'SELECT * FROM tool_classifications WHERE tenant_id=$1 AND server_id=$2 AND tool_name=$3',
      [tenantId, serverId, toolName]);
    return rows[0] ? publicClassification(rows[0]) : null;
  }
  async getClassifications(tenantId, serverId) {
    const { rows } = await this.database.query(
      'SELECT * FROM tool_classifications WHERE tenant_id=$1 AND server_id=$2', [tenantId, serverId]);
    return new Map(rows.map((row) => [row.tool_name, publicClassification(row)]));
  }

  // ---- Approval request / decision / consumption
  async expireSweep(tx, tenantId) {
    const { rows } = await tx.query(
      `UPDATE approvals SET status='expired', updated_at=$1
       WHERE tenant_id=$2 AND status IN ('pending','approved') AND expires_at <= $1
       RETURNING id, server_id, tool_name, classification`,
      [this.now(), tenantId]);
    for (const row of rows) {
      await this.audit(tx, { system: true }, tenantId, 'approval.expired', 'approval', row.id,
        { server_id: row.server_id, tool_name: row.tool_name, classification: row.classification }, 'denied');
    }
    return rows.length;
  }
  async requestApproval(principal, { serverId, serverOrigin, toolName, classification, catalogDigest,
    policyVersion, args, requiredApprovals = 1 } = {}) {
    this.requireTenantActor(principal);
    if (!UUID_RE.test(principal.gatewaySessionId || '')) {
      fail('UNKNOWN_SESSION', 'A durable gateway session is required to request approval.', 404);
    }
    if (!['write', 'destructive', 'unknown'].includes(classification)) {
      fail('INVALID_ARGUMENTS', 'Approvals are only for write, destructive or unknown tools.');
    }
    const digest = argumentsDigest(args);
    const nonce = crypto.randomBytes(32).toString('base64url');
    const expiresAt = new Date(this.now().getTime() + this.approvalTtlMs);
    return this.database.transaction(async (tx) => {
      await this.expireSweep(tx, principal.tenantId);
      const current = await currentPolicyVersion(tx, principal.tenantId);
      if (Number(policyVersion) !== current) {
        fail('POLICY_CHANGED', 'Policy changed while evaluating this call; retry so it is re-evaluated.', 409);
      }
      const inserted = await tx.query(
        `INSERT INTO approvals
           (id, tenant_id, requester_user_id, requester_token_id, gateway_session_id, server_id,
            server_origin, tool_name, classification, catalog_digest, policy_version,
            arguments_digest, argument_summary, nonce_hash, required_approvals, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,$16)
         ON CONFLICT (tenant_id, requester_user_id, gateway_session_id, server_id, tool_name,
                      arguments_digest, catalog_digest, policy_version)
           WHERE status IN ('pending','approved') DO NOTHING
         RETURNING *`,
        [crypto.randomUUID(), principal.tenantId, principal.userId, principal.tokenId,
          principal.gatewaySessionId, serverId, serverOrigin || null, toolName, classification,
          catalogDigest, current, digest, JSON.stringify(summarizeArguments(args)),
          sha256Hex(nonce), requiredApprovals, expiresAt]);
      if (inserted.rows[0]) {
        const row = inserted.rows[0];
        await this.audit(tx, principal, principal.tenantId, 'approval.requested', 'approval', row.id,
          { server_id: serverId, tool_name: toolName, classification, catalog_digest: catalogDigest,
            policy_version: current, arguments_digest: digest, required_approvals: requiredApprovals,
            expires_at: iso(expiresAt) });
        return { approval: publicApproval({ ...row, approvals_received: 0 }), nonce, created: true };
      }
      // Identical active request from the same session: rotate the nonce so a
      // retry can proceed, without extending expiry or resetting decisions.
      const existing = (await tx.query(
        `SELECT a.*, (SELECT count(*) FROM approval_decisions d
                       WHERE d.tenant_id=a.tenant_id AND d.approval_id=a.id AND d.decision='approve')
                      AS approvals_received
         FROM approvals a
         WHERE a.tenant_id=$1 AND a.requester_user_id=$2 AND a.gateway_session_id=$3
           AND a.server_id=$4 AND a.tool_name=$5 AND a.arguments_digest=$6
           AND a.catalog_digest=$7 AND a.policy_version=$8 AND a.status IN ('pending','approved')
         FOR UPDATE OF a`,
        [principal.tenantId, principal.userId, principal.gatewaySessionId, serverId, toolName,
          digest, catalogDigest, current])).rows[0];
      if (!existing) fail('APPROVAL_CONFLICT', 'Approval request conflicted; retry.', 409);
      await tx.query('UPDATE approvals SET nonce_hash=$1, updated_at=$2 WHERE tenant_id=$3 AND id=$4',
        [sha256Hex(nonce), this.now(), principal.tenantId, existing.id]);
      await this.audit(tx, principal, principal.tenantId, 'approval.nonce_rotated', 'approval', existing.id,
        { server_id: serverId, tool_name: toolName, status: existing.status });
      return { approval: publicApproval(existing), nonce, created: false };
    });
  }
  canSeeAll(actor) {
    return Boolean(actor.system) || (actor.scopes || []).includes('approvals:decide') ||
      (['owner', 'admin'].includes(actor.role) &&
        ((actor.scopes || []).includes('admin:policies') || (actor.scopes || []).includes('admin:servers')));
  }
  async listApprovals(actor, { status, limit = 100 } = {}) {
    this.requireTenantActor(actor);
    const bounded = Math.max(1, Math.min(Number(limit) || 100, 500));
    return this.database.transaction(async (tx) => {
      await this.expireSweep(tx, actor.tenantId);
      const params = [actor.tenantId];
      let where = 'a.tenant_id=$1';
      if (!this.canSeeAll(actor)) { params.push(actor.userId); where += ` AND a.requester_user_id=$${params.length}`; }
      if (status) { params.push(status); where += ` AND a.status=$${params.length}`; }
      params.push(bounded);
      const { rows } = await tx.query(
        `SELECT a.*, (SELECT count(*) FROM approval_decisions d
                       WHERE d.tenant_id=a.tenant_id AND d.approval_id=a.id AND d.decision='approve')
                      AS approvals_received
         FROM approvals a WHERE ${where} ORDER BY a.created_at DESC LIMIT $${params.length}`, params);
      return rows.map(publicApproval);
    });
  }
  async getApproval(actor, approvalId) {
    this.requireTenantActor(actor);
    if (!UUID_RE.test(approvalId || '')) fail('NOT_FOUND', 'Approval not found.', 404);
    return this.database.transaction(async (tx) => {
      await this.expireSweep(tx, actor.tenantId);
      const { rows } = await tx.query(
        `SELECT a.*, (SELECT count(*) FROM approval_decisions d
                       WHERE d.tenant_id=a.tenant_id AND d.approval_id=a.id AND d.decision='approve')
                      AS approvals_received
         FROM approvals a WHERE a.tenant_id=$1 AND a.id=$2`, [actor.tenantId, approvalId]);
      const row = rows[0];
      if (!row || (!this.canSeeAll(actor) && row.requester_user_id !== actor.userId)) {
        fail('NOT_FOUND', 'Approval not found.', 404);
      }
      const decisions = (await tx.query(
        `SELECT approver_user_id, approver_token_id, decision, channel, reason, created_at
         FROM approval_decisions WHERE tenant_id=$1 AND approval_id=$2 ORDER BY created_at`,
        [actor.tenantId, approvalId])).rows.map((d) => ({
          approver_user_id: d.approver_user_id, approver_token_id: d.approver_token_id,
          decision: d.decision, channel: d.channel, reason: d.reason, created_at: iso(d.created_at) }));
      return { approval: publicApproval(row), decisions };
    });
  }
  async decideApproval(actor, approvalId, { decision, reason, channel = 'api', approverUserId } = {}) {
    this.requireTenantActor(actor);
    if (!UUID_RE.test(approvalId || '')) fail('NOT_FOUND', 'Approval not found.', 404);
    if (!['approve', 'deny'].includes(decision)) fail('INVALID_ARGUMENTS', 'decision must be approve or deny.');
    if (!['web', 'api', 'cli'].includes(channel)) fail('INVALID_ARGUMENTS', 'channel is invalid.');
    const isCli = Boolean(actor.system) && channel === 'cli';
    if (!isCli) {
      if (!(actor.scopes || []).includes('approvals:decide')) {
        fail('FORBIDDEN', 'approvals:decide scope is required to decide approvals.', 403);
      }
      if (actor.role === 'readonly') fail('FORBIDDEN', 'Read-only members cannot decide approvals.', 403);
    }
    const deciderId = isCli ? approverUserId : actor.userId;
    if (!UUID_RE.test(deciderId || '')) fail('INVALID_ARGUMENTS', 'approver user id is required.');
    return this.database.transaction(async (tx) => {
      await this.expireSweep(tx, actor.tenantId);
      const row = (await tx.query(
        'SELECT * FROM approvals WHERE tenant_id=$1 AND id=$2 FOR UPDATE',
        [actor.tenantId, approvalId])).rows[0];
      if (!row) fail('NOT_FOUND', 'Approval not found.', 404);
      if (row.status !== 'pending') {
        fail('APPROVAL_NOT_PENDING', `Approval is ${row.status} and can no longer be decided.`, 409);
      }
      if (Number(row.policy_version) !== await currentPolicyVersion(tx, actor.tenantId)) {
        fail('APPROVAL_POLICY_CHANGED', 'Policy changed since this approval was requested; it can no longer be decided or executed.', 409);
      }
      const member = (await tx.query(
        `SELECT m.role FROM organization_memberships m JOIN users u ON u.id=m.user_id
         JOIN organizations o ON o.id=m.tenant_id
         WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.status='active' AND u.status='active' AND o.status='active'`,
        [actor.tenantId, deciderId])).rows[0];
      if (!member || member.role === 'readonly') fail('FORBIDDEN', 'Approver is not an active non-readonly member.', 403);
      // The requesting credential can never decide its own request: prompt
      // injection holding the agent token/session gains nothing here.
      if (!isCli && actor.tokenId === row.requester_token_id) {
        fail('SELF_APPROVAL_FORBIDDEN', 'The requesting API token cannot decide its own approval.', 403);
      }
      if (!isCli && actor.gatewaySessionId && actor.gatewaySessionId === row.gateway_session_id) {
        fail('SELF_APPROVAL_FORBIDDEN', 'The requesting gateway session cannot decide its own approval.', 403);
      }
      if (Array.isArray(actor.serverRestrictions) && !actor.serverRestrictions.includes(row.server_id)) {
        fail('FORBIDDEN', 'Approver token is restricted from this server.', 403);
      }
      if (['destructive', 'unknown'].includes(row.classification) && deciderId === row.requester_user_id) {
        fail('SELF_APPROVAL_FORBIDDEN', 'Destructive and unknown tools require approvers other than the requester.', 403);
      }
      const prior = await tx.query(
        'SELECT 1 FROM approval_decisions WHERE tenant_id=$1 AND approval_id=$2 AND approver_user_id=$3',
        [actor.tenantId, approvalId, deciderId]);
      if (prior.rows.length) fail('ALREADY_DECIDED', 'This approver has already decided this approval.', 409);
      await tx.query(
        `INSERT INTO approval_decisions
           (tenant_id, approval_id, approver_user_id, approver_token_id, decision, channel, reason)
         VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [actor.tenantId, approvalId, deciderId, isCli ? null : actor.tokenId, decision, channel,
          reason ? String(reason).slice(0, 500) : null]);
      const approvalsReceived = Number((await tx.query(
        `SELECT count(*)::int AS count FROM approval_decisions
         WHERE tenant_id=$1 AND approval_id=$2 AND decision='approve'`,
        [actor.tenantId, approvalId])).rows[0].count);
      let status = 'pending';
      if (decision === 'deny') status = 'denied';
      else if (approvalsReceived >= row.required_approvals) status = 'approved';
      const updated = (await tx.query(
        `UPDATE approvals SET status=$1, decided_at=CASE WHEN $1 IN ('approved','denied') THEN $2 ELSE decided_at END,
           updated_at=$2 WHERE tenant_id=$3 AND id=$4 RETURNING *`,
        [status, this.now(), actor.tenantId, approvalId])).rows[0];
      await this.audit(tx, isCli ? { system: true, userId: deciderId } : actor, actor.tenantId,
        decision === 'deny' ? 'approval.denied' : status === 'approved' ? 'approval.approved' : 'approval.decision_recorded',
        'approval', approvalId,
        { server_id: row.server_id, tool_name: row.tool_name, classification: row.classification,
          channel, approvals_received: approvalsReceived, required_approvals: row.required_approvals,
          status }, decision === 'deny' ? 'denied' : 'ok');
      return { approval: publicApproval({ ...updated, approvals_received: approvalsReceived }) };
    });
  }
  async cancelApproval(actor, approvalId) {
    this.requireTenantActor(actor);
    if (!UUID_RE.test(approvalId || '')) fail('NOT_FOUND', 'Approval not found.', 404);
    return this.database.transaction(async (tx) => {
      await this.expireSweep(tx, actor.tenantId);
      const row = (await tx.query(
        'SELECT * FROM approvals WHERE tenant_id=$1 AND id=$2 FOR UPDATE',
        [actor.tenantId, approvalId])).rows[0];
      if (!row || (!actor.system && row.requester_user_id !== actor.userId && !this.canSeeAll(actor))) {
        fail('NOT_FOUND', 'Approval not found.', 404);
      }
      if (!['pending', 'approved'].includes(row.status)) {
        fail('APPROVAL_NOT_CANCELLABLE', `Approval is ${row.status} and cannot be cancelled.`, 409);
      }
      const updated = (await tx.query(
        `UPDATE approvals SET status='cancelled', cancelled_at=$1, updated_at=$1
         WHERE tenant_id=$2 AND id=$3 RETURNING *`, [this.now(), actor.tenantId, approvalId])).rows[0];
      await this.audit(tx, actor, actor.tenantId, 'approval.cancelled', 'approval', approvalId,
        { server_id: row.server_id, tool_name: row.tool_name, classification: row.classification });
      return { approval: publicApproval(updated) };
    });
  }
  // Atomic one-time consumption: approval transition + execution record +
  // audit commit together, before any upstream call. Exactly one concurrent
  // executor can win the row lock + status transition.
  async consumeApproval(principal, { approvalId, nonce, serverId, serverOrigin, toolName, classification,
    catalogDigest, policyVersion, args } = {}) {
    this.requireTenantActor(principal);
    if (!UUID_RE.test(approvalId || '')) fail('APPROVAL_NOT_FOUND', 'Approval not found.', 404);
    return this.database.transaction(async (tx) => {
      await this.expireSweep(tx, principal.tenantId);
      const row = (await tx.query(
        'SELECT * FROM approvals WHERE tenant_id=$1 AND id=$2 FOR UPDATE',
        [principal.tenantId, approvalId])).rows[0];
      // Cross-boundary guessing gets the same generic answer as absence.
      if (!row || row.requester_user_id !== principal.userId ||
          row.gateway_session_id !== principal.gatewaySessionId ||
          row.server_id !== serverId || row.tool_name !== toolName ||
          (serverOrigin !== undefined && row.server_origin !== serverOrigin)) {
        fail('APPROVAL_NOT_FOUND', 'Approval not found.', 404);
      }
      const nonceOk = typeof nonce === 'string' && nonce.length <= 256 &&
        crypto.timingSafeEqual(Buffer.from(sha256Hex(nonce), 'hex'), Buffer.from(row.nonce_hash, 'hex'));
      if (!nonceOk) fail('APPROVAL_INVALID', 'Approval nonce does not match.', 403);
      if (row.status === 'expired') fail('APPROVAL_EXPIRED', 'Approval has expired; request a new approval.', 409);
      if (row.status !== 'approved') {
        fail('APPROVAL_NOT_APPROVED', `Approval is ${row.status}; it cannot be executed.`, 409);
      }
      if (row.arguments_digest !== argumentsDigest(args)) {
        fail('APPROVAL_ARGUMENTS_MISMATCH', 'Arguments do not match the approved arguments digest.', 409);
      }
      if (row.catalog_digest !== catalogDigest || row.classification !== classification) {
        fail('APPROVAL_CATALOG_CHANGED', 'Tool catalog or classification changed since approval.', 409);
      }
      const current = await currentPolicyVersion(tx, principal.tenantId);
      if (Number(row.policy_version) !== current || Number(policyVersion) !== current) {
        fail('APPROVAL_POLICY_CHANGED', 'Policy changed since approval; request a new approval.', 409);
      }
      const consumed = (await tx.query(
        `UPDATE approvals SET status='consumed', consumed_at=$1, updated_at=$1
         WHERE tenant_id=$2 AND id=$3 AND status='approved' RETURNING *`,
        [this.now(), principal.tenantId, approvalId])).rows[0];
      if (!consumed) fail('APPROVAL_NOT_APPROVED', 'Approval was already consumed.', 409);
      const execution = await this.insertExecution(tx, principal, {
        approvalId, serverId, toolName, classification, catalogDigest,
        policyVersion: current, args, idempotencyKey: `approval:${approvalId}`,
      });
      await this.audit(tx, principal, principal.tenantId, 'approval.consumed', 'approval', approvalId,
        { server_id: serverId, tool_name: toolName, classification, execution_id: execution.id,
          arguments_digest: row.arguments_digest, catalog_digest: catalogDigest, policy_version: current });
      return { approval: publicApproval(consumed), execution };
    });
  }

  // ---- Executions (recorded before upstream; writes are never auto-retried)
  async insertExecution(tx, principal, { approvalId = null, serverId, toolName, classification,
    catalogDigest, policyVersion, args, idempotencyKey }) {
    const id = crypto.randomUUID();
    const { rows } = await tx.query(
      `INSERT INTO executions
         (id, tenant_id, approval_id, requester_user_id, gateway_session_id, server_id, tool_name,
          classification, arguments_digest, catalog_digest, policy_version, idempotency_key, started_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *`,
      [id, principal.tenantId, approvalId, principal.userId, principal.gatewaySessionId || null,
        serverId, toolName, classification, argumentsDigest(args), catalogDigest, policyVersion,
        idempotencyKey, this.now()]);
    await this.audit(tx, principal, principal.tenantId, 'execution.started', 'execution', id,
      { server_id: serverId, tool_name: toolName, classification, approval_id: approvalId,
        arguments_digest: rows[0].arguments_digest, catalog_digest: catalogDigest,
        policy_version: Number(policyVersion) });
    return publicExecution(rows[0]);
  }
  async beginExecution(principal, { serverId, toolName, classification, catalogDigest,
    policyVersion, args, idempotencyKey } = {}) {
    this.requireTenantActor(principal);
    const key = idempotencyKey ? `client:${String(idempotencyKey)}` : `exec:${crypto.randomUUID()}`;
    if (key.length > 200 || /[\u0000-\u001f\u007f]/.test(key)) fail('INVALID_ARGUMENTS', 'idempotency_key is invalid.');
    try {
      return await this.database.transaction(async (tx) => {
        const current = await currentPolicyVersion(tx, principal.tenantId);
        if (Number(policyVersion) !== current) {
          fail('POLICY_CHANGED', 'Policy changed while evaluating this call; retry so it is re-evaluated.', 409);
        }
        return this.insertExecution(tx, principal, { serverId, toolName, classification,
          catalogDigest, policyVersion: current, args, idempotencyKey: key });
      });
    } catch (error) {
      if (error?.code === '23505') {
        fail('IDEMPOTENCY_CONFLICT',
          'This idempotency_key was already used; the call was not executed again and no stored result is replayed.', 409);
      }
      throw error;
    }
  }
  async finishExecution(principal, executionId, { status, errorType, responseBytes, responseDigest } = {}) {
    if (!['succeeded', 'failed', 'execution_unknown'].includes(status)) {
      fail('INVALID_ARGUMENTS', 'execution status is invalid.');
    }
    return this.database.transaction(async (tx) => {
      const row = (await tx.query(
        `UPDATE executions SET status=$1, outcome_error_type=$2, response_bytes=$3,
           response_digest=$4, finished_at=$5
         WHERE tenant_id=$6 AND id=$7 AND status='started' RETURNING *`,
        [status, errorType ? String(errorType).slice(0, 128) : null,
          Number.isFinite(responseBytes) ? Math.max(0, Math.floor(responseBytes)) : null,
          DIGEST_RE.test(responseDigest || '') ? responseDigest : null,
          this.now(), principal.tenantId, executionId])).rows[0];
      if (!row) return null; // already finished; first outcome wins
      if (status === 'execution_unknown' && row.approval_id) {
        await tx.query(
          `UPDATE approvals SET status='execution_unknown', updated_at=$1
           WHERE tenant_id=$2 AND id=$3 AND status='consumed'`,
          [this.now(), principal.tenantId, row.approval_id]);
      }
      await this.audit(tx, principal, principal.tenantId, `execution.${status}`, 'execution', executionId,
        { server_id: row.server_id, tool_name: row.tool_name, classification: row.classification,
          approval_id: row.approval_id, error_type: row.outcome_error_type,
          response_bytes: row.response_bytes },
        status === 'succeeded' ? 'ok' : 'error');
      return publicExecution(row);
    });
  }
  async listExecutions(actor, { limit = 100 } = {}) {
    this.requireTenantActor(actor);
    const bounded = Math.max(1, Math.min(Number(limit) || 100, 500));
    const { rows } = this.canSeeAll(actor)
      ? await this.database.query(
          'SELECT * FROM executions WHERE tenant_id=$1 ORDER BY started_at DESC LIMIT $2',
          [actor.tenantId, bounded])
      : await this.database.query(
          `SELECT * FROM executions WHERE tenant_id=$1 AND requester_user_id=$2
           ORDER BY started_at DESC LIMIT $3`, [actor.tenantId, actor.userId, bounded]);
    return rows.map(publicExecution);
  }

  // ---- Approval web sessions (cookie + CSRF; separate from the agent token)
  async createWebSession(actor) {
    this.requireTenantActor(actor);
    if (!(actor.scopes || []).includes('approvals:decide') || actor.role === 'readonly') {
      fail('FORBIDDEN', 'approvals:decide scope is required for the approval web channel.', 403);
    }
    const session = crypto.randomBytes(32).toString('base64url');
    const csrf = crypto.randomBytes(32).toString('base64url');
    const expiresAt = new Date(this.now().getTime() + this.webSessionTtlMs);
    const id = crypto.randomUUID();
    await this.database.transaction(async (tx) => {
      await tx.query(
        `INSERT INTO approval_web_sessions
           (id, tenant_id, user_id, api_token_id, session_hash, csrf_hash, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [id, actor.tenantId, actor.userId, actor.tokenId, sha256Hex(session), sha256Hex(csrf), expiresAt]);
      await this.audit(tx, actor, actor.tenantId, 'approval_web_session.created', 'approval_web_session', id,
        { expires_at: iso(expiresAt) });
    });
    return { session_id: session, csrf_token: csrf, expires_at: iso(expiresAt) };
  }
  async validateWebSession(plaintext, csrfToken) {
    if (!plaintext || String(plaintext).length > 256) fail('UNAUTHORIZED', 'Approval web session is invalid or expired.', 401);
    const { rows } = await this.database.query(
      `SELECT s.*, m.role, t.scopes, t.server_restrictions, t.revoked_at AS token_revoked_at,
              t.expires_at AS token_expires_at, u.email, u.display_name, o.slug AS organization_slug
       FROM approval_web_sessions s
       JOIN organization_memberships m ON m.tenant_id=s.tenant_id AND m.user_id=s.user_id
       JOIN api_tokens t ON t.tenant_id=s.tenant_id AND t.id=s.api_token_id
       JOIN users u ON u.id=s.user_id
       JOIN organizations o ON o.id=s.tenant_id
       WHERE s.session_hash=$1 AND s.revoked_at IS NULL AND m.status='active'
         AND u.status='active' AND o.status='active'`,
      [sha256Hex(plaintext)]);
    const row = rows[0]; const now = this.now();
    if (!row || new Date(row.expires_at) <= now || row.token_revoked_at ||
        (row.token_expires_at && new Date(row.token_expires_at) <= now) ||
        !(row.scopes || []).includes('approvals:decide') || row.role === 'readonly') {
      fail('UNAUTHORIZED', 'Approval web session is invalid or expired.', 401);
    }
    if (csrfToken !== undefined) {
      const ok = typeof csrfToken === 'string' && csrfToken.length <= 256 &&
        crypto.timingSafeEqual(Buffer.from(sha256Hex(csrfToken), 'hex'), Buffer.from(row.csrf_hash, 'hex'));
      if (!ok) fail('CSRF_FAILED', 'CSRF token is missing or invalid.', 403);
    }
    return { id: `${row.tenant_id}:${row.user_id}`, authenticated: true, authMethod: 'approval_web_session',
      tenantId: row.tenant_id, organizationSlug: row.organization_slug, userId: row.user_id,
      email: row.email, displayName: row.display_name, role: row.role, scopes: row.scopes,
      tokenId: row.api_token_id, serverRestrictions: row.server_restrictions,
      webSessionId: row.id };
  }
  async revokeWebSession(plaintext) {
    const result = await this.database.query(
      'UPDATE approval_web_sessions SET revoked_at=$1 WHERE session_hash=$2 AND revoked_at IS NULL',
      [this.now(), sha256Hex(plaintext || '')]);
    return { revoked: Boolean(result.rowCount) };
  }
}

module.exports = { ApprovalService, ApprovalError, CLASSIFICATIONS,
  catalogDigestForTool, argumentsDigest, summarizeArguments,
  publicClassification, publicApproval, publicExecution };
