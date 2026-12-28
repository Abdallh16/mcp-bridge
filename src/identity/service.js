'use strict';
const crypto = require('node:crypto');
const { bumpPolicyVersion } = require('../foundation/policy-version');

const ROLES = ['owner', 'admin', 'member', 'readonly'];
const SCOPES = ['mcp:read', 'mcp:call', 'mcp:write:request', 'admin:users', 'admin:tokens', 'admin:servers', 'admin:policies', 'approvals:decide'];
const ADMIN_SCOPES = SCOPES.filter((s) => s.startsWith('admin:'));
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SERVER_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const TOKEN_RE = /^mb_([0-9a-f]{32})_([A-Za-z0-9_-]{43})$/;

class IdentityError extends Error {
  constructor(code, message, status = 400) { super(message); this.code = code; this.type = code; this.status = status; }
}
function fail(code, message, status) { throw new IdentityError(code, message, status); }
function sha256Hex(value) { return crypto.createHash('sha256').update(String(value)).digest('hex'); }
function iso(value) { return value ? new Date(value).toISOString() : null; }
function cleanText(value, label, max = 200) {
  const text = String(value ?? '').trim();
  if (!text || text.length > max) fail('INVALID_ARGUMENTS', `${label} is required and must be at most ${max} characters.`);
  return text;
}
function cleanEmail(value) {
  const email = cleanText(value, 'email', 320).toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) fail('INVALID_ARGUMENTS', 'email is invalid.');
  return email;
}
function cleanRole(value) {
  if (!ROLES.includes(value)) fail('INVALID_ARGUMENTS', `role must be one of ${ROLES.join(', ')}.`);
  return value;
}
function cleanScopes(value, fallback = ['mcp:read']) {
  const scopes = value === undefined ? fallback : value;
  if (!Array.isArray(scopes) || scopes.length > SCOPES.length || scopes.some((s) => !SCOPES.includes(s))) {
    fail('INVALID_ARGUMENTS', `scopes must be a subset of ${SCOPES.join(', ')}.`);
  }
  return [...new Set(scopes)];
}
function cleanStringList(value, label, { allowNull = true, pattern = null } = {}) {
  if (value === undefined || value === null) return allowNull ? null : [];
  if (!Array.isArray(value) || value.length > 200 ||
      value.some((v) => typeof v !== 'string' || !v || v.length > 256 || (pattern && !pattern.test(v)))) {
    fail('INVALID_ARGUMENTS', `${label} must be an array of short strings.`);
  }
  return [...new Set(value)];
}
function roleAllowsScopes(role, scopes) {
  if (role === 'readonly') return scopes.every((s) => s === 'mcp:read');
  if (role === 'member') return scopes.every((s) => !ADMIN_SCOPES.includes(s));
  return true;
}
function publicOrganization(row) {
  return row && { id: row.id, slug: row.slug, name: row.name, status: row.status,
    created_at: iso(row.created_at), updated_at: iso(row.updated_at) };
}
function publicUser(row) {
  return row && { id: row.id, email: row.email, legacy_id: row.legacy_id, display_name: row.display_name,
    status: row.status, created_at: iso(row.created_at), updated_at: iso(row.updated_at), disabled_at: iso(row.disabled_at) };
}
function publicMembership(row) {
  return row && { tenant_id: row.tenant_id, user_id: row.user_id, role: row.role, status: row.status,
    invited_by: row.invited_by, created_at: iso(row.created_at), updated_at: iso(row.updated_at), disabled_at: iso(row.disabled_at) };
}
function publicToken(row) {
  // Deliberately no token_hash and no plaintext: list/get responses can never leak a credential.
  return row && { id: row.id, tenant_id: row.tenant_id, user_id: row.user_id, name: row.name,
    token_prefix: row.token_prefix, scopes: row.scopes, server_restrictions: row.server_restrictions,
    force_rotation: Boolean(row.force_rotation), expires_at: iso(row.expires_at), last_used_at: iso(row.last_used_at),
    revoked_at: iso(row.revoked_at), revoked_reason: row.revoked_reason, created_by: row.created_by,
    created_at: iso(row.created_at) };
}
function publicGrant(row) {
  return row && { tenant_id: row.tenant_id, server_id: row.server_id, subject_type: row.subject_type,
    subject_id: row.subject_id, allowed_tools: row.allowed_tools, denied_tools: row.denied_tools,
    write_policy: row.write_policy, unknown_tool_policy: row.unknown_tool_policy || 'require_approval',
    required_approvers: row.required_approvers ?? null,
    policy_version: row.policy_version === undefined ? undefined : Number(row.policy_version),
    status: row.status, created_by: row.created_by,
    created_at: iso(row.created_at), updated_at: iso(row.updated_at) };
}
function publicSession(row) {
  return row && { id: row.id, tenant_id: row.tenant_id, user_id: row.user_id, api_token_id: row.api_token_id,
    auth_method: row.auth_method, protocol_version: row.protocol_version, created_at: iso(row.created_at),
    last_seen_at: iso(row.last_seen_at), idle_expires_at: iso(row.idle_expires_at),
    absolute_expires_at: iso(row.absolute_expires_at), revoked_at: iso(row.revoked_at) };
}

class IdentityService {
  constructor(database, audit, { now = () => new Date() } = {}) {
    if (!database) throw new Error('IdentityService requires a database.');
    this.database = database; this.auditService = audit || null; this.now = now;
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
  assertAdmin(actor, scope) {
    this.requireTenantActor(actor);
    if (actor.system) return;
    if (!['owner', 'admin'].includes(actor.role) || (scope && !(actor.scopes || []).includes(scope))) {
      fail('FORBIDDEN', 'Administrator role and scope are required.', 403);
    }
  }
  assertCanManageRole(actor, targetRole) {
    if (actor.system || actor.role === 'owner') return;
    if (targetRole === 'owner') fail('FORBIDDEN', 'Only an owner can manage an owner.', 403);
  }
  async membershipRow(db, tenantId, userId) {
    const { rows } = await db.query(
      `SELECT m.*, u.email, u.legacy_id, u.display_name, u.status AS user_status, o.status AS organization_status, o.slug AS organization_slug
       FROM organization_memberships m JOIN users u ON u.id=m.user_id JOIN organizations o ON o.id=m.tenant_id
       WHERE m.tenant_id=$1 AND m.user_id=$2`, [tenantId, userId]);
    return rows[0] || null;
  }
  async insertToken(tx, { tenantId, userId, name, scopes, serverRestrictions, expiresAt, createdBy, forceRotation = false, plaintext = null }) {
    const id = crypto.randomUUID();
    const secret = plaintext || `mb_${id.replaceAll('-', '')}_${crypto.randomBytes(32).toString('base64url')}`;
    const prefix = plaintext ? `legacy_${crypto.randomBytes(6).toString('hex')}` : `mb_${id.replaceAll('-', '')}`;
    const { rows } = await tx.query(
      `INSERT INTO api_tokens (id, tenant_id, user_id, name, token_prefix, token_hash, scopes, server_restrictions,
         force_rotation, expires_at, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9,$10,$11) RETURNING *`,
      [id, tenantId, userId, name, prefix, sha256Hex(secret), JSON.stringify(scopes),
        serverRestrictions === null ? null : JSON.stringify(serverRestrictions), forceRotation, expiresAt, createdBy || null]);
    return { record: rows[0], plaintext: secret };
  }
  tokenExpiry({ expiresAt, expiresInDays } = {}, actor) {
    const now = this.now();
    if (expiresAt === null) {
      if (!actor?.system && actor?.role !== 'owner') fail('FORBIDDEN', 'Only an owner can create a non-expiring token.', 403);
      return null;
    }
    let expiry;
    if (expiresAt !== undefined) expiry = new Date(expiresAt);
    else {
      const days = expiresInDays === undefined ? 90 : Number(expiresInDays);
      if (!Number.isFinite(days) || days <= 0 || days > 366) fail('INVALID_ARGUMENTS', 'expiresInDays must be between 1 and 366.');
      expiry = new Date(now.getTime() + days * 86400000);
    }
    if (Number.isNaN(expiry.getTime()) || expiry <= now || expiry.getTime() - now.getTime() > 366 * 86400000) {
      fail('INVALID_ARGUMENTS', 'Token expiry must be in the future and within 366 days.');
    }
    return expiry;
  }
  async revokeSessions(tx, where, params, reason) {
    const result = await tx.query(
      `UPDATE gateway_sessions SET revoked_at=$1, revoked_reason=$2 WHERE revoked_at IS NULL AND ${where}`,
      [this.now(), reason, ...params]);
    return result.rowCount || 0;
  }
  async revokeTokens(tx, where, params, reason) {
    const result = await tx.query(
      `UPDATE api_tokens SET revoked_at=$1, revoked_reason=$2 WHERE revoked_at IS NULL AND ${where}`,
      [this.now(), reason, ...params]);
    return result.rowCount || 0;
  }

  async bootstrap({ slug, name, email, displayName, tokenName = 'bootstrap owner', expiresInDays } = {}) {
    const orgSlug = cleanText(slug, 'slug', 63); if (!SLUG_RE.test(orgSlug)) fail('INVALID_ARGUMENTS', 'slug is invalid.');
    const orgName = cleanText(name, 'name'); const ownerEmail = cleanEmail(email);
    const ownerName = cleanText(displayName || ownerEmail, 'displayName');
    const actor = { system: true };
    return this.database.transaction(async (tx) => {
      await tx.query('SELECT pg_advisory_xact_lock($1)', [918273647]);
      const existing = await tx.query('SELECT count(*)::int AS count FROM organizations');
      if (existing.rows[0].count > 0) fail('BOOTSTRAP_COMPLETE', 'Bootstrap has already been completed.', 409);
      const orgId = crypto.randomUUID(); const userId = crypto.randomUUID();
      const org = (await tx.query('INSERT INTO organizations (id,slug,name) VALUES ($1,$2,$3) RETURNING *',
        [orgId, orgSlug, orgName])).rows[0];
      const user = (await tx.query('INSERT INTO users (id,email,display_name) VALUES ($1,$2,$3) RETURNING *',
        [userId, ownerEmail, ownerName])).rows[0];
      await tx.query(`INSERT INTO organization_memberships (tenant_id,user_id,role) VALUES ($1,$2,'owner')`, [orgId, userId]);
      const token = await this.insertToken(tx, { tenantId: orgId, userId, name: cleanText(tokenName, 'tokenName', 128),
        scopes: [...SCOPES], serverRestrictions: null, expiresAt: this.tokenExpiry({ expiresInDays }, actor), createdBy: userId });
      const grant = (await tx.query(
        `INSERT INTO server_grants (tenant_id,server_id,subject_type,subject_id,write_policy,created_by)
         VALUES ($1,'*','role','owner','require_approval',$2) RETURNING *`, [orgId, userId])).rows[0];
      await this.audit(tx, actor, orgId, 'identity.bootstrapped', 'organization', orgId,
        { owner_user_id: userId, token_id: token.record.id, grant_server_id: '*' });
      return { organization: publicOrganization(org), owner: publicUser(user),
        membership: { tenant_id: orgId, user_id: userId, role: 'owner', status: 'active' },
        token: token.plaintext, token_record: publicToken(token.record), grant: publicGrant(grant) };
    });
  }
  async listOrganizations(actor) {
    if (!actor?.system) this.assertAdmin(actor, 'admin:users');
    const { rows } = actor?.system
      ? await this.database.query('SELECT * FROM organizations ORDER BY created_at')
      : await this.database.query('SELECT * FROM organizations WHERE id=$1', [actor.tenantId]);
    return rows.map(publicOrganization);
  }
  async getOrganizationBySlug(slug) {
    const { rows } = await this.database.query('SELECT * FROM organizations WHERE slug=$1', [String(slug || '')]);
    return publicOrganization(rows[0]);
  }
  async createOrganization(actor, { slug, name, ownerEmail, ownerDisplayName, issueToken = true, expiresInDays } = {}) {
    if (!actor?.system) this.assertAdmin(actor, 'admin:users');
    const orgSlug = cleanText(slug, 'slug', 63); if (!SLUG_RE.test(orgSlug)) fail('INVALID_ARGUMENTS', 'slug is invalid.');
    const orgName = cleanText(name, 'name');
    return this.database.transaction(async (tx) => {
      let owner;
      if (actor.system) {
        const email = cleanEmail(ownerEmail);
        owner = (await tx.query('SELECT * FROM users WHERE email=$1', [email])).rows[0];
        if (!owner) owner = (await tx.query('INSERT INTO users (id,email,display_name) VALUES ($1,$2,$3) RETURNING *',
          [crypto.randomUUID(), email, cleanText(ownerDisplayName || email, 'ownerDisplayName')])).rows[0];
        if (owner.status !== 'active') fail('CONFLICT', 'Owner user is disabled.', 409);
      } else {
        owner = (await tx.query('SELECT * FROM users WHERE id=$1', [actor.userId])).rows[0];
        if (!owner || owner.status !== 'active') fail('FORBIDDEN', 'Actor user is not active.', 403);
      }
      const org = (await tx.query('INSERT INTO organizations (id,slug,name) VALUES ($1,$2,$3) RETURNING *',
        [crypto.randomUUID(), orgSlug, orgName])).rows[0];
      await tx.query(`INSERT INTO organization_memberships (tenant_id,user_id,role,invited_by) VALUES ($1,$2,'owner',$3)`,
        [org.id, owner.id, actor.system ? null : actor.userId]);
      await tx.query(`INSERT INTO server_grants (tenant_id,server_id,subject_type,subject_id,write_policy,created_by)
        VALUES ($1,'*','role','owner','require_approval',$2)`, [org.id, owner.id]);
      let token = null;
      if (issueToken) token = await this.insertToken(tx, { tenantId: org.id, userId: owner.id, name: 'organization owner',
        scopes: [...SCOPES], serverRestrictions: null, expiresAt: this.tokenExpiry({ expiresInDays }, { system: true }), createdBy: owner.id });
      await this.audit(tx, actor, org.id, 'organization.created', 'organization', org.id,
        { owner_user_id: owner.id, token_id: token?.record.id || null });
      return { organization: publicOrganization(org), owner: publicUser(owner),
        ...(token ? { token: token.plaintext, token_record: publicToken(token.record) } : {}) };
    }).catch((error) => { if (error?.code === '23505') fail('CONFLICT', 'Organization slug already exists.', 409); throw error; });
  }

  async createUser(actor, { email, displayName, role = 'member' } = {}) {
    this.assertAdmin(actor, 'admin:users');
    const userEmail = cleanEmail(email); const userRole = cleanRole(role);
    this.assertCanManageRole(actor, userRole);
    return this.database.transaction(async (tx) => {
      const existing = await tx.query('SELECT id FROM users WHERE email=$1', [userEmail]);
      // Generic conflict: do not reveal whether the email belongs to another tenant.
      if (existing.rows.length) fail('CONFLICT', 'User could not be created.', 409);
      const user = (await tx.query('INSERT INTO users (id,email,display_name) VALUES ($1,$2,$3) RETURNING *',
        [crypto.randomUUID(), userEmail, cleanText(displayName || userEmail, 'displayName')])).rows[0];
      const membership = (await tx.query(
        `INSERT INTO organization_memberships (tenant_id,user_id,role,invited_by) VALUES ($1,$2,$3,$4) RETURNING *`,
        [actor.tenantId, user.id, userRole, actor.system ? null : actor.userId])).rows[0];
      await this.audit(tx, actor, actor.tenantId, 'user.created', 'user', user.id, { role: userRole });
      return { user: publicUser(user), membership: publicMembership(membership) };
    });
  }
  // Stage 7 restore path: add an already-existing global user (same
  // deployment, another tenant) as a member of the actor's tenant.
  // Operator-only (system actor via CLI): a tenant admin using the API
  // must not pull arbitrary existing users into their tenant by email.
  async addExistingUserMembership(actor, { email, role = 'member' } = {}) {
    if (!actor?.system || !actor.tenantId) {
      fail('FORBIDDEN', 'Adding an existing user by email is an operator (CLI) action.', 403);
    }
    const userEmail = cleanEmail(email); const userRole = cleanRole(role);
    return this.database.transaction(async (tx) => {
      const user = (await tx.query('SELECT * FROM users WHERE email=$1', [userEmail])).rows[0];
      if (!user) fail('NOT_FOUND', 'User not found.', 404);
      if (user.status !== 'active') fail('CONFLICT', 'User is disabled.', 409);
      const existing = await this.membershipRow(tx, actor.tenantId, user.id);
      if (existing) return { user: publicUser(user), membership: publicMembership(existing), existing: true };
      const membership = (await tx.query(
        `INSERT INTO organization_memberships (tenant_id,user_id,role,invited_by) VALUES ($1,$2,$3,NULL) RETURNING *`,
        [actor.tenantId, user.id, userRole])).rows[0];
      await this.audit(tx, actor, actor.tenantId, 'user.membership_added', 'user', user.id,
        { role: userRole, via: 'import' });
      return { user: publicUser(user), membership: publicMembership(membership), existing: false };
    });
  }
  async listUsers(actor) {
    this.assertAdmin(actor, 'admin:users');
    const { rows } = await this.database.query(
      `SELECT u.*, m.tenant_id, m.role, m.status AS membership_status, m.invited_by, m.disabled_at AS membership_disabled_at
       FROM organization_memberships m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=$1 ORDER BY m.created_at`,
      [actor.tenantId]);
    return rows.map((row) => ({ user: publicUser(row),
      membership: { tenant_id: row.tenant_id, user_id: row.id, role: row.role, status: row.membership_status,
        invited_by: row.invited_by, disabled_at: iso(row.membership_disabled_at) } }));
  }
  async updateMembership(actor, userId, { role, status } = {}) {
    this.assertAdmin(actor, 'admin:users');
    if (!UUID_RE.test(userId || '')) fail('NOT_FOUND', 'User not found.', 404);
    const nextRole = role === undefined ? undefined : cleanRole(role);
    if (status !== undefined && !['active', 'disabled'].includes(status)) fail('INVALID_ARGUMENTS', 'status must be active or disabled.');
    if (nextRole) this.assertCanManageRole(actor, nextRole);
    return this.database.transaction(async (tx) => {
      const current = await this.membershipRow(tx, actor.tenantId, userId);
      if (!current) fail('NOT_FOUND', 'User not found.', 404);
      this.assertCanManageRole(actor, current.role);
      const finalRole = nextRole ?? current.role; const finalStatus = status ?? current.status;
      if (!actor.system && actor.userId === userId && (finalRole !== current.role || finalStatus !== 'active')) {
        fail('FORBIDDEN', 'You cannot demote or disable your own membership.', 403);
      }
      if (current.role === 'owner' && current.status === 'active' && (finalRole !== 'owner' || finalStatus !== 'active')) {
        const owners = await tx.query(
          `SELECT count(*)::int AS count FROM organization_memberships
           WHERE tenant_id=$1 AND role='owner' AND status='active' AND user_id<>$2`, [actor.tenantId, userId]);
        if (owners.rows[0].count < 1) fail('CONFLICT', 'The last active owner cannot be demoted or disabled.', 409);
      }
      const { rows } = await tx.query(
        `UPDATE organization_memberships SET role=$1, status=$2,
           disabled_at=CASE WHEN $2='disabled' THEN COALESCE(disabled_at,$3) ELSE NULL END, updated_at=$3
         WHERE tenant_id=$4 AND user_id=$5 RETURNING *`,
        [finalRole, finalStatus, this.now(), actor.tenantId, userId]);
      let revokedTokens = 0;
      if (finalStatus === 'disabled' && current.status !== 'disabled') {
        revokedTokens = await this.revokeTokens(tx, 'tenant_id=$3 AND user_id=$4', [actor.tenantId, userId], 'membership_disabled');
      } else if (finalRole !== current.role) {
        // Privilege change: old tokens may carry scopes the new role forbids.
        revokedTokens = await this.revokeTokens(tx, 'tenant_id=$3 AND user_id=$4', [actor.tenantId, userId], 'role_changed');
      }
      const revokedSessions = await this.revokeSessions(tx, 'tenant_id=$3 AND user_id=$4',
        [actor.tenantId, userId], finalStatus === 'disabled' ? 'membership_disabled' : 'membership_changed');
      await this.audit(tx, actor, actor.tenantId, 'membership.updated', 'user', userId,
        { from_role: current.role, to_role: finalRole, from_status: current.status, to_status: finalStatus,
          revoked_tokens: revokedTokens, revoked_sessions: revokedSessions });
      return { membership: publicMembership(rows[0]), revoked_tokens: revokedTokens, revoked_sessions: revokedSessions };
    });
  }
  async setUserStatus(actor, userId, status) {
    if (!actor?.system) fail('FORBIDDEN', 'Global user disable is an operator (CLI) action; use membership disable in a tenant.', 403);
    if (!UUID_RE.test(userId || '') || !['active', 'disabled'].includes(status)) fail('INVALID_ARGUMENTS', 'userId and status are invalid.');
    return this.database.transaction(async (tx) => {
      const user = (await tx.query('SELECT * FROM users WHERE id=$1', [userId])).rows[0];
      if (!user) fail('NOT_FOUND', 'User not found.', 404);
      if (status === 'disabled') {
        const soleOwner = await tx.query(
          `SELECT m.tenant_id FROM organization_memberships m WHERE m.user_id=$1 AND m.role='owner' AND m.status='active'
           AND NOT EXISTS (SELECT 1 FROM organization_memberships o WHERE o.tenant_id=m.tenant_id AND o.role='owner'
             AND o.status='active' AND o.user_id<>$1)`, [userId]);
        if (soleOwner.rows.length) fail('CONFLICT', 'User is the last active owner of an organization.', 409);
      }
      const updated = (await tx.query(
        `UPDATE users SET status=$1, disabled_at=CASE WHEN $1='disabled' THEN COALESCE(disabled_at,$2) ELSE NULL END,
           updated_at=$2 WHERE id=$3 RETURNING *`, [status, this.now(), userId])).rows[0];
      let revokedTokens = 0; let revokedSessions = 0;
      if (status === 'disabled') {
        revokedTokens = await this.revokeTokens(tx, 'user_id=$3', [userId], 'user_disabled');
        revokedSessions = await this.revokeSessions(tx, 'user_id=$3', [userId], 'user_disabled');
      }
      await this.audit(tx, actor, null, 'user.status_changed', 'user', userId,
        { status, revoked_tokens: revokedTokens, revoked_sessions: revokedSessions });
      return { user: publicUser(updated), revoked_tokens: revokedTokens, revoked_sessions: revokedSessions };
    });
  }

  async createToken(actor, { userId, name = 'api token', scopes, serverRestrictions, expiresAt, expiresInDays } = {}) {
    this.requireTenantActor(actor);
    const targetId = userId || actor.userId;
    if (!UUID_RE.test(targetId || '')) fail('NOT_FOUND', 'User not found.', 404);
    if (!actor.system && targetId !== actor.userId) this.assertAdmin(actor, 'admin:tokens');
    const tokenScopes = cleanScopes(scopes, ['mcp:read', 'mcp:call']);
    if (!actor.system && tokenScopes.some((s) => !(actor.scopes || []).includes(s))) {
      fail('FORBIDDEN', 'Token scopes cannot exceed your own scopes.', 403);
    }
    const restrictions = cleanStringList(serverRestrictions, 'serverRestrictions', { pattern: SERVER_ID_RE });
    return this.database.transaction(async (tx) => {
      const target = await this.membershipRow(tx, actor.tenantId, targetId);
      if (!target) fail('NOT_FOUND', 'User not found.', 404);
      if (!actor.system && targetId !== actor.userId) this.assertCanManageRole(actor, target.role);
      if (target.status !== 'active' || target.user_status !== 'active' || target.organization_status !== 'active') {
        fail('CONFLICT', 'User membership is not active.', 409);
      }
      if (!roleAllowsScopes(target.role, tokenScopes)) fail('FORBIDDEN', 'Token scopes exceed the target role.', 403);
      const token = await this.insertToken(tx, { tenantId: actor.tenantId, userId: targetId,
        name: cleanText(name, 'name', 128), scopes: tokenScopes, serverRestrictions: restrictions,
        expiresAt: this.tokenExpiry({ expiresAt, expiresInDays }, actor), createdBy: actor.system ? null : actor.userId });
      await this.audit(tx, actor, actor.tenantId, 'api_token.created', 'api_token', token.record.id,
        { user_id: targetId, scopes: tokenScopes, server_restrictions: restrictions, expires_at: iso(token.record.expires_at) });
      return { token: token.plaintext, token_record: publicToken(token.record) };
    });
  }
  async listTokens(actor, { userId } = {}) {
    this.requireTenantActor(actor);
    let targetId = userId || null;
    if (!actor.system && (!targetId || targetId !== actor.userId)) {
      // Admins may list the tenant; everyone else only their own tokens.
      if (['owner', 'admin'].includes(actor.role) && (actor.scopes || []).includes('admin:tokens')) targetId = userId || null;
      else if (!targetId) targetId = actor.userId;
      else fail('FORBIDDEN', 'You can only list your own tokens.', 403);
    }
    const { rows } = targetId
      ? await this.database.query('SELECT * FROM api_tokens WHERE tenant_id=$1 AND user_id=$2 ORDER BY created_at DESC', [actor.tenantId, targetId])
      : await this.database.query('SELECT * FROM api_tokens WHERE tenant_id=$1 ORDER BY created_at DESC', [actor.tenantId]);
    return rows.map(publicToken);
  }
  async tokenRow(db, tenantId, tokenId) {
    if (!UUID_RE.test(tokenId || '')) return null;
    const { rows } = await db.query(
      `SELECT t.*, m.role AS owner_role FROM api_tokens t
       JOIN organization_memberships m ON m.tenant_id=t.tenant_id AND m.user_id=t.user_id
       WHERE t.tenant_id=$1 AND t.id=$2`, [tenantId, tokenId]);
    return rows[0] || null;
  }
  assertCanManageToken(actor, token) {
    if (actor.system || token.user_id === actor.userId) return;
    this.assertAdmin(actor, 'admin:tokens');
    this.assertCanManageRole(actor, token.owner_role);
  }
  async revokeToken(actor, tokenId, reason = 'revoked') {
    this.requireTenantActor(actor);
    return this.database.transaction(async (tx) => {
      const token = await this.tokenRow(tx, actor.tenantId, tokenId);
      if (!token) fail('NOT_FOUND', 'Token not found.', 404);
      this.assertCanManageToken(actor, token);
      const revokedTokens = token.revoked_at ? 0
        : await this.revokeTokens(tx, 'tenant_id=$3 AND id=$4', [actor.tenantId, tokenId], cleanText(reason, 'reason', 128));
      const revokedSessions = await this.revokeSessions(tx, 'tenant_id=$3 AND api_token_id=$4',
        [actor.tenantId, tokenId], 'token_revoked');
      await this.audit(tx, actor, actor.tenantId, 'api_token.revoked', 'api_token', tokenId,
        { user_id: token.user_id, revoked_sessions: revokedSessions });
      const updated = await this.tokenRow(tx, actor.tenantId, tokenId);
      return { token_record: publicToken(updated), revoked: revokedTokens > 0, revoked_sessions: revokedSessions };
    });
  }
  async rotateToken(actor, tokenId, { overlapSeconds = 86400, expiresAt, expiresInDays, name } = {}) {
    this.requireTenantActor(actor);
    const overlap = Number(overlapSeconds);
    if (!Number.isFinite(overlap) || overlap < 0 || overlap > 7 * 86400) fail('INVALID_ARGUMENTS', 'overlapSeconds must be between 0 and 604800.');
    return this.database.transaction(async (tx) => {
      const old = await this.tokenRow(tx, actor.tenantId, tokenId);
      if (!old) fail('NOT_FOUND', 'Token not found.', 404);
      this.assertCanManageToken(actor, old);
      const now = this.now();
      if (old.revoked_at || (old.expires_at && new Date(old.expires_at) <= now)) fail('CONFLICT', 'Token is revoked or expired.', 409);
      const membership = await this.membershipRow(tx, actor.tenantId, old.user_id);
      if (!membership || membership.status !== 'active' || membership.user_status !== 'active') fail('CONFLICT', 'User membership is not active.', 409);
      let expiry;
      if (expiresAt !== undefined || expiresInDays !== undefined) expiry = this.tokenExpiry({ expiresAt, expiresInDays }, actor);
      else if (old.expires_at && new Date(old.expires_at).getTime() > now.getTime() + overlap * 1000) expiry = new Date(old.expires_at);
      else expiry = this.tokenExpiry({ expiresInDays: 90 }, { system: true });
      const token = await this.insertToken(tx, { tenantId: actor.tenantId, userId: old.user_id,
        name: cleanText(name || old.name, 'name', 128), scopes: old.scopes, serverRestrictions: old.server_restrictions,
        expiresAt: expiry, createdBy: actor.system ? null : actor.userId });
      let oldExpiresAt = old.expires_at; let revokedSessions = 0;
      if (overlap === 0) {
        await this.revokeTokens(tx, 'tenant_id=$3 AND id=$4', [actor.tenantId, tokenId], 'rotated');
        revokedSessions = await this.revokeSessions(tx, 'tenant_id=$3 AND api_token_id=$4', [actor.tenantId, tokenId], 'token_rotated');
        oldExpiresAt = now;
      } else {
        oldExpiresAt = new Date(Math.min(new Date(old.expires_at || now.getTime() + overlap * 1000).getTime(), now.getTime() + overlap * 1000));
        await tx.query('UPDATE api_tokens SET expires_at=$1 WHERE tenant_id=$2 AND id=$3', [oldExpiresAt, actor.tenantId, tokenId]);
      }
      await this.audit(tx, actor, actor.tenantId, 'api_token.rotated', 'api_token', token.record.id,
        { previous_token_id: tokenId, user_id: old.user_id, overlap_seconds: overlap, revoked_sessions: revokedSessions });
      return { token: token.plaintext, token_record: publicToken(token.record),
        previous_token_id: tokenId, previous_expires_at: iso(oldExpiresAt), revoked_sessions: revokedSessions };
    });
  }

  async authenticate(plaintext) {
    const presented = String(plaintext || '');
    const presentedHash = sha256Hex(presented);
    let row = null;
    const match = TOKEN_RE.exec(presented);
    if (match) {
      const { rows } = await this.database.query(
        `SELECT t.*, m.role, m.status AS membership_status, u.status AS user_status, u.email, u.display_name,
                o.status AS organization_status, o.slug AS organization_slug
         FROM api_tokens t JOIN organization_memberships m ON m.tenant_id=t.tenant_id AND m.user_id=t.user_id
         JOIN users u ON u.id=t.user_id JOIN organizations o ON o.id=t.tenant_id
         WHERE t.token_prefix=$1`, [`mb_${match[1]}`]);
      row = rows[0] || null;
    } else if (presented.length >= 24 && presented.length <= 4096) {
      // Imported legacy tokens do not embed an id; look them up by hash only.
      const { rows } = await this.database.query(
        `SELECT t.*, m.role, m.status AS membership_status, u.status AS user_status, u.email, u.display_name,
                o.status AS organization_status, o.slug AS organization_slug
         FROM api_tokens t JOIN organization_memberships m ON m.tenant_id=t.tenant_id AND m.user_id=t.user_id
         JOIN users u ON u.id=t.user_id JOIN organizations o ON o.id=t.tenant_id
         WHERE t.token_hash=$1`, [presentedHash]);
      row = rows[0] || null;
    }
    const expectedHash = row?.token_hash || '0'.repeat(64);
    const hashMatches = crypto.timingSafeEqual(Buffer.from(presentedHash, 'hex'), Buffer.from(expectedHash, 'hex'));
    const now = this.now();
    let reason = null;
    if (!row || !hashMatches) reason = 'invalid_token';
    else if (row.revoked_at) reason = 'revoked';
    else if (row.expires_at && new Date(row.expires_at) <= now) reason = 'expired';
    else if (row.organization_status !== 'active') reason = 'organization_disabled';
    else if (row.user_status !== 'active') reason = 'user_disabled';
    else if (row.membership_status !== 'active') reason = 'membership_disabled';
    if (reason) {
      try {
        await this.audit(null, row ? { userId: row.user_id, tokenId: row.id, role: row.role } : null,
          row?.tenant_id || null, 'auth.failed', 'api_token', row?.id || null, { reason }, 'denied');
      } catch { /* denial stands even if audit storage is unavailable */ }
      fail('UNAUTHORIZED', 'A valid Bearer token is required.', 401);
    }
    const grants = (await this.database.query(
      `SELECT * FROM server_grants WHERE tenant_id=$1 AND status='active'
       AND ((subject_type='user' AND subject_id=$2) OR (subject_type='role' AND subject_id=$3))`,
      [row.tenant_id, row.user_id, row.role])).rows.map(publicGrant);
    // Throttled last-used + success audit (at most once a minute per token).
    if (!row.last_used_at || now.getTime() - new Date(row.last_used_at).getTime() > 60000) {
      await this.database.transaction(async (tx) => {
        await tx.query('UPDATE api_tokens SET last_used_at=$1 WHERE tenant_id=$2 AND id=$3 AND revoked_at IS NULL',
          [now, row.tenant_id, row.id]);
        await this.audit(tx, { userId: row.user_id, tokenId: row.id, role: row.role }, row.tenant_id,
          'auth.succeeded', 'api_token', row.id, { force_rotation: Boolean(row.force_rotation) });
      });
    }
    const scopes = row.scopes || [];
    return {
      id: `${row.tenant_id}:${row.user_id}`, authenticated: true, authMethod: 'api_token',
      tenantId: row.tenant_id, organizationSlug: row.organization_slug, userId: row.user_id,
      email: row.email, displayName: row.display_name, role: row.role, scopes,
      tokenId: row.id, tokenPrefix: row.token_prefix, serverRestrictions: row.server_restrictions,
      mustRotate: Boolean(row.force_rotation), grants,
      policy: { readOnly: row.role === 'readonly', writePolicy: row.role === 'readonly' ? 'deny' : 'require_approval',
        allowServers: undefined, denyServers: [], allowTools: undefined, denyTools: [],
        allowDynamicServers: ['owner', 'admin'].includes(row.role) && scopes.includes('admin:servers'), writePolicyExplicit: true },
    };
  }

  // Build a principal for an already-authenticated tenant user (gateway
  // OAuth / external OIDC). Membership, user and organization status are
  // re-checked on every call so disabling any of them revokes access
  // immediately, and scopes are capped by role exactly like API tokens.
  async principalForUser(tenantId, userId, { scopes = [], tokenId = null, tokenPrefix = null,
    serverRestrictions = null, authMethod = 'oauth' } = {}) {
    const row = await this.membershipRow(this.database, tenantId, userId);
    if (!row || row.status !== 'active' || row.user_status !== 'active' ||
        row.organization_status !== 'active') {
      fail('UNAUTHORIZED', 'A valid Bearer <redacted> is required.', 401);
    }
    const capped = [...new Set(scopes)].filter((scope) => SCOPES.includes(scope) &&
      roleAllowsScopes(row.role, [scope]));
    const grants = (await this.database.query(
      `SELECT * FROM server_grants WHERE tenant_id=$1 AND status='active'
       AND ((subject_type='user' AND subject_id=$2) OR (subject_type='role' AND subject_id=$3))`,
      [tenantId, userId, row.role])).rows.map(publicGrant);
    return {
      id: `${tenantId}:${userId}`, authenticated: true, authMethod,
      tenantId, organizationSlug: row.organization_slug, userId,
      email: row.email, displayName: row.display_name, role: row.role, scopes: capped,
      tokenId, tokenPrefix, serverRestrictions, mustRotate: false, grants,
      policy: { readOnly: row.role === 'readonly', writePolicy: row.role === 'readonly' ? 'deny' : 'require_approval',
        allowServers: undefined, denyServers: [], allowTools: undefined, denyTools: [],
        allowDynamicServers: ['owner', 'admin'].includes(row.role) && capped.includes('admin:servers'),
        writePolicyExplicit: true },
    };
  }
  async createGatewaySession(principal, { protocolVersion, ttlMs = 30 * 60000 } = {}) {
    const now = this.now();
    const idleTtl = Math.max(60000, Math.min(Number(ttlMs) || 30 * 60000, 24 * 3600000));
    const absolute = new Date(now.getTime() + Math.max(idleTtl, Math.min(24 * 3600000, idleTtl * 8)));
    const idle = new Date(Math.min(now.getTime() + idleTtl, absolute.getTime()));
    const plaintext = crypto.randomBytes(32).toString('base64url');
    const id = crypto.randomUUID();
    const { rows } = await this.database.query(
      `INSERT INTO gateway_sessions (id,tenant_id,user_id,api_token_id,session_hash,auth_method,protocol_version,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8,$9,$10) RETURNING *`,
      [id, principal.tenantId, principal.userId, principal.tokenId, sha256Hex(plaintext),
        ['oauth','external_oidc'].includes(principal.authMethod) ? principal.authMethod : 'api_token',
        protocolVersion || null, now, idle, absolute]);
    return { session_id: plaintext, session: publicSession(rows[0]) };
  }
  async validateGatewaySession(principal, plaintext, { ttlMs = 30 * 60000 } = {}) {
    if (!plaintext || String(plaintext).length > 256) fail('UNKNOWN_SESSION', 'Unknown or expired MCP session.', 404);
    const { rows } = await this.database.query(
      `SELECT * FROM gateway_sessions WHERE session_hash=$1 AND tenant_id=$2 AND user_id=$3 AND api_token_id=$4`,
      [sha256Hex(plaintext), principal.tenantId, principal.userId, principal.tokenId]);
    const row = rows[0]; const now = this.now();
    if (!row || row.revoked_at || new Date(row.idle_expires_at) <= now || new Date(row.absolute_expires_at) <= now) {
      fail('UNKNOWN_SESSION', 'Unknown or expired MCP session.', 404);
    }
    if (now.getTime() - new Date(row.last_seen_at).getTime() > 30000) {
      const idle = new Date(Math.min(now.getTime() + Math.max(60000, Math.min(Number(ttlMs) || 30 * 60000, 24 * 3600000)),
        new Date(row.absolute_expires_at).getTime()));
      await this.database.query(
        'UPDATE gateway_sessions SET last_seen_at=$1, idle_expires_at=$2 WHERE tenant_id=$3 AND id=$4 AND revoked_at IS NULL',
        [now, idle, row.tenant_id, row.id]);
      row.last_seen_at = now; row.idle_expires_at = idle;
    }
    return publicSession(row);
  }
  async revokeGatewaySession(principal, plaintext, reason = 'client_terminated') {
    const result = await this.database.query(
      `UPDATE gateway_sessions SET revoked_at=$1, revoked_reason=$2
       WHERE session_hash=$3 AND tenant_id=$4 AND user_id=$5 AND api_token_id=$6 AND revoked_at IS NULL`,
      [this.now(), reason, sha256Hex(plaintext || ''), principal.tenantId, principal.userId, principal.tokenId]);
    if (!result.rowCount) fail('UNKNOWN_SESSION', 'Unknown or expired MCP session.', 404);
    return { revoked: true };
  }

  async listGrants(actor) {
    this.assertAdmin(actor, 'admin:servers');
    const { rows } = await this.database.query(
      'SELECT * FROM server_grants WHERE tenant_id=$1 ORDER BY server_id, subject_type, subject_id', [actor.tenantId]);
    return rows.map(publicGrant);
  }
  async setGrant(actor, { serverId, subjectType, subjectId, allowedTools, deniedTools = [], writePolicy = 'require_approval', unknownToolPolicy = 'require_approval', requiredApprovers, status = 'active' } = {}) {
    this.assertAdmin(actor, 'admin:servers');
    if (serverId !== '*' && !SERVER_ID_RE.test(serverId || '')) fail('INVALID_ARGUMENTS', 'serverId is invalid.');
    if (!['user', 'role'].includes(subjectType)) fail('INVALID_ARGUMENTS', 'subjectType must be user or role.');
    if (subjectType === 'role') cleanRole(subjectId);
    if (subjectType === 'user' && !UUID_RE.test(subjectId || '')) fail('INVALID_ARGUMENTS', 'subjectId must be a user id.');
    if (writePolicy === 'confirm') writePolicy = 'require_approval'; // legacy alias, never self-approval
    if (!['allow', 'require_approval', 'deny'].includes(writePolicy)) fail('INVALID_ARGUMENTS', 'writePolicy is invalid.');
    if (!['require_approval', 'deny'].includes(unknownToolPolicy)) fail('INVALID_ARGUMENTS', 'unknownToolPolicy is invalid.');
    const approvers = requiredApprovers === undefined || requiredApprovers === null ? null : Number(requiredApprovers);
    if (approvers !== null && ![1, 2].includes(approvers)) fail('INVALID_ARGUMENTS', 'requiredApprovers must be 1 or 2.');
    if (!['active', 'disabled'].includes(status)) fail('INVALID_ARGUMENTS', 'status is invalid.');
    const allowed = cleanStringList(allowedTools, 'allowedTools');
    const denied = cleanStringList(deniedTools, 'deniedTools', { allowNull: false });
    return this.database.transaction(async (tx) => {
      if (subjectType === 'user' && !(await this.membershipRow(tx, actor.tenantId, subjectId))) {
        fail('NOT_FOUND', 'User not found.', 404);
      }
      const { rows } = await tx.query(
        `INSERT INTO server_grants (tenant_id,server_id,subject_type,subject_id,allowed_tools,denied_tools,write_policy,unknown_tool_policy,required_approvers,status,created_by)
         VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9,$10,$11)
         ON CONFLICT (tenant_id,server_id,subject_type,subject_id) DO UPDATE SET
           allowed_tools=EXCLUDED.allowed_tools, denied_tools=EXCLUDED.denied_tools,
           write_policy=EXCLUDED.write_policy, unknown_tool_policy=EXCLUDED.unknown_tool_policy,
           required_approvers=EXCLUDED.required_approvers,
           policy_version=server_grants.policy_version + 1,
           status=EXCLUDED.status, updated_at=now()
         RETURNING *`,
        [actor.tenantId, serverId, subjectType, subjectId, allowed === null ? null : JSON.stringify(allowed),
          JSON.stringify(denied), writePolicy, unknownToolPolicy, approvers, status, actor.system ? null : actor.userId]);
      const version = await bumpPolicyVersion(tx, actor.tenantId);
      await this.audit(tx, actor, actor.tenantId, 'server_grant.updated', 'server_grant', `${serverId}:${subjectType}:${subjectId}`,
        { allowed_tools: allowed, denied_tools: denied, write_policy: writePolicy,
          unknown_tool_policy: unknownToolPolicy, required_approvers: approvers, status, policy_version: version });
      return { grant: publicGrant(rows[0]), policy_version: version };
    });
  }
  async deleteGrant(actor, { serverId, subjectType, subjectId } = {}) {
    this.assertAdmin(actor, 'admin:servers');
    return this.database.transaction(async (tx) => {
      const result = await tx.query(
        'DELETE FROM server_grants WHERE tenant_id=$1 AND server_id=$2 AND subject_type=$3 AND subject_id=$4',
        [actor.tenantId, serverId, subjectType, subjectId]);
      if (!result.rowCount) fail('NOT_FOUND', 'Grant not found.', 404);
      const version = await bumpPolicyVersion(tx, actor.tenantId);
      await this.audit(tx, actor, actor.tenantId, 'server_grant.deleted', 'server_grant', `${serverId}:${subjectType}:${subjectId}`, { policy_version: version });
      return { deleted: true, policy_version: version };
    });
  }

  async importLegacyUsers(actor, { slug, name, users, ownerId, expiresInDays = 30 } = {}) {
    if (!actor?.system) fail('FORBIDDEN', 'Legacy import is an operator (CLI) action.', 403);
    const orgSlug = cleanText(slug, 'slug', 63); if (!SLUG_RE.test(orgSlug)) fail('INVALID_ARGUMENTS', 'slug is invalid.');
    if (!Array.isArray(users) || !users.length || users.length > 1000) fail('INVALID_ARGUMENTS', 'users must be a non-empty array.');
    const seen = new Set();
    for (const user of users) {
      if (!user || !/^[A-Za-z0-9._-]{1,64}$/.test(user.id || '') || seen.has(user.id) ||
          typeof user.token !== 'string' || user.token.length < 24 || user.token.length > 4096) {
        fail('INVALID_ARGUMENTS', 'Each legacy user needs a unique id and a token of 24-4096 characters.');
      }
      seen.add(user.id);
    }
    if (ownerId && !seen.has(ownerId)) fail('INVALID_ARGUMENTS', 'ownerId must match an imported user.');
    const warnings = [];
    return this.database.transaction(async (tx) => {
      const org = (await tx.query('INSERT INTO organizations (id,slug,name) VALUES ($1,$2,$3) RETURNING *',
        [crypto.randomUUID(), orgSlug, cleanText(name || orgSlug, 'name')])).rows[0];
      const imported = [];
      for (const legacy of users) {
        const policy = legacy.policy || legacy;
        const readOnly = Boolean(policy.readOnly ?? policy.read_only);
        const role = legacy.id === ownerId ? 'owner' : readOnly ? 'readonly' : 'member';
        const user = (await tx.query('INSERT INTO users (id,legacy_id,display_name) VALUES ($1,$2,$3) RETURNING *',
          [crypto.randomUUID(), legacy.id, legacy.id])).rows[0];
        await tx.query('INSERT INTO organization_memberships (tenant_id,user_id,role) VALUES ($1,$2,$3)',
          [org.id, user.id, role]);
        const allowServers = Array.isArray(policy.allowServers ?? policy.allow_servers)
          ? cleanStringList(policy.allowServers ?? policy.allow_servers, 'allowServers', { pattern: SERVER_ID_RE }) : null;
        const scopes = role === 'owner' ? [...SCOPES]
          : readOnly ? ['mcp:read'] : ['mcp:read', 'mcp:call', 'mcp:write:request'];
        const token = await this.insertToken(tx, { tenantId: org.id, userId: user.id, name: `legacy import ${legacy.id}`,
          scopes, serverRestrictions: allowServers, expiresAt: this.tokenExpiry({ expiresInDays }, actor),
          createdBy: null, forceRotation: true, plaintext: legacy.token });
        const allowedTools = Array.isArray(policy.allowTools ?? policy.allow_tools)
          ? cleanStringList(policy.allowTools ?? policy.allow_tools, 'allowTools') : null;
        const deniedTools = Array.isArray(policy.denyTools ?? policy.deny_tools)
          ? cleanStringList(policy.denyTools ?? policy.deny_tools, 'denyTools', { allowNull: false }) : [];
        const rawWritePolicy = policy.writePolicy ?? policy.write_policy;
        const writePolicy = rawWritePolicy === 'confirm' ? 'require_approval'
          : ['allow', 'require_approval', 'deny'].includes(rawWritePolicy) ? rawWritePolicy : 'require_approval';
        if (rawWritePolicy === 'allow') {
          warnings.push(`legacy user ${legacy.id}: writePolicy allow imported; it now allows only operator-classified write tools, unknown/destructive still require approval`);
        }
        for (const serverId of allowServers || ['*']) {
          await tx.query(`INSERT INTO server_grants (tenant_id,server_id,subject_type,subject_id,allowed_tools,denied_tools,write_policy)
            VALUES ($1,$2,'user',$3,$4::jsonb,$5::jsonb,$6)`,
          [org.id, serverId, user.id, allowedTools === null ? null : JSON.stringify(allowedTools),
            JSON.stringify(deniedTools), readOnly ? 'deny' : writePolicy]);
        }
        if (Array.isArray(policy.denyServers ?? policy.deny_servers) && (policy.denyServers ?? policy.deny_servers).length) {
          warnings.push(`legacy user ${legacy.id}: denyServers was not imported; review server grants before enabling writes`);
        }
        imported.push({ legacy_id: legacy.id, user_id: user.id, role, token_id: token.record.id, force_rotation: true });
      }
      await this.audit(tx, actor, org.id, 'identity.legacy_imported', 'organization', org.id,
        { imported_users: imported.length, owner_legacy_id: ownerId || null, warnings: warnings.length });
      return { organization: publicOrganization(org), imported, warnings };
    }).catch((error) => {
      if (error?.code === '23505') fail('CONFLICT', 'Organization slug or legacy user already exists.', 409);
      throw error;
    });
  }
}

module.exports = { IdentityService, IdentityError, ROLES, SCOPES, publicToken, publicGrant, roleAllowsScopes };
