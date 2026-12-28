'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const { PGlite } = require('@electric-sql/pglite');
const { migrate } = require('../src/foundation/migrations');
const { AuditService } = require('../src/foundation/repositories');
const { IdentityService } = require('../src/identity/service');
const { ApprovalService } = require('../src/approvals/service');
const { createGateway, configFromEnv } = require('../src/server');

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
  async close() { await this.db.close(); }
}
async function setup() {
  const database = new PGliteDatabase(await PGlite.create());
  const applied = await migrate(database);
  assert.deepEqual(applied.newlyApplied, [1, 2, 3, 4, 5, 6]);
  assert.deepEqual((await migrate(database)).newlyApplied, []);
  const audit = new AuditService(database, { signingKey: crypto.randomBytes(32) });
  return { database, audit, identity: new IdentityService(database, audit),
    approvals: new ApprovalService(database, audit) };
}
const rejectsCode = (promise, code) => assert.rejects(promise, (e) => e.code === code);

test('identity lifecycle: roles, tokens, revocation, rotation, cross-tenant and audit', async () => {
  const { database, audit, identity } = await setup();
  try {
    const boot = await identity.bootstrap({ slug: 'acme', name: 'Acme', email: 'owner@acme.test', displayName: 'Owner' });
    assert.match(boot.token, /^mb_[0-9a-f]{32}_[A-Za-z0-9_-]{43}$/);
    assert.equal(boot.token_record.token_hash, undefined);
    await rejectsCode(identity.bootstrap({ slug: 'again', name: 'Again', email: 'x@acme.test' }), 'BOOTSTRAP_COMPLETE');
    const owner = await identity.authenticate(boot.token);
    assert.equal(owner.role, 'owner');
    assert.ok(owner.scopes.includes('admin:users'));
    assert.equal(owner.grants[0].server_id, '*');
    const tamperedToken = boot.token.slice(0, -1) + (boot.token.endsWith('A') ? 'B' : 'A');
    assert.notEqual(tamperedToken, boot.token);
    await rejectsCode(identity.authenticate(tamperedToken), 'UNAUTHORIZED');
    await rejectsCode(identity.authenticate('mb_' + '0'.repeat(32) + '_' + 'A'.repeat(43)), 'UNAUTHORIZED');

    // Second tenant for cross-tenant guessing.
    const other = await identity.createOrganization({ system: true },
      { slug: 'other', name: 'Other', ownerEmail: 'owner@other.test' });
    const otherOwner = await identity.authenticate(other.token);
    assert.notEqual(otherOwner.tenantId, owner.tenantId);
    await rejectsCode(identity.revokeToken(owner, other.token_record.id), 'NOT_FOUND');
    await rejectsCode(identity.updateMembership(owner, otherOwner.userId, { status: 'disabled' }), 'NOT_FOUND');
    await rejectsCode(identity.setGrant(owner, { serverId: 'docs', subjectType: 'user', subjectId: otherOwner.userId }), 'NOT_FOUND');
    assert.equal((await identity.listUsers(owner)).length, 1);
    assert.equal((await identity.listTokens(owner)).every((t) => t.tenant_id === owner.tenantId), true);
    // Composite FK makes a cross-tenant token row structurally impossible.
    await assert.rejects(() => database.query(
      `INSERT INTO api_tokens (id,tenant_id,user_id,name,token_prefix,token_hash,scopes)
       VALUES ($1,$2,$3,'x','mb_cross',$4,'[]'::jsonb)`,
      [crypto.randomUUID(), owner.tenantId, otherOwner.userId, 'a'.repeat(64)]));

    // Role escalation matrix.
    const adminUser = await identity.createUser(owner, { email: 'admin@acme.test', role: 'admin' });
    const adminToken = await identity.createToken(owner, { userId: adminUser.user.id, name: 'admin',
      scopes: ['mcp:read', 'mcp:call', 'mcp:write:request', 'admin:users', 'admin:tokens', 'admin:servers'] });
    const admin = await identity.authenticate(adminToken.token);
    await rejectsCode(identity.createUser(admin, { email: 'evil@acme.test', role: 'owner' }), 'FORBIDDEN');
    await rejectsCode(identity.updateMembership(admin, owner.userId, { role: 'member' }), 'FORBIDDEN');
    await rejectsCode(identity.updateMembership(admin, admin.userId, { role: 'owner' }), 'FORBIDDEN');
    await rejectsCode(identity.createToken(admin, { userId: owner.userId, scopes: ['mcp:read'] }), 'FORBIDDEN');
    await rejectsCode(identity.updateMembership(owner, owner.userId, { status: 'disabled' }), 'FORBIDDEN');
    const demotedUser = await identity.createUser(owner, { email: 'demoted@acme.test', role: 'admin' });
    const demotedToken = await identity.createToken(owner, { userId: demotedUser.user.id, scopes: ['mcp:read', 'admin:users'] });
    await identity.updateMembership(owner, demotedUser.user.id, { role: 'readonly' });
    await rejectsCode(identity.authenticate(demotedToken.token), 'UNAUTHORIZED');
    const memberUser = await identity.createUser(admin, { email: 'member@acme.test', role: 'member' });
    await rejectsCode(identity.createToken(owner, { userId: memberUser.user.id, scopes: ['admin:users'] }), 'FORBIDDEN');
    const readonlyUser = await identity.createUser(owner, { email: 'ro@acme.test', role: 'readonly' });
    await rejectsCode(identity.createToken(owner, { userId: readonlyUser.user.id, scopes: ['mcp:call'] }), 'FORBIDDEN');
    const memberToken = await identity.createToken(owner, { userId: memberUser.user.id, name: 'member',
      scopes: ['mcp:read', 'mcp:call', 'mcp:write:request'], serverRestrictions: ['docs'] });
    const member = await identity.authenticate(memberToken.token);
    assert.deepEqual(member.serverRestrictions, ['docs']);
    await rejectsCode(identity.createToken(member, { scopes: ['admin:tokens'] }), 'FORBIDDEN');
    await rejectsCode(identity.listUsers(member), 'FORBIDDEN');
    assert.equal((await identity.listTokens(member)).length, 1);

    // Expiry, revocation immediacy and session invalidation.
    const expiring = await identity.createToken(member, { name: 'expiring', scopes: ['mcp:read'], expiresInDays: 1 });
    await database.query('UPDATE api_tokens SET expires_at=now()-interval \'1 minute\' WHERE id=$1', [expiring.token_record.id]);
    await rejectsCode(identity.authenticate(expiring.token), 'UNAUTHORIZED');
    const session = await identity.createGatewaySession(member, { protocolVersion: '2025-06-18' });
    assert.equal((await identity.validateGatewaySession(member, session.session_id)).api_token_id, member.tokenId);
    await rejectsCode(identity.validateGatewaySession(owner, session.session_id), 'UNKNOWN_SESSION');
    const revoked = await identity.revokeToken(owner, memberToken.token_record.id);
    assert.equal(revoked.revoked_sessions, 1);
    await rejectsCode(identity.authenticate(memberToken.token), 'UNAUTHORIZED');
    await rejectsCode(identity.validateGatewaySession(member, session.session_id), 'UNKNOWN_SESSION');

    // Rotation overlap: both work, then the old one dies at its shortened expiry.
    const fresh = await identity.createToken(owner, { userId: memberUser.user.id, name: 'fresh',
      scopes: ['mcp:read', 'mcp:call'] });
    const rotated = await identity.rotateToken(owner, fresh.token_record.id, { overlapSeconds: 3600 });
    assert.notEqual(rotated.token, fresh.token);
    assert.equal((await identity.authenticate(fresh.token)).tokenId, fresh.token_record.id);
    assert.equal((await identity.authenticate(rotated.token)).tokenId, rotated.token_record.id);
    await database.query('UPDATE api_tokens SET expires_at=now()-interval \'1 second\' WHERE id=$1', [fresh.token_record.id]);
    await rejectsCode(identity.authenticate(fresh.token), 'UNAUTHORIZED');
    const rotatedMember = await identity.authenticate(rotated.token);
    const rotatedSession = await identity.createGatewaySession(rotatedMember, {});
    const hardRotated = await identity.rotateToken(rotatedMember, rotated.token_record.id, { overlapSeconds: 0 });
    await rejectsCode(identity.authenticate(rotated.token), 'UNAUTHORIZED');
    await rejectsCode(identity.validateGatewaySession(rotatedMember, rotatedSession.session_id), 'UNKNOWN_SESSION');
    assert.ok(await identity.authenticate(hardRotated.token));

    // Disabled membership revokes tokens+sessions; disabled user is global.
    const disabled = await identity.updateMembership(owner, memberUser.user.id, { status: 'disabled' });
    assert.ok(disabled.revoked_tokens >= 1);
    await rejectsCode(identity.authenticate(hardRotated.token), 'UNAUTHORIZED');
    await identity.updateMembership(owner, memberUser.user.id, { status: 'active' });
    await rejectsCode(identity.authenticate(hardRotated.token), 'UNAUTHORIZED'); // re-enable does not resurrect tokens
    const roToken = await identity.createToken(owner, { userId: readonlyUser.user.id, scopes: ['mcp:read'] });
    await identity.setUserStatus({ system: true }, readonlyUser.user.id, 'disabled');
    await rejectsCode(identity.authenticate(roToken.token), 'UNAUTHORIZED');
    await rejectsCode(identity.setUserStatus(owner, readonlyUser.user.id, 'active'), 'FORBIDDEN');

    // Legacy import: hashed, forced rotation, restrictions and grants carried over.
    const legacyAlice = 'legacy-alice-token-1234567890abcdef';
    const legacyBob = 'legacy-bob-token-1234567890abcdef00';
    const imported = await identity.importLegacyUsers({ system: true }, { slug: 'legacy', name: 'Legacy', ownerId: 'alice',
      users: [{ id: 'alice', token: legacyAlice, policy: { writePolicy: 'confirm' } },
        { id: 'bob', token: legacyBob, policy: { readOnly: true, allowServers: ['docs'], denyServers: ['crm'] } }] });
    assert.equal(imported.imported.length, 2);
    assert.equal(imported.warnings.length, 1);
    const importedAlice = await identity.authenticate(legacyAlice);
    assert.equal(importedAlice.role, 'owner'); assert.equal(importedAlice.mustRotate, true);
    const importedBob = await identity.authenticate(legacyBob);
    assert.equal(importedBob.role, 'readonly'); assert.deepEqual(importedBob.serverRestrictions, ['docs']);
    assert.equal(importedBob.grants[0].server_id, 'docs');

    // No plaintext credential or session id anywhere in durable rows or audit.
    const dump = JSON.stringify([
      (await database.query('SELECT * FROM api_tokens')).rows,
      (await database.query('SELECT * FROM gateway_sessions')).rows,
      (await database.query('SELECT * FROM audit_events')).rows,
    ]);
    for (const secret of [boot.token, adminToken.token, memberToken.token, rotated.token, legacyAlice, legacyBob, session.session_id]) {
      assert.equal(dump.includes(secret), false, 'secret leaked into database/audit dump');
    }
    assert.equal((await audit.verify()).ok, true);
    const events = (await database.query('SELECT event_type FROM audit_events')).rows.map((r) => r.event_type);
    for (const expected of ['identity.bootstrapped', 'user.created', 'api_token.created', 'api_token.revoked',
      'api_token.rotated', 'membership.updated', 'auth.failed', 'identity.legacy_imported']) {
      assert.ok(events.includes(expected), `missing audit event ${expected}`);
    }
  } finally { await database.close(); }
});

const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
const close = (s) => new Promise((r) => s.close(r));
async function request(port, method, path, body, headers = {}) {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, { method,
    headers: { 'content-type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : null };
}
const rpc = (port, method, params = {}, headers = {}, id = 1) =>
  request(port, 'POST', '/mcp', { jsonrpc: '2.0', id, method, params }, headers);
function upstream(name) {
  return http.createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const p = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    if (p.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    let result;
    if (p.method === 'initialize') result = { protocolVersion: p.params.protocolVersion,
      capabilities: { tools: {}, resources: {}, prompts: {} }, serverInfo: { name, version: '1' } };
    else if (p.method === 'tools/list') result = { tools: [
      { name: 'search_docs', description: 'Search', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
      { name: 'delete_doc', description: 'Delete', inputSchema: { type: 'object' }, annotations: { readOnlyHint: false } }] };
    else if (p.method === 'tools/call') result = { content: [{ type: 'text', text: `${name}:${p.params.name}` }], isError: false };
    else if (p.method === 'resources/list') result = { resources: [] };
    else if (p.method === 'prompts/list') result = { prompts: [] };
    else { res.writeHead(400, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, error: { code: -32601, message: 'no' } })); }
    res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': `${name}-session` });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, result }));
  });
}

test('gateway product mode: DB token auth, grants, scopes, admin API, revocation and rotation gate', async () => {
  const { database, audit, identity, approvals } = await setup();
  const docs = upstream('docs'); const crm = upstream('crm');
  const dp = await listen(docs); const cp = await listen(crm);
  let gateway;
  try {
    const boot = await identity.bootstrap({ slug: 'acme', name: 'Acme', email: 'owner@acme.test' });
    const owner = await identity.authenticate(boot.token);
    const memberUser = await identity.createUser(owner, { email: 'member@acme.test', role: 'member' });
    const readonlyUser = await identity.createUser(owner, { email: 'ro@acme.test', role: 'readonly' });
    await identity.setGrant(owner, { serverId: 'docs', subjectType: 'role', subjectId: 'member',
      allowedTools: ['search_docs', 'delete_doc'], writePolicy: 'confirm' });
    await identity.setGrant(owner, { serverId: 'docs', subjectType: 'role', subjectId: 'readonly', writePolicy: 'deny' });
    const memberToken = await identity.createToken(owner, { userId: memberUser.user.id, name: 'member',
      scopes: ['mcp:read', 'mcp:call', 'mcp:write:request'] });
    const noWriteToken = await identity.createToken(owner, { userId: memberUser.user.id, name: 'no-write',
      scopes: ['mcp:read', 'mcp:call'] });
    const readonlyToken = await identity.createToken(owner, { userId: readonlyUser.user.id, scopes: ['mcp:read'] });
    const other = await identity.createOrganization({ system: true },
      { slug: 'other', name: 'Other', ownerEmail: 'owner@other.test' });

    gateway = createGateway({ allowPrivateEndpoints: true,
      token: 'static-legacy-token-1234567890123456',
      users: [{ id: 'static', token: 'static-user-token-123456789012345678' }],
      foundation: { mode: 'product', identity, approvals, audit, logger: { error() {} },
        readiness: async () => ({ ok: true, mode: 'product', database: 'ok' }) },
      servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${dp}/mcp` },
        { id: 'crm', endpoint: `http://127.0.0.1:${cp}/mcp` }] });
    const port = await listen(gateway.server);
    const bearer = (token) => ({ authorization: `Bearer ${token}` });

    // Static legacy credentials are not accepted in product mode.
    assert.equal((await rpc(port, 'ping', {}, bearer('static-legacy-token-1234567890123456'))).status, 401);
    assert.equal((await rpc(port, 'ping', {}, bearer('static-user-token-123456789012345678'))).status, 401);
    assert.equal((await request(port, 'GET', '/health')).body.auth_required, true);

    // Member: durable session is mandatory, grants hide crm, scopes gate writes.
    const init = await rpc(port, 'initialize', { protocolVersion: '2025-06-18', capabilities: {} }, bearer(memberToken.token));
    assert.equal(init.status, 200);
    const sid = init.headers.get('mcp-session-id'); assert.ok(sid);
    assert.equal((await rpc(port, 'ping', {}, bearer(memberToken.token))).status, 404); // no session
    const mh = { ...bearer(memberToken.token), 'mcp-session-id': sid, 'mcp-protocol-version': '2025-06-18' };
    const call = async (name, args, headers = mh) => (await rpc(port, 'tools/call', { name, arguments: args }, headers)).body.result;
    const servers = (await call('list_servers', {})).structuredContent.servers;
    assert.equal(servers.find((s) => s.id === 'docs').allowed, true);
    assert.equal(servers.find((s) => s.id === 'crm').allowed, false);
    assert.equal((await call('search_tools', { server_id: 'crm', query: 'search' })).structuredContent.error_type, 'POLICY_DENIED');
    // Unclassified tools require approval even when readOnlyHint claims read;
    // an operator classification (bound to the catalog digest) unlocks reads.
    const unclassified = await call('call_tool', { server_id: 'docs', tool_name: 'search_docs', arguments: {} });
    assert.equal(unclassified.structuredContent.error_type, 'APPROVAL_REQUIRED');
    const described = (await call('describe_tool', { server_id: 'docs', tool_name: 'search_docs' })).structuredContent;
    assert.equal(described.classification, 'unknown');
    const classified = await request(port, 'POST', '/api/v1/tool-classifications',
      { server_id: 'docs', tool_name: 'search_docs', classification: 'read',
        catalog_digest: described.catalog_digest, read_only_hint: true }, bearer(boot.token));
    assert.equal(classified.status, 201, JSON.stringify(classified.body));
    assert.match((await call('call_tool', { server_id: 'docs', tool_name: 'search_docs', arguments: {} })).content[0].text, /docs:search_docs/);
    const approvalNeeded = await call('call_tool', { server_id: 'docs', tool_name: 'delete_doc', arguments: {} });
    assert.equal(approvalNeeded.structuredContent.error_type, 'APPROVAL_REQUIRED');
    assert.ok(approvalNeeded.structuredContent.approval_id);
    // confirm_write is a deprecated no-op: it never self-approves.
    const selfApproved = await call('call_tool', { server_id: 'docs', tool_name: 'delete_doc', arguments: {}, confirm_write: true });
    assert.equal(selfApproved.structuredContent.error_type, 'APPROVAL_REQUIRED');
    assert.equal(selfApproved.structuredContent.approval_id, approvalNeeded.structuredContent.approval_id);

    const nwInit = await rpc(port, 'initialize', { protocolVersion: '2025-06-18', capabilities: {} }, bearer(noWriteToken.token));
    const nwh = { ...bearer(noWriteToken.token), 'mcp-session-id': nwInit.headers.get('mcp-session-id') };
    assert.equal((await call('call_tool', { server_id: 'docs', tool_name: 'delete_doc', arguments: {}, confirm_write: true }, nwh))
      .structuredContent.error_type, 'FORBIDDEN');

    const roInit = await rpc(port, 'initialize', { protocolVersion: '2025-06-18', capabilities: {} }, bearer(readonlyToken.token));
    const roh = { ...bearer(readonlyToken.token), 'mcp-session-id': roInit.headers.get('mcp-session-id') };
    assert.equal((await call('call_tool', { server_id: 'docs', tool_name: 'search_docs', arguments: {} }, roh))
      .structuredContent.error_type, 'FORBIDDEN'); // readonly token has no mcp:call scope
    assert.equal((await call('search_tools', { server_id: 'docs', query: '' }, roh)).structuredContent.results.length, 2);

    // Admin API: me, create user/token (shown once), list never leaks secrets, cross-tenant 404.
    const me = await request(port, 'GET', '/api/v1/me', undefined, bearer(boot.token));
    assert.equal(me.body.role, 'owner'); assert.equal(JSON.stringify(me.body).includes(boot.token), false);
    const createdUser = await request(port, 'POST', '/api/v1/users',
      { email: 'new@acme.test', role: 'member' }, bearer(boot.token));
    assert.equal(createdUser.status, 201);
    const createdToken = await request(port, 'POST', '/api/v1/tokens',
      { user_id: createdUser.body.user.id, name: 'new', scopes: ['mcp:read'] }, bearer(boot.token));
    assert.equal(createdToken.status, 201); assert.match(createdToken.body.token, /^mb_/);
    const tokenList = await request(port, 'GET', '/api/v1/tokens', undefined, bearer(boot.token));
    assert.equal(JSON.stringify(tokenList.body).includes(createdToken.body.token), false);
    assert.equal(JSON.stringify(tokenList.body).includes('token_hash'), false);
    assert.equal((await request(port, 'GET', '/api/v1/users', undefined, bearer(memberToken.token))).status, 403);
    assert.equal((await request(port, 'DELETE', `/api/v1/tokens/${other.token_record.id}`, undefined, bearer(boot.token))).status, 404);
    assert.equal((await request(port, 'PATCH', `/api/v1/users/${other.owner.id}`,
      { status: 'disabled' }, bearer(boot.token))).status, 404);
    const grantList = await request(port, 'GET', '/api/v1/server-grants', undefined, bearer(boot.token));
    assert.ok(grantList.body.grants.some((g) => g.server_id === 'docs' && g.subject_id === 'member'));

    // Revocation kills the existing session on the very next request.
    assert.equal((await rpc(port, 'ping', {}, mh)).status, 200);
    assert.equal((await request(port, 'DELETE', `/api/v1/tokens/${memberToken.token_record.id}`, undefined, bearer(boot.token))).status, 200);
    assert.equal((await rpc(port, 'ping', {}, mh)).status, 401);

    // Imported legacy token: MCP blocked until rotated through the admin API.
    const legacyToken = 'legacy-gateway-token-1234567890abcd';
    await identity.importLegacyUsers({ system: true }, { slug: 'legacy', name: 'Legacy', ownerId: 'alice',
      users: [{ id: 'alice', token: legacyToken, policy: {} }] });
    const blocked = await rpc(port, 'initialize', { protocolVersion: '2025-06-18', capabilities: {} }, bearer(legacyToken));
    assert.equal(blocked.status, 403); assert.equal(blocked.body.error.data.type, 'TOKEN_ROTATION_REQUIRED');
    const ownTokens = await request(port, 'GET', '/api/v1/tokens', undefined, bearer(legacyToken));
    assert.equal(ownTokens.body.tokens[0].force_rotation, true);
    const rotated = await request(port, 'POST', `/api/v1/tokens/${ownTokens.body.tokens[0].id}/rotate`,
      { overlap_seconds: 0 }, bearer(legacyToken));
    assert.equal(rotated.status, 201);
    assert.equal((await rpc(port, 'initialize', { protocolVersion: '2025-06-18', capabilities: {} }, bearer(legacyToken))).status, 401);
    assert.equal((await rpc(port, 'initialize', { protocolVersion: '2025-06-18', capabilities: {} }, bearer(rotated.body.token))).status, 200);
    assert.equal((await audit.verify()).ok, true);
  } finally {
    if (gateway) await close(gateway.server);
    await close(docs); await close(crm); await database.close();
  }
});

test('product mode config does not require a static token; legacy production still does', () => {
  const key = crypto.randomBytes(32).toString('base64');
  const config = configFromEnv({ NODE_ENV: 'production', MCP_BRIDGE_MODE: 'product',
    DATABASE_URL: 'postgres://user:pass@localhost/db', MCP_BRIDGE_MASTER_KEY: key });
  assert.equal(config.foundation.mode, 'product');
  assert.throws(() => configFromEnv({ NODE_ENV: 'production' }), /MCP_BRIDGE_TOKEN/);
});
