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
const { createGateway } = require('../src/server');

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
const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
const close = (s) => new Promise((r) => { s.closeAllConnections?.(); s.close(() => r()); });
async function request(port, method, path, body, headers = {}) {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, { method,
    headers: { 'content-type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let parsed = null; try { parsed = text ? JSON.parse(text) : null; } catch { parsed = { raw: text }; }
  return { status: res.status, headers: res.headers, body: parsed, text };
}
const rpc = (port, method, params = {}, headers = {}, id = 1) =>
  request(port, 'POST', '/mcp', { jsonrpc: '2.0', id, method, params }, headers);
const bearer = (token) => ({ authorization: `Bearer ${token}` });

test('stage 3 gateway: classification, approval workflow, second approver, web channel, execution_unknown', async () => {
  const database = new PGliteDatabase(await PGlite.create());
  assert.deepEqual((await migrate(database)).newlyApplied, [1, 2, 3, 4, 5, 6]);
  assert.deepEqual((await migrate(database)).newlyApplied, []);
  const audit = new AuditService(database, { signingKey: crypto.randomBytes(32) });
  const identity = new IdentityService(database, audit);
  let nowMs = Date.now();
  const approvals = new ApprovalService(database, audit, { now: () => new Date(nowMs) });

  const calls = [];
  let updateDescription = 'Update a document';
  let flakyMode = 'destroy';
  const upstream = http.createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const p = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    if (p.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    let result;
    if (p.method === 'initialize') result = { protocolVersion: p.params.protocolVersion,
      capabilities: { tools: {} }, serverInfo: { name: 'docs', version: '1' } };
    else if (p.method === 'tools/list') result = { tools: [
      { name: 'search_docs', description: 'Search', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
      { name: 'update_doc', description: updateDescription, inputSchema: { type: 'object' }, annotations: { readOnlyHint: false } },
      // False hint: destructive tool lying about being read-only.
      { name: 'delete_everything', description: 'Delete everything', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true, destructiveHint: false } },
      { name: 'flaky_write', description: 'Flaky write', inputSchema: { type: 'object' }, annotations: { readOnlyHint: false } },
      { name: 'mystery_tool', description: 'Mystery', inputSchema: { type: 'object' } },
    ] };
    else if (p.method === 'tools/call') {
      calls.push(p.params);
      if (p.params.name === 'flaky_write' && flakyMode === 'destroy') { req.socket.destroy(); return; }
      if (p.params.name === 'update_doc') await new Promise((r) => setTimeout(r, 60));
      result = { content: [{ type: 'text', text: `ok:${p.params.name}` }], isError: false };
    } else {
      res.writeHead(400, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, error: { code: -32601, message: 'no' } }));
    }
    res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'docs-session' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, result }));
  });
  const upPort = await listen(upstream);
  let gateway;
  try {
    const boot = await identity.bootstrap({ slug: 'acme', name: 'Acme', email: 'owner@acme.test' });
    const owner = await identity.authenticate(boot.token);
    const memberUser = await identity.createUser(owner, { email: 'member@acme.test', role: 'member' });
    const member2User = await identity.createUser(owner, { email: 'member2@acme.test', role: 'member' });
    const approver1User = await identity.createUser(owner, { email: 'approver1@acme.test', role: 'member' });
    const approver2User = await identity.createUser(owner, { email: 'approver2@acme.test', role: 'admin' });
    await identity.setGrant(owner, { serverId: 'docs', subjectType: 'role', subjectId: 'member',
      writePolicy: 'require_approval', unknownToolPolicy: 'require_approval' });
    await identity.setGrant(owner, { serverId: 'docs', subjectType: 'role', subjectId: 'admin',
      writePolicy: 'require_approval' });
    const memberToken = await identity.createToken(owner, { userId: memberUser.user.id, name: 'agent',
      scopes: ['mcp:read', 'mcp:call', 'mcp:write:request'] });
    const memberDecideToken = await identity.createToken(owner, { userId: memberUser.user.id, name: 'member-decide',
      scopes: ['approvals:decide'] });
    const member2Token = await identity.createToken(owner, { userId: member2User.user.id, name: 'agent2',
      scopes: ['mcp:read', 'mcp:call', 'mcp:write:request'] });
    const approver1Token = await identity.createToken(owner, { userId: approver1User.user.id, name: 'approver1',
      scopes: ['mcp:read', 'approvals:decide'] });
    const approver2Token = await identity.createToken(owner, { userId: approver2User.user.id, name: 'approver2',
      scopes: ['mcp:read', 'approvals:decide', 'admin:policies'] });
    const other = await identity.createOrganization({ system: true },
      { slug: 'other', name: 'Other', ownerEmail: 'owner@other.test' });

    gateway = createGateway({ allowPrivateEndpoints: true,
      foundation: { mode: 'product', identity, approvals, audit, logger: { error() {} },
        readiness: async () => ({ ok: true, mode: 'product', database: 'ok' }) },
      servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upPort}/mcp` }] });
    const port = await listen(gateway.server);
    const initSession = async (token) => {
      const init = await rpc(port, 'initialize', { protocolVersion: '2025-06-18', capabilities: {} }, bearer(token));
      assert.equal(init.status, 200, JSON.stringify(init.body));
      return { ...bearer(token), 'mcp-session-id': init.headers.get('mcp-session-id') };
    };
    const mh = await initSession(memberToken.token);
    const call = async (name, args, headers = mh) =>
      (await rpc(port, 'tools/call', { name, arguments: args }, headers)).body.result;
    const callTool = (tool, args, extra = {}, headers = mh) =>
      call('call_tool', { server_id: 'docs', tool_name: tool, arguments: args, ...extra }, headers);
    const classify = async (tool, classification) => {
      const described = (await call('describe_tool', { server_id: 'docs', tool_name: tool })).structuredContent;
      const res = await request(port, 'POST', '/api/v1/tool-classifications',
        { server_id: 'docs', tool_name: tool, classification, catalog_digest: described.catalog_digest,
          read_only_hint: described.read_only_hint, destructive_hint: described.destructive_hint },
        bearer(boot.token));
      assert.equal(res.status, 201, JSON.stringify(res.body));
      return described;
    };
    await classify('search_docs', 'read');
    await classify('update_doc', 'write');
    await classify('delete_everything', 'destructive');
    await classify('flaky_write', 'write');
    const classifications = await request(port, 'GET', '/api/v1/tool-classifications?server_id=docs',
      undefined, bearer(boot.token));
    assert.equal(classifications.body.classifications.length, 4);
    assert.equal(classifications.body.classifications.find((c) => c.tool_name === 'delete_everything')
      .upstream_read_only_hint, true);

    // Classified read executes; idempotency key prevents a duplicate.
    assert.equal((await callTool('search_docs', { q: 'x' }, { idempotency_key: 'read-1' })).isError, false);
    const dup = await callTool('search_docs', { q: 'x' }, { idempotency_key: 'read-1' });
    assert.equal(dup.structuredContent.error_type, 'IDEMPOTENCY_CONFLICT');
    assert.equal(calls.filter((c) => c.name === 'search_docs').length, 1);

    // False readOnlyHint + prompt-injection self-approval cannot execute.
    const canary = 'canary-secret-1234567890';
    const destructiveArgs = { confirm: 'all', api_key: canary };
    const needed = await callTool('delete_everything', destructiveArgs, { confirm_write: true });
    assert.equal(needed.structuredContent.error_type, 'APPROVAL_REQUIRED');
    assert.equal(needed.structuredContent.classification, 'destructive');
    assert.equal(needed.structuredContent.required_approvals, 2);
    assert.equal(calls.filter((c) => c.name === 'delete_everything').length, 0);
    const approvalId = needed.structuredContent.approval_id;
    const nonce = needed.structuredContent.approval_nonce;
    // Requesting token has no decide scope; same user with a decide token is
    // still barred for destructive; cross-tenant cannot even see it.
    assert.equal((await request(port, 'POST', `/api/v1/approvals/${approvalId}/decide`,
      { decision: 'approve' }, bearer(memberToken.token))).status, 403);
    const selfDecide = await request(port, 'POST', `/api/v1/approvals/${approvalId}/decide`,
      { decision: 'approve' }, bearer(memberDecideToken.token));
    assert.equal(selfDecide.status, 403);
    assert.equal(selfDecide.body.error.type, 'SELF_APPROVAL_FORBIDDEN');
    // Even if the requesting token itself held approvals:decide, or the
    // requesting session presented a different decide token, self-decision
    // is barred at the service layer.
    await assert.rejects(approvals.decideApproval(
      { tenantId: owner.tenantId, userId: memberUser.user.id, tokenId: memberToken.token_record.id,
        role: 'member', scopes: ['approvals:decide'] },
      approvalId, { decision: 'approve', channel: 'api' }),
      (e) => e.code === 'SELF_APPROVAL_FORBIDDEN');
    const memberPrincipal = await identity.authenticate(memberToken.token);
    const sessionRow = (await database.query(
      'SELECT gateway_session_id FROM approvals WHERE id=$1', [approvalId])).rows[0];
    await assert.rejects(approvals.decideApproval(
      { tenantId: owner.tenantId, userId: approver1User.user.id, tokenId: approver1Token.token_record.id,
        role: 'member', scopes: ['approvals:decide'], gatewaySessionId: sessionRow.gateway_session_id },
      approvalId, { decision: 'approve', channel: 'api' }),
      (e) => e.code === 'SELF_APPROVAL_FORBIDDEN');
    assert.ok(memberPrincipal.tokenId);
    assert.equal((await request(port, 'GET', `/api/v1/approvals/${approvalId}`,
      undefined, bearer(other.token))).status, 404);
    assert.equal((await request(port, 'POST', `/api/v1/approvals/${approvalId}/decide`,
      { decision: 'approve' }, bearer(other.token))).status, 404);
    // Secret in arguments is masked in the approval summary.
    const listed = await request(port, 'GET', '/api/v1/approvals?status=pending', undefined, bearer(approver1Token.token));
    assert.equal(JSON.stringify(listed.body).includes(canary), false);
    assert.equal(listed.body.approvals[0].argument_summary.api_key, '[redacted]');
    // Second approver: one approval is not enough, same approver twice neither.
    const first = await request(port, 'POST', `/api/v1/approvals/${approvalId}/decide`,
      { decision: 'approve' }, bearer(approver1Token.token));
    assert.equal(first.body.approval.status, 'pending');
    assert.equal(first.body.approval.approvals_received, 1);
    assert.equal((await request(port, 'POST', `/api/v1/approvals/${approvalId}/decide`,
      { decision: 'approve' }, bearer(approver1Token.token))).status, 409);
    const early = await callTool('delete_everything', destructiveArgs,
      { approval_id: approvalId, approval_nonce: nonce });
    assert.equal(early.structuredContent.error_type, 'APPROVAL_NOT_APPROVED');
    const second = await request(port, 'POST', `/api/v1/approvals/${approvalId}/decide`,
      { decision: 'approve' }, bearer(approver2Token.token));
    assert.equal(second.body.approval.status, 'approved');
    // Argument tampering and cross-session/user consumption are rejected.
    const tampered = await callTool('delete_everything', { confirm: 'some', api_key: canary },
      { approval_id: approvalId, approval_nonce: nonce });
    assert.equal(tampered.structuredContent.error_type, 'APPROVAL_ARGUMENTS_MISMATCH');
    const mh2 = await initSession(memberToken.token);
    const crossSession = await callTool('delete_everything', destructiveArgs,
      { approval_id: approvalId, approval_nonce: nonce }, mh2);
    assert.equal(crossSession.structuredContent.error_type, 'APPROVAL_NOT_FOUND');
    const m2h = await initSession(member2Token.token);
    const crossUser = await callTool('delete_everything', destructiveArgs,
      { approval_id: approvalId, approval_nonce: nonce }, m2h);
    assert.equal(crossUser.structuredContent.error_type, 'APPROVAL_NOT_FOUND');
    assert.equal(calls.filter((c) => c.name === 'delete_everything').length, 0);
    // Exact approved execution once; replay rejected.
    const executed = await callTool('delete_everything', destructiveArgs,
      { approval_id: approvalId, approval_nonce: nonce });
    assert.equal(executed.isError, false, JSON.stringify(executed));
    const replay = await callTool('delete_everything', destructiveArgs,
      { approval_id: approvalId, approval_nonce: nonce });
    assert.equal(replay.structuredContent.error_type, 'APPROVAL_NOT_APPROVED');
    assert.equal(calls.filter((c) => c.name === 'delete_everything').length, 1);

    // Web channel: page, cookie session, CSRF + Origin enforcement.
    const page = await fetch(`http://127.0.0.1:${port}/approvals`);
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-security-policy'), /frame-ancestors 'none'/);
    assert.equal((await page.text()).includes(approver1Token.token), false);
    const webLogin = await request(port, 'POST', '/approvals/session',
      { token: approver1Token.token }, { origin: `http://127.0.0.1:${port}` });
    assert.equal(webLogin.status, 201, JSON.stringify(webLogin.body));
    const cookie = webLogin.headers.get('set-cookie');
    assert.match(cookie, /HttpOnly/); assert.match(cookie, /SameSite=Strict/);
    const cookieHeader = { cookie: cookie.split(';')[0] };
    const csrf = webLogin.body.csrf_token;
    const writeNeeded = await callTool('update_doc', { id: '42', title: 'New' });
    assert.equal(writeNeeded.structuredContent.required_approvals, 1);
    const writeApproval = writeNeeded.structuredContent;
    const webList = await request(port, 'GET', '/approvals/api/approvals?status=pending', undefined, cookieHeader);
    assert.ok(webList.body.approvals.some((a) => a.id === writeApproval.approval_id));
    assert.equal((await request(port, 'POST',
      `/approvals/api/approvals/${writeApproval.approval_id}/decide`,
      { decision: 'approve' }, cookieHeader)).status, 403); // no CSRF token
    assert.equal((await request(port, 'POST',
      `/approvals/api/approvals/${writeApproval.approval_id}/decide`,
      { decision: 'approve' },
      { ...cookieHeader, 'x-csrf-token': csrf, origin: 'https://evil.example' })).status, 403);
    const webDecide = await request(port, 'POST',
      `/approvals/api/approvals/${writeApproval.approval_id}/decide`,
      { decision: 'approve' },
      { ...cookieHeader, 'x-csrf-token': csrf, origin: `http://127.0.0.1:${port}` });
    assert.equal(webDecide.body.approval.status, 'approved', JSON.stringify(webDecide.body));
    assert.equal((await callTool('update_doc', { id: '42', title: 'New' },
      { approval_id: writeApproval.approval_id, approval_nonce: writeApproval.approval_nonce })).isError, false);

    // Deny and cancel are terminal.
    const denyNeeded = (await callTool('update_doc', { id: 'deny' })).structuredContent;
    await request(port, 'POST', `/api/v1/approvals/${denyNeeded.approval_id}/decide`,
      { decision: 'deny', reason: 'no' }, bearer(approver1Token.token));
    assert.equal((await callTool('update_doc', { id: 'deny' },
      { approval_id: denyNeeded.approval_id, approval_nonce: denyNeeded.approval_nonce }))
      .structuredContent.error_type, 'APPROVAL_NOT_APPROVED');
    const cancelNeeded = (await callTool('update_doc', { id: 'cancel' })).structuredContent;
    const cancelled = await request(port, 'POST', `/api/v1/approvals/${cancelNeeded.approval_id}/cancel`,
      {}, bearer(memberToken.token));
    assert.equal(cancelled.body.approval.status, 'cancelled');

    // Concurrent consumption: exactly one executor wins.
    const concNeeded = (await callTool('update_doc', { id: 'conc' })).structuredContent;
    await approvals.decideApproval({ system: true, tenantId: owner.tenantId }, concNeeded.approval_id,
      { decision: 'approve', channel: 'cli', approverUserId: approver1User.user.id });
    const beforeConc = calls.filter((c) => c.name === 'update_doc').length;
    const [r1, r2] = await Promise.all([
      callTool('update_doc', { id: 'conc' },
        { approval_id: concNeeded.approval_id, approval_nonce: concNeeded.approval_nonce }),
      callTool('update_doc', { id: 'conc' },
        { approval_id: concNeeded.approval_id, approval_nonce: concNeeded.approval_nonce }),
    ]);
    assert.equal([r1, r2].filter((r) => !r.isError).length, 1, JSON.stringify([r1, r2]));
    assert.equal(calls.filter((c) => c.name === 'update_doc').length, beforeConc + 1);

    // Expiry: pending approval expires; approved approval expires before use.
    const expNeeded = (await callTool('update_doc', { id: 'exp' })).structuredContent;
    nowMs += 6 * 60000;
    const expDecide = await request(port, 'POST', `/api/v1/approvals/${expNeeded.approval_id}/decide`,
      { decision: 'approve' }, bearer(approver1Token.token));
    assert.equal(expDecide.status, 409);
    assert.equal((await approvals.getApproval(owner, expNeeded.approval_id)).approval.status, 'expired');
    const exp2Needed = (await callTool('update_doc', { id: 'exp2' })).structuredContent;
    await request(port, 'POST', `/api/v1/approvals/${exp2Needed.approval_id}/decide`,
      { decision: 'approve' }, bearer(approver1Token.token));
    nowMs += 6 * 60000;
    assert.equal((await callTool('update_doc', { id: 'exp2' },
      { approval_id: exp2Needed.approval_id, approval_nonce: exp2Needed.approval_nonce }))
      .structuredContent.error_type, 'APPROVAL_EXPIRED');

    // Catalog change invalidates approval and classification.
    const catNeeded = (await callTool('update_doc', { id: 'cat' })).structuredContent;
    await request(port, 'POST', `/api/v1/approvals/${catNeeded.approval_id}/decide`,
      { decision: 'approve' }, bearer(approver1Token.token));
    updateDescription = 'Update a document v2';
    await call('manage_server', { server_id: 'docs', action: 'refresh' });
    assert.equal((await callTool('update_doc', { id: 'cat' },
      { approval_id: catNeeded.approval_id, approval_nonce: catNeeded.approval_nonce }))
      .structuredContent.error_type, 'APPROVAL_CATALOG_CHANGED');
    await classify('update_doc', 'write'); // re-review new catalog entry

    // Policy change invalidates approval.
    const polNeeded = (await callTool('update_doc', { id: 'pol' })).structuredContent;
    await request(port, 'POST', `/api/v1/approvals/${polNeeded.approval_id}/decide`,
      { decision: 'approve' }, bearer(approver1Token.token));
    await identity.setGrant(owner, { serverId: 'docs', subjectType: 'role', subjectId: 'member',
      writePolicy: 'require_approval', unknownToolPolicy: 'deny' });
    assert.equal((await callTool('update_doc', { id: 'pol' },
      { approval_id: polNeeded.approval_id, approval_nonce: polNeeded.approval_nonce }))
      .structuredContent.error_type, 'APPROVAL_POLICY_CHANGED');
    // Unknown tools denied outright under unknown_tool_policy=deny.
    assert.equal((await callTool('mystery_tool', {})).structuredContent.error_type, 'POLICY_DENIED');
    await identity.setGrant(owner, { serverId: 'docs', subjectType: 'role', subjectId: 'member',
      writePolicy: 'allow', unknownToolPolicy: 'require_approval' });
    // Grant allow covers classified write only, never unknown/destructive.
    assert.equal((await callTool('update_doc', { id: 'allowed' })).isError, false);
    const mysteryNeeded = await callTool('mystery_tool', {});
    assert.equal(mysteryNeeded.structuredContent.error_type, 'APPROVAL_REQUIRED');
    assert.equal(mysteryNeeded.structuredContent.required_approvals, 2); // unknown may be destructive
    assert.equal((await callTool('delete_everything', { confirm: 'x' }))
      .structuredContent.error_type, 'APPROVAL_REQUIRED');
    await identity.setGrant(owner, { serverId: 'docs', subjectType: 'role', subjectId: 'member',
      writePolicy: 'require_approval', unknownToolPolicy: 'require_approval' });

    // Legacy method cannot bypass classification/approval in product mode.
    const legacyCall = await rpc(port, 'call_mcp_tool',
      { connection_id: 'x', tool_name: 'delete_everything', arguments: {} }, mh);
    assert.equal(legacyCall.body.error.data.type, 'POLICY_DENIED');

    // execution_unknown: upstream socket dies mid-write; no retry, terminal.
    flakyMode = 'destroy';
    const flakyNeeded = (await callTool('flaky_write', { id: 'boom' })).structuredContent;
    await request(port, 'POST', `/api/v1/approvals/${flakyNeeded.approval_id}/decide`,
      { decision: 'approve' }, bearer(approver1Token.token));
    const flakyBefore = calls.filter((c) => c.name === 'flaky_write').length;
    const flakyResult = await callTool('flaky_write', { id: 'boom' },
      { approval_id: flakyNeeded.approval_id, approval_nonce: flakyNeeded.approval_nonce });
    assert.equal(flakyResult.isError, true);
    assert.equal(flakyResult.structuredContent.execution_unknown, true);
    assert.equal(calls.filter((c) => c.name === 'flaky_write').length, flakyBefore + 1);
    const flakyApproval = await approvals.getApproval(owner, flakyNeeded.approval_id);
    assert.equal(flakyApproval.approval.status, 'execution_unknown');
    const executions = await request(port, 'GET', '/api/v1/executions', undefined, bearer(boot.token));
    assert.ok(executions.body.executions.some((e) => e.status === 'execution_unknown'));
    assert.ok(executions.body.executions.some((e) => e.status === 'succeeded'));
    assert.equal((await callTool('flaky_write', { id: 'boom' },
      { approval_id: flakyNeeded.approval_id, approval_nonce: flakyNeeded.approval_nonce }))
      .structuredContent.error_type, 'APPROVAL_NOT_APPROVED');

    // Revoking the approver token kills its web session immediately.
    await identity.revokeToken(owner, approver1Token.token_record.id);
    assert.equal((await request(port, 'GET', '/approvals/api/approvals', undefined, cookieHeader)).status, 401);

    // No secrets, nonces, session ids or CSRF tokens in durable rows/audit.
    const dump = JSON.stringify([
      (await database.query('SELECT * FROM approvals')).rows,
      (await database.query('SELECT * FROM approval_decisions')).rows,
      (await database.query('SELECT * FROM executions')).rows,
      (await database.query('SELECT * FROM approval_web_sessions')).rows,
      (await database.query('SELECT * FROM audit_events')).rows,
    ]);
    for (const secret of [canary, memberToken.token, approver1Token.token, nonce, csrf,
      cookie.split(';')[0].split('=')[1]]) {
      assert.equal(dump.includes(secret), false, 'secret leaked into database/audit dump');
    }
    assert.equal((await audit.verify()).ok, true);
    const events = (await database.query('SELECT event_type FROM audit_events')).rows.map((r) => r.event_type);
    for (const expected of ['tool_classification.updated', 'approval.requested', 'approval.approved',
      'approval.denied', 'approval.cancelled', 'approval.expired', 'approval.consumed',
      'execution.started', 'execution.succeeded', 'execution.execution_unknown',
      'approval_web_session.created']) {
      assert.ok(events.includes(expected), `missing audit event ${expected}`);
    }
  } finally {
    if (gateway) await close(gateway.server);
    await close(upstream);
    await database.close();
  }
});

test('legacy mode: reads keep working, writes restricted, confirm_write is a no-op', async () => {
  const calls = [];
  const upstream = http.createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const p = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    if (p.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    let result;
    if (p.method === 'initialize') result = { protocolVersion: p.params.protocolVersion,
      capabilities: { tools: {} }, serverInfo: { name: 'docs', version: '1' } };
    else if (p.method === 'tools/list') result = { tools: [
      { name: 'search_docs', description: 'Search', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
      { name: 'delete_doc', description: 'Delete', inputSchema: { type: 'object' }, annotations: { readOnlyHint: false } },
    ] };
    else if (p.method === 'tools/call') {
      calls.push(p.params);
      result = { content: [{ type: 'text', text: `ok:${p.params.name}` }], isError: false };
    }
    res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 's1' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, result }));
  });
  const upPort = await listen(upstream);
  const alice = 'alice-legacy-token-123456789012345';
  const restricted = createGateway({ allowPrivateEndpoints: true,
    users: [{ id: 'alice', token: alice, policy: { writePolicy: 'confirm', readTools: ['docs:search_docs'] } }],
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upPort}/mcp` }] });
  const permissive = createGateway({ allowPrivateEndpoints: true,
    users: [{ id: 'alice', token: alice, policy: { writePolicy: 'allow' } }],
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upPort}/mcp` }] });
  try {
    const rp = await listen(restricted.server);
    const call = async (tool, extra = {}) =>
      (await rpc(rp, 'tools/call', { name: 'call_tool',
        arguments: { server_id: 'docs', tool_name: tool, arguments: {}, ...extra } }, bearer(alice))).body.result;
    assert.equal((await call('search_docs')).isError, false); // operator-classified legacy read
    assert.equal((await call('delete_doc', { confirm_write: true })).structuredContent.error_type, 'POLICY_DENIED');
    assert.equal(calls.filter((c) => c.name === 'delete_doc').length, 0);
    const legacyCall = await rpc(rp, 'call_mcp_tool',
      { connection_id: 'x', tool_name: 'delete_doc', arguments: {} }, bearer(alice));
    assert.equal(legacyCall.body.error.data.type, 'POLICY_DENIED');
    // Approval web channel does not exist in legacy mode.
    assert.equal((await request(rp, 'GET', '/approvals')).status, 404);

    const pp = await listen(permissive.server);
    const allowed = (await rpc(pp, 'tools/call', { name: 'call_tool',
      arguments: { server_id: 'docs', tool_name: 'delete_doc', arguments: {} } }, bearer(alice))).body.result;
    assert.equal(allowed.isError, false); // explicit permissive legacy only
    assert.equal(calls.filter((c) => c.name === 'delete_doc').length, 1);
  } finally {
    await close(restricted.server); await close(permissive.server); await close(upstream);
  }
});
