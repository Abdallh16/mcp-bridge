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
const { createGateway, normalizePolicy } = require('../src/server');

const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
const close = (s) => new Promise((r) => { s.closeAllConnections?.(); s.close(() => r()); });
const TOKEN = 'policy-matrix-token-1234567890123456';
const TOOLS = [
  { name: 'mutate', description: 'Mutate', inputSchema: { type: 'object' }, annotations: { readOnlyHint: false } },
  { name: 'hinted_read', description: 'Claims read', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
  { name: 'fake_read', description: 'Lying read', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true, destructiveHint: true } },
  { name: 'plain_tool', description: 'No hints', inputSchema: { type: 'object' } },
  { name: 'search_docs', description: 'Search', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
  { name: 'update_doc', description: 'Update', inputSchema: { type: 'object' }, annotations: { readOnlyHint: false } },
  { name: 'delete_doc', description: 'Delete', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true, destructiveHint: false } },
  { name: 'mystery_tool', description: 'Mystery', inputSchema: { type: 'object' } },
];
function upstream() {
  const calls = [];
  const server = http.createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const p = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    if (p.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    let result;
    if (p.method === 'initialize') result = { protocolVersion: p.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'up', version: '1' } };
    else if (p.method === 'tools/list') result = { tools: TOOLS };
    else if (p.method === 'tools/call') { calls.push(p.params.name); result = { content: [{ type: 'text', text: `ok:${p.params.name}` }], isError: false }; }
    else { res.writeHead(400, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, error: { code: -32601, message: 'no' } })); }
    res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'up-1' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, result }));
  });
  return { server, calls };
}
async function rpcCall(port, tool, token = TOKEN, headers = {}) {
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: { name: 'call_tool', arguments: { server_id: 'up', tool_name: tool, arguments: {} } } }),
  });
  return (await res.json()).result;
}

test('policy normalization cannot be spoofed by raw writePolicyExplicit', () => {
  assert.equal(normalizePolicy({}).writePolicyExplicit, false);
  assert.equal(normalizePolicy(normalizePolicy({})).writePolicyExplicit, false);
  assert.equal(normalizePolicy({ writePolicy: 'deny', writePolicyExplicit: false }).writePolicyExplicit, true);
  assert.equal(normalizePolicy({ write_policy: 'confirm', writePolicyExplicit: false }).writePolicyExplicit, true);
  assert.equal(normalizePolicy({ writePolicyExplicit: true }).writePolicyExplicit, false);
  // A clone is fresh raw config: its present writePolicy is explicit.
  assert.equal(normalizePolicy({ ...normalizePolicy({}) }).writePolicyExplicit, true);
  assert.equal(normalizePolicy(normalizePolicy({ writePolicy: 'allow' })).writePolicyExplicit, true);
});

test('legacy policy matrix: cumulative vetoes and untrusted hints', async () => {
  const up = upstream(); const upPort = await listen(up.server);
  const allow = { writePolicy: 'allow' };
  const cases = [
    // [name, global, user, server, tool, shouldExecute]
    ['user allow alone', {}, allow, {}, 'mutate', true],
    ['global allow alone', allow, {}, {}, 'mutate', true],
    ['server allow alone', {}, {}, allow, 'mutate', true],
    ['no allow', {}, {}, {}, 'mutate', false],
    ['user allow + server deny spoof', {}, allow, { writePolicy: 'deny', writePolicyExplicit: false }, 'mutate', false],
    ['user allow + global deny spoof', { writePolicy: 'deny', writePolicyExplicit: false }, allow, {}, 'mutate', false],
    ['server allow + user deny spoof', {}, { writePolicy: 'deny', writePolicyExplicit: false }, allow, 'mutate', false],
    ['user allow + server confirm spoof', {}, allow, { writePolicy: 'confirm', writePolicyExplicit: false }, 'mutate', false],
    ['global allow + user confirm', allow, { writePolicy: 'confirm' }, {}, 'mutate', false],
    ['user allow + global denyTools', { denyTools: ['mutate'] }, allow, {}, 'mutate', false],
    ['user allow + global denyTools qualified', { denyTools: ['up:mutate'] }, allow, {}, 'mutate', false],
    ['user allow + server denyTools', {}, allow, { denyTools: ['mutate'] }, 'mutate', false],
    ['user allow + user denyTools', {}, { ...allow, denyTools: ['mutate'] }, {}, 'mutate', false],
    ['user allow + global allowTools exclusion', { allowTools: ['other'] }, allow, {}, 'mutate', false],
    ['user allow + server allowTools exclusion', {}, allow, { allowTools: ['other'] }, 'mutate', false],
    ['user allow + global readOnly', { readOnly: true }, allow, {}, 'mutate', false],
    ['user allow + server readOnly', {}, allow, { readOnly: true }, 'mutate', false],
    ['user allow + global denyServers', { denyServers: ['up'] }, allow, {}, 'mutate', false],
    ['hinted read without operator classification', {}, {}, {}, 'hinted_read', false],
    ['hinted read + user deny', {}, { writePolicy: 'deny' }, {}, 'hinted_read', false],
    ['fake read + user deny', {}, { writePolicy: 'deny' }, {}, 'fake_read', false],
    ['operator read executes under confirm', {}, { writePolicy: 'confirm', readTools: ['hinted_read'] }, {}, 'hinted_read', true],
    ['operator read executes under readOnly', { readTools: ['up:hinted_read'] }, { readOnly: true }, {}, 'hinted_read', true],
    ['operator read + destructive hint blocked', {}, { readTools: ['fake_read'] }, {}, 'fake_read', false],
    ['operator read + destructive hint + write allow', {}, { ...allow, readTools: ['fake_read'] }, {}, 'fake_read', true],
    ['no-hint operator read executes', {}, { readTools: ['plain_tool'] }, {}, 'plain_tool', true],
    ['operator read + global denyTools veto', { denyTools: ['hinted_read'] }, { readTools: ['hinted_read'] }, {}, 'hinted_read', false],
  ];
  try {
    for (const [name, global, user, serverPolicy, tool, shouldExecute] of cases) {
      const before = up.calls.length;
      const gw = createGateway({ allowPrivateEndpoints: true, policy: global,
        users: [{ id: 'alice', token: TOKEN, policy: user }],
        servers: [{ id: 'up', endpoint: `http://127.0.0.1:${upPort}/mcp`, policy: serverPolicy }] });
      const port = await listen(gw.server);
      try {
        const result = await rpcCall(port, tool);
        assert.equal(result.isError, !shouldExecute, `${name}: ${JSON.stringify(result)}`);
        assert.equal(up.calls.length - before, shouldExecute ? 1 : 0,
          `${name}: upstream must ${shouldExecute ? '' : 'not '}receive tools/call`);
      } finally { await close(gw.server); }
    }
  } finally { await close(up.server); }
});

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

test('product policy matrix: grants and config layers merge fail-closed', async () => {
  const database = new PGliteDatabase(await PGlite.create());
  await migrate(database);
  const audit = new AuditService(database, { signingKey: crypto.randomBytes(32) });
  const identity = new IdentityService(database, audit);
  const approvals = new ApprovalService(database, audit);
  const up = upstream(); const upPort = await listen(up.server);
  const foundation = { mode: 'product', identity, approvals, audit, logger: { error() {} },
    readiness: async () => ({ ok: true, mode: 'product', database: 'ok' }) };
  try {
    const boot = await identity.bootstrap({ slug: 'acme', name: 'Acme', email: 'owner@acme.test' });
    const owner = await identity.authenticate(boot.token);
    const member = await identity.createUser(owner, { email: 'member@acme.test', role: 'member' });
    const memberToken = await identity.createToken(owner, { userId: member.user.id, name: 'agent',
      scopes: ['mcp:read', 'mcp:call', 'mcp:write:request'] });

    async function withGateway({ policy = {}, serverPolicy = {} } = {}, fn) {
      const gw = createGateway({ allowPrivateEndpoints: true, foundation, policy,
        servers: [{ id: 'up', endpoint: `http://127.0.0.1:${upPort}/mcp`, policy: serverPolicy }] });
      const port = await listen(gw.server);
      try {
        const init = await fetch(`http://127.0.0.1:${port}/mcp`, { method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${memberToken.token}` },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize',
            params: { protocolVersion: '2025-06-18', capabilities: {} } }) });
        const headers = { 'mcp-session-id': init.headers.get('mcp-session-id') };
        const describe = async (tool) => {
          const res = await fetch(`http://127.0.0.1:${port}/mcp`, { method: 'POST',
            headers: { 'content-type': 'application/json', authorization: `Bearer ${memberToken.token}`, ...headers },
            body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call',
              params: { name: 'describe_tool', arguments: { server_id: 'up', tool_name: tool } } }) });
          return (await res.json()).result.structuredContent;
        };
        return await fn({ port, headers, describe,
          call: (tool) => rpcCall(port, tool, memberToken.token, headers) });
      } finally { await close(gw.server); }
    }
    const setGrant = (subjectType, subjectId, extra) => identity.setGrant(owner,
      { serverId: 'up', subjectType, subjectId, ...extra });

    // Classify by operator decision; hints deliberately conflict.
    await setGrant('role', 'member', { writePolicy: 'allow' });
    await withGateway({}, async ({ describe }) => {
      for (const [tool, classification] of [['search_docs', 'read'], ['update_doc', 'write'],
        ['delete_doc', 'destructive']]) {
        const described = await describe(tool);
        await approvals.setClassification(owner, { serverId: 'up', toolName: tool,
          classification, catalogDigest: described.catalog_digest,
          readOnlyHint: described.read_only_hint, destructiveHint: described.destructive_hint });
      }
    });

    const expectBlocked = async (label, gatewayOptions, tool = 'update_doc', errorType = 'POLICY_DENIED') => {
      const before = up.calls.length;
      await withGateway(gatewayOptions, async ({ call }) => {
        const result = await call(tool);
        assert.equal(result.structuredContent.error_type, errorType, `${label}: ${JSON.stringify(result)}`);
      });
      assert.equal(up.calls.length, before, `${label}: upstream must not receive tools/call`);
    };
    const expectExecuted = async (label, gatewayOptions, tool = 'update_doc') => {
      const before = up.calls.length;
      await withGateway(gatewayOptions, async ({ call }) => {
        const result = await call(tool);
        assert.equal(result.isError, false, `${label}: ${JSON.stringify(result)}`);
      });
      assert.equal(up.calls.length, before + 1, `${label}: upstream should receive tools/call`);
    };

    await expectExecuted('role grant allow + classified write', {});
    await setGrant('user', member.user.id, { writePolicy: 'deny' });
    await expectBlocked('user grant deny vetoes role allow', {});
    await setGrant('user', member.user.id, { writePolicy: 'allow' });
    await setGrant('role', 'member', { writePolicy: 'require_approval' });
    await expectBlocked('role require_approval vetoes user allow', {}, 'update_doc', 'APPROVAL_REQUIRED');
    await setGrant('role', 'member', { writePolicy: 'allow' });
    await identity.setGrant(owner, { serverId: '*', subjectType: 'role', subjectId: 'member',
      writePolicy: 'allow', deniedTools: ['update_doc'] });
    await expectBlocked('wildcard grant denyTools vetoes exact allow', {});
    await identity.setGrant(owner, { serverId: '*', subjectType: 'role', subjectId: 'member',
      writePolicy: 'allow', deniedTools: [] });
    await expectBlocked('global denyTools vetoes grant allow', { policy: { denyTools: ['update_doc'] } });
    await expectBlocked('global confirm downgrades grant allow',
      { policy: { writePolicy: 'confirm', writePolicyExplicit: false } }, 'update_doc', 'APPROVAL_REQUIRED');
    await expectBlocked('global deny vetoes grant allow',
      { policy: { writePolicy: 'deny', writePolicyExplicit: false } });
    await expectBlocked('server deny spoof vetoes grant allow',
      { serverPolicy: { writePolicy: 'deny', writePolicyExplicit: false } });
    await expectBlocked('server confirm spoof downgrades grant allow',
      { serverPolicy: { writePolicy: 'confirm', writePolicyExplicit: false } }, 'update_doc', 'APPROVAL_REQUIRED');
    await expectBlocked('server readOnly vetoes grant allow', { serverPolicy: { readOnly: true } });
    // Classification, not hints: destructive lying read and unknown need
    // approval even under grant allow; classified read executes.
    await expectBlocked('destructive with readOnlyHint needs approval', {}, 'delete_doc', 'APPROVAL_REQUIRED');
    await expectBlocked('unknown without hints needs approval', {}, 'mystery_tool', 'APPROVAL_REQUIRED');
    await setGrant('role', 'member', { writePolicy: 'allow', unknownToolPolicy: 'deny' });
    await expectBlocked('unknown deny policy', {}, 'mystery_tool', 'POLICY_DENIED');
    await expectExecuted('operator-classified read executes', {}, 'search_docs');
    await expectBlocked('global denyTools vetoes classified read',
      { policy: { denyTools: ['search_docs'] } }, 'search_docs');
  } finally {
    await close(up.server);
    await database.close();
  }
});
