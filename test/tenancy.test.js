'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { PGlite } = require('@electric-sql/pglite');
const { migrate } = require('../src/foundation/migrations');
const { foundationConfigFromEnv, createFoundation } = require('../src/foundation');
const { verifyAuditExport } = require('../src/foundation/repositories');
const { createGateway, configFromEnv, validateEndpoint } = require('../src/server');
const { normalizeEgressProfile, assertEgressAllowed, connectAuthority,
  normalizeHostname } = require('../src/tenancy/egress');
const { TenancyService, normalizeQuotas } = require('../src/tenancy/service');

const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
const close = (s) => new Promise((r) => s.close(r));
async function request(port, method, pathName, body, headers = {}) {
  const res = await fetch(`http://127.0.0.1:${port}${pathName}`, { method,
    headers: { 'content-type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : null };
}
const rpc = (port, method, params = {}, headers = {}) =>
  request(port, 'POST', '/mcp', { jsonrpc: '2.0', id: 1, method, params }, headers);
const bearer = (token) => ({ authorization: `Bearer ${token}` });
async function meta(port, token, name, args, sessionId) {
  const res = await rpc(port, 'tools/call', { name, arguments: args },
    { ...bearer(token), ...(sessionId ? { 'mcp-session-id': sessionId } : {}) });
  return res.body.result;
}
async function initialize(port, token) {
  const res = await rpc(port, 'initialize',
    { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
    bearer(token));
  assert.equal(res.status, 200, JSON.stringify(res.body));
  return res.headers.get('mcp-session-id');
}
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
    const { rows } = await this.query(
      'SELECT COALESCE(MAX(version),0)::int AS version FROM schema_migrations');
    return { ok: rows[0].version === 5, schemaVersion: rows[0].version };
  }
  async close() { await this.db.close(); }
}
function upstream(name, seen) {
  return http.createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const p = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    seen.push(p.method);
    if (p.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    let result;
    if (p.method === 'initialize') result = { protocolVersion: p.params.protocolVersion,
      capabilities: { tools: {} }, serverInfo: { name, version: '1' } };
    else if (p.method === 'tools/list') result = { tools: [
      { name: 'search_docs', description: 'Search docs', inputSchema: { type: 'object' },
        annotations: { readOnlyHint: true } }] };
    else if (p.method === 'tools/call') result = {
      content: [{ type: 'text', text: `${name}:${p.params.name}` }], isError: false };
    else result = {};
    res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': `${name}-s` });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, result }));
  });
}

test('egress profiles: port allowlist, exact origins, IDNA and dynamic governance', async () => {
  const dns = async () => [{ address: '93.184.216.34', family: 4 }];
  const base = { allowPrivateEndpoints: false, dnsLookup: dns };
  // public-https defaults to port 443 only.
  assert.equal(await validateEndpoint('https://example.com/mcp', base), 'https://example.com/mcp');
  assert.equal(await validateEndpoint('https://EXAMPLE.com.:443/mcp', base), 'https://example.com/mcp');
  await assert.rejects(() => validateEndpoint('https://example.com:8443/mcp', base),
    /port is not on the egress port allowlist/);
  await assert.rejects(() => validateEndpoint('https://example.com:22/mcp', base), /port/);
  // Explicit port allowlist opens exactly those ports.
  const withPorts = { ...base, egress: normalizeEgressProfile({ allowedPorts: [443, 8443] }) };
  assert.equal(await validateEndpoint('https://example.com:8443/mcp', withPorts),
    'https://example.com:8443/mcp');
  await assert.rejects(() => validateEndpoint('https://example.com:9443/mcp', withPorts), /port/);
  // Allowlisted exact origins: subdomain, scheme and port must match.
  const allowlisted = { ...base, egress: normalizeEgressProfile({
    profile: 'allowlisted', allowedOrigins: ['https://mcp.example.com', 'https://api.example.com:8443'] }) };
  assert.equal(await validateEndpoint('https://MCP.example.com./mcp', allowlisted),
    'https://mcp.example.com/mcp');
  assert.equal(await validateEndpoint('https://api.example.com:8443/mcp', allowlisted),
    'https://api.example.com:8443/mcp');
  await assert.rejects(() => validateEndpoint('https://evil.mcp.example.com/mcp', allowlisted),
    /not on the egress allowlist/);
  await assert.rejects(() => validateEndpoint('https://mcp.example.com:8443/mcp', allowlisted),
    /not on the egress allowlist/);
  await assert.rejects(() => validateEndpoint('https://other.example.com/mcp', allowlisted),
    /not on the egress allowlist/);
  // IDNA normalization is identical for policy, CONNECT and TLS identity.
  assert.equal(normalizeHostname('münchen.example'), 'xn--mnchen-3ya.example');
  assert.equal(connectAuthority('EXAMPLE.com.', 443), 'example.com:443');
  assert.equal(connectAuthority('[2606:4700:4700::1111]', 443), '[2606:4700:4700::1111]:443');
  const idna = assertEgressAllowed(new URL('https://münchen.example/mcp'),
    normalizeEgressProfile({}));
  assert.equal(idna.hostname, 'xn--mnchen-3ya.example');
  assert.equal(idna.origin, 'https://xn--mnchen-3ya.example');
  // Private/metadata/local/single-label/underscore/zone destinations.
  for (const url of ['https://169.254.169.254/latest/meta-data', 'https://[fd00:ec2::254]/',
    'https://metadata.google.internal/', 'https://intranet/mcp', 'https://foo_bar.example.com/mcp',
    'https://[fe80::1%25eth0]/mcp', 'https://10.0.0.1/mcp', 'https://[::ffff:127.0.0.1]/mcp']) {
    await assert.rejects(() => validateEndpoint(url, base), /Private or local|hostname is invalid|not a valid URL/, url);
  }
  // Dynamic servers: admin allowlist required/enforced.
  const dynamicBase = { ...base, dynamic: true,
    egress: normalizeEgressProfile({ requireDynamicAllowlist: true }) };
  await assert.rejects(() => validateEndpoint('https://example.com/mcp', dynamicBase),
    /admin origin allowlist/);
  const dynamicListed = { ...base, dynamic: true, egress: normalizeEgressProfile({
    dynamicAllowedOrigins: ['https://dyn.example.com'] }) };
  assert.equal(await validateEndpoint('https://dyn.example.com/mcp', dynamicListed),
    'https://dyn.example.com/mcp');
  await assert.rejects(() => validateEndpoint('https://example.com/mcp', dynamicListed),
    /admin-allowlisted exact origin/);
  // Production product-mode guards: private endpoints and unverified proxy.
  const key = crypto.randomBytes(32).toString('base64');
  const prodEnv = { NODE_ENV: 'production', MCP_BRIDGE_MODE: 'product',
    DATABASE_URL: 'postgres://u:p@localhost/db', MCP_BRIDGE_MASTER_KEY: key };
  assert.throws(() => configFromEnv({ ...prodEnv, MCP_BRIDGE_ALLOW_PRIVATE_ENDPOINTS: 'true' }),
    /must not be enabled in production product mode/);
  assert.throws(() => configFromEnv({ ...prodEnv, MCP_BRIDGE_HTTPS_PROXY: 'http://proxy.example.com:3128' }),
    /verify-proxy/);
  assert.equal(configFromEnv({ ...prodEnv, MCP_BRIDGE_HTTPS_PROXY: 'http://proxy.example.com:3128',
    MCP_BRIDGE_PROXY_EGRESS_POLICY_VERIFIED: 'true' }).proxyEgressPolicyVerified, true);
});

test('proxy mode enforces egress before CONNECT and rejects redirects', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-bridge-egress-'));
  const keyPath = path.join(dir, 'key.pem'); const certPath = path.join(dir, 'cert.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyPath,
    '-out', certPath, '-days', '1', '-subj', '/CN=example.test',
    '-addext', 'subjectAltName=DNS:example.test'], { stdio: 'ignore' });
  const cert = fs.readFileSync(certPath);
  let redirectTools = false;
  const upstreamServer = https.createServer({ key: fs.readFileSync(keyPath), cert },
    async (req, res) => {
      const chunks = []; for await (const c of req) chunks.push(c);
      const p = JSON.parse(Buffer.concat(chunks).toString() || '{}');
      if (p.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
      if (redirectTools && p.method === 'tools/list') {
        res.writeHead(302, { location: 'https://169.254.169.254/latest/meta-data' });
        return res.end();
      }
      let result = {};
      if (p.method === 'initialize') result = { protocolVersion: p.params.protocolVersion,
        capabilities: { tools: {} }, serverInfo: { name: 'docs', version: '1' } };
      if (p.method === 'tools/list') result = { tools: [{ name: 'read_docs',
        description: 'Read', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, result }));
    });
  const upstreamPort = await listen(upstreamServer);
  const connects = [];
  const proxy = http.createServer();
  proxy.on('connect', (req, clientSocket, head) => {
    connects.push(req.url);
    const socket = net.connect(upstreamPort, '127.0.0.1', () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) socket.write(head);
      socket.pipe(clientSocket); clientSocket.pipe(socket);
    });
    socket.on('error', () => clientSocket.destroy());
  });
  const proxyPort = await listen(proxy);
  const token = 'egress-proxy-token-123456789012345';
  const gateway = createGateway({
    tlsCa: cert,
    httpsProxy: `http://127.0.0.1:${proxyPort}`,
    dnsLookup: async () => { throw new Error('local DNS must not be used in proxy mode'); },
    users: [{ id: 'owner', token, policy: { allowDynamicServers: true } }],
    servers: [{ id: 'docs', endpoint: 'https://EXAMPLE.test./mcp' },
      { id: 'badport', endpoint: 'https://example.test:8443/mcp' }],
  });
  const port = await listen(gateway.server);
  const call = async (name, args) => (await rpc(port, 'tools/call',
    { name, arguments: args }, bearer(token))).body.result;
  try {
    const search = await call('search_tools', { server_id: 'docs', query: 'read' });
    assert.equal(search.structuredContent.results[0].name, 'read_docs');
    assert.ok(connects.length >= 2);
    assert.ok(connects.every((authority) => authority === 'example.test:443'),
      `CONNECT authority must be normalized, got ${connects}`);
    // Non-443 configured server, metadata and private dynamic targets are
    // refused before any CONNECT reaches the proxy.
    const before = connects.length;
    const badPort = await call('search_tools', { server_id: 'badport', query: 'read' });
    assert.equal(badPort.structuredContent.unavailable_servers, 1);
    for (const endpoint of ['https://169.254.169.254/mcp', 'https://metadata.google.internal/mcp',
      'https://example.test:22/mcp', 'https://10.0.0.1/mcp']) {
      const blocked = await call('add_dynamic_server', { id: 'dyn', endpoint });
      assert.equal(blocked.isError, true, endpoint);
      assert.equal(blocked.structuredContent.error_type, 'INVALID_ENDPOINT', endpoint);
    }
    assert.equal(connects.length, before);
    // Redirects are rejected, never followed to the metadata location.
    redirectTools = true;
    const refreshed = await call('manage_server', { server_id: 'docs', action: 'refresh' });
    assert.equal(refreshed.isError, true);
    assert.ok(connects.every((authority) => authority === 'example.test:443'));
  } finally {
    await close(gateway.server); await close(proxy); await close(upstreamServer);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('durable quotas, noisy-neighbor isolation, audit checkpoints and jobs', async () => {
  const database = new PGliteDatabase(await PGlite.create());
  const key = crypto.randomBytes(32);
  const foundation = await createFoundation(foundationConfigFromEnv({
    MCP_BRIDGE_MODE: 'product', DATABASE_URL: 'postgres://u:p@localhost/db',
    MCP_BRIDGE_MASTER_KEY: key.toString('base64'),
  }), { database });
  const seen = [];
  const docs = upstream('docs', seen);
  const docsPort = await listen(docs);
  let gateway;
  try {
    const { identity, approvals, audit, tenancy } = foundation;
    const bootA = await identity.bootstrap({ slug: 'acme', name: 'Acme', email: 'owner@acme.test' });
    const ownerA = await identity.authenticate(bootA.token);
    const orgB = await identity.createOrganization({ system: true },
      { slug: 'other', name: 'Other', ownerEmail: 'owner@other.test' });
    const ownerB = await identity.authenticate(orgB.token);
    for (const owner of [ownerA, ownerB]) {
      await identity.setGrant(owner, { serverId: 'docs', subjectType: 'role',
        subjectId: 'owner', allowedTools: ['search_docs'], writePolicy: 'require_approval' });
    }
    const digest = (await import('../src/approvals/service.js')).catalogDigestForTool;
    void digest;
    const { catalogDigestForTool } = require('../src/approvals/service');
    const tool = { name: 'search_docs', description: 'Search docs',
      inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } };
    for (const owner of [ownerA, ownerB]) {
      await approvals.setClassification(owner, { serverId: 'docs', toolName: 'search_docs',
        classification: 'read',
        catalogDigest: catalogDigestForTool('docs', tool, `http://127.0.0.1:${docsPort}`) });
    }
    // Tenant A gets a tight tool-call quota via the admin API profile;
    // tenant B keeps defaults. Quotas are durable DB counters.
    gateway = createGateway({
      allowPrivateEndpoints: true, rateLimitMax: 10000, foundation,
      quotas: { tenant: { requests: 1000, tool_calls: 2, catalog_refreshes: 50,
          search_fanout: 100, approvals: 5, oauth_flows: 5, dynamic_servers: 5,
          response_bytes: 10 * 1024 * 1024, cost_units: 10000 },
        user: { requests: 1000, tool_calls: 100, catalog_refreshes: 50,
          search_fanout: 100, approvals: 50, oauth_flows: 50, dynamic_servers: 50,
          response_bytes: 10 * 1024 * 1024, cost_units: 10000 },
        server: { requests: 1000, tool_calls: 100, catalog_refreshes: 50,
          search_fanout: 100, approvals: 50, oauth_flows: 50, dynamic_servers: 50,
          response_bytes: 10 * 1024 * 1024, cost_units: 10000 } },
      egress: { dynamicAllowedOrigins: [`http://127.0.0.1:${docsPort}`] },
      policy: { allowDynamicServers: true },
      servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${docsPort}/mcp` }],
    });
    const port = await listen(gateway.server);
    const sessionA = await initialize(port, bootA.token);
    const sessionB = await initialize(port, orgB.token);
    // Cross-tenant catalog cache: each tenant refreshes its own catalog;
    // a repeat search for A is served from A's cache only.
    const searchA = await meta(port, bootA.token, 'search_tools', { query: 'search' }, sessionA);
    assert.equal(searchA.structuredContent?.results?.[0]?.name, 'search_docs', JSON.stringify(searchA));
    const listAfterA = seen.filter((m) => m === 'tools/list').length;
    await meta(port, orgB.token, 'search_tools', { query: 'search' }, sessionB);
    assert.equal(seen.filter((m) => m === 'tools/list').length, listAfterA + 1);
    await meta(port, bootA.token, 'search_tools', { query: 'search' }, sessionA);
    assert.equal(seen.filter((m) => m === 'tools/list').length, listAfterA + 1);
    // Tenant A exhausts tool_calls; tenant B is unaffected.
    for (let i = 0; i < 2; i += 1) {
      const ok = await meta(port, bootA.token, 'call_tool',
        { server_id: 'docs', tool_name: 'search_docs', arguments: {} }, sessionA);
      assert.equal(ok.isError, false, JSON.stringify(ok));
    }
    const exhausted = await meta(port, bootA.token, 'call_tool',
      { server_id: 'docs', tool_name: 'search_docs', arguments: {} }, sessionA);
    assert.equal(exhausted.isError, true);
    assert.equal(exhausted.structuredContent.error_type, 'QUOTA_EXCEEDED');
    assert.equal(exhausted.structuredContent.metric, 'tool_calls');
    assert.ok(exhausted.structuredContent.retry_after_ms > 0);
    const neighbor = await meta(port, orgB.token, 'call_tool',
      { server_id: 'docs', tool_name: 'search_docs', arguments: {} }, sessionB);
    assert.equal(neighbor.isError, false, JSON.stringify(neighbor));
    // Counters are durable and tenant-scoped in the database.
    const counters = (await database.query(
      "SELECT scope_key, amount FROM quota_counters WHERE metric='tool_calls' ORDER BY scope_key")).rows;
    assert.ok(counters.some((row) => row.scope_key === `tenant:${ownerA.tenantId}` &&
      Number(row.amount) === 2));
    assert.ok(counters.some((row) => row.scope_key === `tenant:${ownerB.tenantId}` &&
      Number(row.amount) === 1));
    // Usage + quota/egress admin API is tenant-scoped and admin-gated.
    const usage = await request(port, 'GET', '/api/v1/quotas', undefined, bearer(bootA.token));
    assert.equal(usage.status, 200);
    assert.equal(usage.body.usage.tenant.tool_calls.used, 2);
    const memberUser = await identity.createUser(ownerA, { email: 'm@acme.test', role: 'member' });
    const memberToken = await identity.createToken(ownerA,
      { userId: memberUser.user.id, scopes: ['mcp:read', 'mcp:call'] });
    assert.equal((await request(port, 'GET', '/api/v1/quotas', undefined,
      bearer(memberToken.token))).status, 403);
    const egressSet = await request(port, 'PUT', '/api/v1/egress-profile',
      { profile: 'public-https', allowedPorts: [443],
        dynamicAllowedOrigins: [`http://127.0.0.1:${docsPort}`] }, bearer(bootA.token));
    assert.equal(egressSet.status, 200, JSON.stringify(egressSet.body));
    const egressB = await request(port, 'GET', '/api/v1/egress-profile', undefined, bearer(orgB.token));
    assert.equal(egressB.body.source, 'default');
    // Dynamic server: allowlisted origin works for the tenant admin,
    // a non-allowlisted origin is denied and audited without the path.
    const canary = 'canary-path-secret-1234567890';
    const dynOk = await meta(port, bootA.token, 'add_dynamic_server',
      { id: 'dyn', endpoint: `http://127.0.0.1:${docsPort}/mcp?token=${canary}` }, sessionA);
    assert.equal(dynOk.isError, false, JSON.stringify(dynOk));
    const dynDenied = await meta(port, bootA.token, 'add_dynamic_server',
      { id: 'dyn2', endpoint: `http://127.0.0.1:9/mcp?token=${canary}` }, sessionA);
    assert.equal(dynDenied.isError, true);
    // Approvals/OAuth-flow metrics exhaust independently at the service.
    const principalA = await identity.authenticate(bootA.token);
    await assert.rejects(
      () => tenancy.consume(principalA, { approvals: 6 }), (e) => e.metric === 'approvals');
    await tenancy.consume(principalA, { approvals: 5, oauth_flows: 5 });
    await assert.rejects(
      () => tenancy.consume(principalA, { oauth_flows: 1 }), (e) => e.metric === 'oauth_flows');
    // Bulkheads: tenant concurrency is isolated per tenant.
    const tight = new TenancyService(database, audit, {
      quotas: { concurrency: { tenant: 1, user: 5, tenantServer: 5, globalServer: 50 } } });
    const releaseA = await tight.acquireUpstreamBulkheads(principalA, 'docs');
    await assert.rejects(() => tight.acquireUpstreamBulkheads(principalA, 'docs'),
      (e) => e.metric === 'concurrency');
    const releaseB = await tight.acquireUpstreamBulkheads(ownerB, 'docs');
    releaseB(); releaseA();
    // Jobs: tenant-scoped listing, payload-tenant mismatch refused.
    const job = await tenancy.enqueueJob(ownerA.tenantId, 'audit.checkpoint', {});
    assert.equal((await tenancy.listJobs(ownerA, {})).length, 1);
    assert.equal((await tenancy.listJobs(ownerB, {})).length, 0);
    await database.query(
      `INSERT INTO background_jobs (id, tenant_id, kind, payload)
       VALUES ($1,$2,'audit.checkpoint',$3::jsonb)`,
      [crypto.randomUUID(), ownerA.tenantId,
        JSON.stringify({ tenant_id: ownerB.tenantId })]);
    const ran = await tenancy.runDueJobs({
      'audit.checkpoint': async () => { await audit.checkpoint(); },
    });
    assert.equal(ran.succeeded, 1, JSON.stringify(await tenancy.listJobs(ownerA, {})));
    assert.equal(ran.failed, 1);
    assert.equal(job.status, 'pending');
    // Audit checkpoint/export/verify + tamper detection.
    const checkpoint = await audit.checkpoint();
    assert.ok(checkpoint.event_count >= 5);
    assert.match(checkpoint.signature, /^[0-9a-f]{64}$/);
    const exported = await audit.exportAudit({});
    assert.equal(exported.chain_complete, true);
    assert.equal(verifyAuditExport(exported, { signingKey: key }).ok, true);
    const tampered = JSON.parse(JSON.stringify(exported));
    tampered.events[0].outcome = tampered.events[0].outcome === 'ok' ? 'error' : 'ok';
    assert.equal(verifyAuditExport(tampered, { signingKey: key }).ok, false);
    const deleted = JSON.parse(JSON.stringify(exported));
    deleted.events.splice(1, 1);
    assert.equal(verifyAuditExport(deleted, { signingKey: key }).ok, false);
    const reordered = JSON.parse(JSON.stringify(exported));
    [reordered.events[0], reordered.events[1]] = [reordered.events[1], reordered.events[0]];
    assert.equal(verifyAuditExport(reordered, { signingKey: key }).ok, false);
    assert.equal(verifyAuditExport(exported, { signingKey: crypto.randomBytes(32) }).ok, false);
    const tenantExport = await request(port, 'GET', '/api/v1/audit/export', undefined,
      bearer(bootA.token));
    assert.equal(tenantExport.status, 200);
    assert.ok(tenantExport.body.events.every((e) => e.tenant_id === ownerA.tenantId));
    assert.equal((await request(port, 'GET', '/api/v1/audit/verify', undefined,
      bearer(bootA.token))).body.ok, true);
    // Secret leakage: tokens/canary never reach counters, jobs or audit.
    const dump = JSON.stringify([
      (await database.query('SELECT * FROM quota_counters')).rows,
      (await database.query('SELECT * FROM background_jobs')).rows,
      (await database.query('SELECT * FROM audit_events')).rows,
      exported,
    ]);
    for (const secret of [bootA.token, orgB.token, memberToken.token, canary]) {
      assert.equal(dump.includes(secret), false, 'secret leaked into tenancy/audit dump');
    }
    const events = (await database.query('SELECT event_type FROM audit_events')).rows
      .map((r) => r.event_type);
    for (const expected of ['tenant_egress.updated', 'dynamic_server_added']) {
      assert.ok(events.includes(expected), `missing audit event ${expected}`);
    }
  } finally {
    if (gateway) await close(gateway.server);
    await close(docs);
    await foundation.close();
  }
});

test('response-byte and search-fanout quotas isolate legacy users', async () => {
  const seen = [];
  const docs = upstream('docs', seen);
  const docsPort = await listen(docs);
  const alice = 'alice-quota-token-1234567890123456';
  const bob = 'bob-quota-token-123456789012345678';
  const gateway = createGateway({
    allowPrivateEndpoints: true, rateLimitMax: 10000,
    users: [{ id: 'alice', token: alice }, { id: 'bob', token: bob }],
    quotas: { user: { requests: 1000, tool_calls: 100, catalog_refreshes: 50,
        search_fanout: 1, approvals: 50, oauth_flows: 50, dynamic_servers: 50,
        response_bytes: 10, cost_units: 10000 },
      tenant: { requests: 1000, tool_calls: 100, catalog_refreshes: 50,
        search_fanout: 100, approvals: 50, oauth_flows: 50, dynamic_servers: 50,
        response_bytes: 10000000, cost_units: 10000 },
      server: { requests: 1000, tool_calls: 100, catalog_refreshes: 50,
        search_fanout: 100, approvals: 50, oauth_flows: 50, dynamic_servers: 50,
        response_bytes: 10000000, cost_units: 10000 } },
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${docsPort}/mcp` }],
  });
  const port = await listen(gateway.server);
  try {
    // First search consumes the fanout unit; catalog bytes then exceed
    // the tiny response-byte budget and the result is withheld.
    const first = await meta(port, alice, 'search_tools', { query: 'search' });
    // Catalog bytes exceed the budget: that server's catalog is withheld
    // (reported unavailable) rather than returned over budget.
    assert.equal(first.structuredContent.unavailable_servers, 1);
    assert.equal(first.structuredContent.results.length, 0);
    const second = await meta(port, alice, 'search_tools', { query: 'search' });
    assert.equal(second.structuredContent.metric, 'search_fanout');
    // Bob has his own buckets: fanout passes, bytes still cap him, and
    // Alice's exhaustion never appears in Bob's usage.
    const bobSearch = await meta(port, bob, 'search_tools', { query: 'search' });
    assert.equal(bobSearch.structuredContent.unavailable_servers, 1);
    assert.deepEqual(normalizeQuotas({}).tenant.requests, 5000);
  } finally {
    await close(gateway.server);
    await close(docs);
  }
});
