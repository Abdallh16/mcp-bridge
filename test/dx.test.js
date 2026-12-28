'use strict';
// Stage 7: Admin API contract (OpenAPI/version/pagination/idempotency/
// ETag), import/export secret exclusion, CLI init/doctor/server-test,
// logical backup/restore drill, and release packaging shape.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync, spawn } = require('node:child_process');
const { PGlite } = require('@electric-sql/pglite');
const { migrate } = require('../src/foundation/migrations');
const { AuditService } = require('../src/foundation/repositories');
const { IdentityService } = require('../src/identity/service');
const { ApprovalService, catalogDigestForTool } = require('../src/approvals/service');
const { SecretCipher } = require('../src/foundation/secrets');
const { OAuthStore } = require('../src/oauth/store');
const { UpstreamCredentialVault } = require('../src/oauth/vault');
const { TenancyService } = require('../src/tenancy/service');
const { createGateway, VERSION } = require('../src/server');
const { buildOpenApi } = require('../src/admin/openapi');
const { exportTenant, importTenant, exportLegacyConfig, validateBundle,
  findInlineSecrets } = require('../src/admin/transfer');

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
const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
const close = (server) => new Promise((resolve) => server.close(resolve));
async function setup() {
  const database = new PGliteDatabase(await PGlite.create());
  assert.deepEqual((await migrate(database)).newlyApplied, [1, 2, 3, 4, 5, 6]);
  const keyring = { activeKeyId: 'test', keys: new Map([['test', crypto.randomBytes(32)]]) };
  const audit = new AuditService(database, { signingKey: keyring.keys.get('test'), signingKeyId: 'test' });
  const identity = new IdentityService(database, audit);
  const approvals = new ApprovalService(database, audit);
  const oauthStore = new OAuthStore(database, new SecretCipher(keyring), audit, identity);
  const vault = new UpstreamCredentialVault(oauthStore, {});
  const tenancy = new TenancyService(database, audit, {});
  return { database, audit, identity, approvals, oauthStore, vault, tenancy, keyring };
}
async function request(port, method, pathname, body, headers = {}) {
  const response = await fetch(`http://127.0.0.1:${port}${pathname}`, {
    method,
    headers: { 'content-type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: response.status, headers: response.headers,
    body: await response.json().catch(() => ({})) };
}

test('admin API contract: openapi, version, pagination, idempotency, ETag', async () => {
  const services = await setup();
  const { database, identity } = services;
  let gateway;
  try {
    const boot = await identity.bootstrap({ slug: 'acme', name: 'Acme', email: 'owner@acme.test' });
    const owner = await identity.authenticate(boot.token);
    for (let i = 0; i < 5; i += 1) {
      await identity.createUser(owner, { email: `user${i}@acme.test`, role: 'member' });
    }
    gateway = createGateway({
      allowPrivateEndpoints: true,
      foundation: { mode: 'product', database, identity, approvals: services.approvals,
        audit: services.audit, oauthStore: services.oauthStore, vault: services.vault,
        tenancy: services.tenancy, logger: { error() {} },
        readiness: async () => ({ ok: true, mode: 'product', database: 'ok' }) },
      rawServers: [{ id: 'docs', name: 'Docs', endpoint: 'https://docs.example.com/mcp?key=should-not-travel',
        headersEnv: { authorization: 'DOCS_MCP_AUTHORIZATION' },
        headers: { authorization: 'Bearer inline-secret-value' } }],
      servers: [{ id: 'docs', endpoint: 'https://docs.example.com/mcp' }],
    });
    const port = await listen(gateway.server);
    const bearer = { authorization: `Bearer ${boot.token}` };

    const version = await request(port, 'GET', '/api/v1/version', undefined, bearer);
    assert.equal(version.status, 200);
    assert.equal(version.body.api_version, 'v1');
    assert.equal(version.body.gateway_version, VERSION);
    assert.equal(version.headers.get('api-version'), 'v1');
    assert.ok(version.body.deprecations.length >= 3);
    const unsupported = await request(port, 'GET', '/api/v2/me', undefined, bearer);
    assert.equal(unsupported.status, 404);
    assert.equal(unsupported.body.error.type, 'API_VERSION_UNSUPPORTED');

    const openapi = await request(port, 'GET', '/api/v1/openapi.json', undefined, bearer);
    assert.equal(openapi.status, 200);
    assert.equal(openapi.body.openapi, '3.1.0');
    for (const required of ['/api/v1/users', '/api/v1/tokens', '/api/v1/export', '/api/v1/import',
      '/api/v1/servers', '/api/v1/quotas', '/api/v1/egress-profile']) {
      assert.ok(openapi.body.paths[required], `openapi missing ${required}`);
    }
    assert.deepEqual(Object.keys(buildOpenApi({}).paths).sort(),
      Object.keys(openapi.body.paths).sort());

    // Servers list is sanitized: env reference travels, inline value/query do not.
    const servers = await request(port, 'GET', '/api/v1/servers', undefined, bearer);
    assert.equal(servers.status, 200);
    assert.equal(servers.body.servers[0].headers_env.authorization, 'DOCS_MCP_AUTHORIZATION');
    assert.equal(JSON.stringify(servers.body).includes('inline-secret-value'), false);
    assert.equal(JSON.stringify(servers.body).includes('should-not-travel'), false);

    // Pagination: stable pages, cursor bound to the list/filter.
    const page1 = await request(port, 'GET', '/api/v1/users?limit=2', undefined, bearer);
    assert.equal(page1.body.users.length, 2);
    assert.equal(page1.body.pagination.total, 6);
    assert.ok(page1.body.pagination.next_cursor);
    const page2 = await request(port, 'GET',
      `/api/v1/users?limit=2&cursor=${encodeURIComponent(page1.body.pagination.next_cursor)}`,
      undefined, bearer);
    assert.equal(page2.body.users.length, 2);
    const ids = new Set([...page1.body.users, ...page2.body.users].map((row) => row.user.id));
    assert.equal(ids.size, 4);
    const wrongList = await request(port, 'GET',
      `/api/v1/tokens?cursor=${encodeURIComponent(page1.body.pagination.next_cursor)}`,
      undefined, bearer);
    assert.equal(wrongList.status, 400);
    assert.equal((await request(port, 'GET', '/api/v1/users?limit=0', undefined, bearer)).status, 400);
    assert.equal((await request(port, 'GET', '/api/v1/users?limit=9999', undefined, bearer)).status, 400);

    // Idempotency: replay returns the stored response without re-executing.
    const create = { email: 'idem@acme.test', role: 'member' };
    const first = await request(port, 'POST', '/api/v1/users', create,
      { ...bearer, 'idempotency-key': 'create-idem-1' });
    assert.equal(first.status, 201);
    const replay = await request(port, 'POST', '/api/v1/users', create,
      { ...bearer, 'idempotency-key': 'create-idem-1' });
    assert.equal(replay.status, 201);
    assert.equal(replay.headers.get('idempotency-replayed'), 'true');
    assert.equal(replay.body.user.id, first.body.user.id);
    const reused = await request(port, 'POST', '/api/v1/users',
      { email: 'other@acme.test', role: 'member' },
      { ...bearer, 'idempotency-key': 'create-idem-1' });
    assert.equal(reused.status, 422);
    assert.equal(reused.body.error.type, 'IDEMPOTENCY_KEY_REUSED');
    // A failed request does not burn the key.
    const failed = await request(port, 'POST', '/api/v1/users',
      { email: 'not-an-email', role: 'member' },
      { ...bearer, 'idempotency-key': 'create-idem-2' });
    assert.ok(failed.status >= 400);
    const retried = await request(port, 'POST', '/api/v1/users',
      { email: 'fixed@acme.test', role: 'member' },
      { ...bearer, 'idempotency-key': 'create-idem-2' });
    assert.equal(retried.status, 201);
    // Secret-issuing endpoints refuse Idempotency-Key instead of storing secrets.
    const secretRefused = await request(port, 'POST', '/api/v1/tokens',
      { name: 'x', scopes: ['mcp:read'] }, { ...bearer, 'idempotency-key': 'tok-1' });
    assert.equal(secretRefused.status, 400);
    assert.equal(secretRefused.body.error.type, 'IDEMPOTENCY_NOT_SUPPORTED');
    const stored = await database.query(
      'SELECT response_body::text AS body FROM admin_idempotency_keys');
    assert.equal(stored.rows.some((row) => row.body.includes(boot.token)), false);

    // Optimistic concurrency on quotas/egress and membership.
    const quotas = await request(port, 'GET', '/api/v1/quotas', undefined, bearer);
    const etag = quotas.headers.get('etag');
    assert.match(etag, /^"[0-9a-f]{64}"$/);
    const stale = await request(port, 'PUT', '/api/v1/quotas',
      { tenant: { requests: 10 } }, { ...bearer, 'if-match': '"deadbeef"' });
    assert.equal(stale.status, 412);
    const updated = await request(port, 'PUT', '/api/v1/quotas',
      { tenant: { requests: 1234 } }, { ...bearer, 'if-match': etag });
    assert.equal(updated.status, 200);
    assert.notEqual(updated.headers.get('etag'), etag);
    const egress = await request(port, 'GET', '/api/v1/egress-profile', undefined, bearer);
    assert.match(egress.headers.get('etag'), /^"[0-9a-f]{64}"$/);
    const users = await request(port, 'GET', '/api/v1/users?limit=200', undefined, bearer);
    const member = users.body.users.find((row) => row.user.email === 'user0@acme.test');
    const badPatch = await request(port, 'PATCH', `/api/v1/users/${member.user.id}`,
      { role: 'readonly' }, { ...bearer, 'if-match': '"deadbeef"' });
    assert.equal(badPatch.status, 412);

    // Export/import through the API: bundle carries no secrets.
    const exported = await request(port, 'GET', '/api/v1/export', undefined, bearer);
    assert.equal(exported.status, 200);
    assert.equal(exported.body.format, 'mcp-bridge.export/v1');
    assert.equal(exported.body.secrets_included, false);
    assert.equal(JSON.stringify(exported.body).includes(boot.token), false);
    assert.equal(JSON.stringify(exported.body).includes('inline-secret-value'), false);
    assert.deepEqual(findInlineSecrets(exported.body), []);
    const dryRun = await request(port, 'POST', '/api/v1/import?dry_run=1',
      exported.body, bearer);
    assert.equal(dryRun.status, 200);
    assert.equal(dryRun.body.dry_run, true);
    assert.ok(dryRun.body.users.skip_existing.includes('owner@acme.test'));
  } finally {
    if (gateway) await close(gateway.server);
    await database.close();
  }
});

test('import/export: secret exclusion, tenant/egress validation, restore drill', async () => {
  const services = await setup();
  const { database, identity, approvals, tenancy } = services;
  try {
    const boot = await identity.bootstrap({ slug: 'acme', name: 'Acme', email: 'owner@acme.test' });
    const owner = await identity.authenticate(boot.token);
    const member = await identity.createUser(owner, { email: 'member@acme.test', role: 'member' });
    await identity.setGrant(owner, { serverId: 'docs', subjectType: 'user',
      subjectId: member.user.id, allowedTools: ['search_*'], writePolicy: 'require_approval' });
    await identity.setGrant(owner, { serverId: 'docs', subjectType: 'role',
      subjectId: 'member', writePolicy: 'deny' });
    const digest = 'a'.repeat(64);
    await approvals.setClassification(owner, { serverId: 'docs', toolName: 'search_docs',
      classification: 'read', catalogDigest: digest });
    await tenancy.setTenantQuotas(owner, { tenant: { requests: 777 } });
    await services.oauthStore.createClient(owner, { clientId: 'chat-client', name: 'Chat',
      redirectUris: ['https://client.example.com/cb'], scopes: ['openid', 'mcp:read'],
      tokenEndpointAuthMethod: 'client_secret_basic' });

    const bundle = await exportTenant(services, owner, {
      servers: [{ id: 'docs', endpoint: 'https://docs.example.com/mcp',
        headersEnv: { authorization: 'DOCS_MCP_AUTHORIZATION' } }],
      gatewayVersion: VERSION,
    });
    const serialized = JSON.stringify(bundle);
    assert.equal(serialized.includes(boot.token), false);
    assert.equal(serialized.includes('token_hash'), false);
    assert.deepEqual(findInlineSecrets(bundle), []);
    assert.equal(bundle.oauth_clients[0].secret_exported, false);
    assert.equal(bundle.server_grants.find((g) => g.subject_type === 'user').subject_email,
      'member@acme.test');

    // Validation refuses smuggled secrets, private egress and bad refs.
    assert.throws(() => validateBundle({ ...bundle,
      users: [{ email: 'x@acme.test', role: 'member', token: 'plaintext-token' }] }),
    /inline secret/);
    assert.throws(() => validateBundle({ ...bundle, secrets_included: true }), /secrets_included/);
    assert.throws(() => validateBundle({ ...bundle,
      servers: [{ id: 'evil', endpoint: 'https://169.254.169.254/mcp' }] }), /egress/);
    assert.throws(() => validateBundle({ ...bundle,
      egress: { profile: 'allowlisted', allowedOrigins: ['https://other.example.com'] } }), /egress/);
    assert.throws(() => validateBundle({ ...bundle,
      servers: [{ id: 'docs', endpoint: 'https://docs.example.com/mcp',
        headers_env: { authorization: 'not an env name!' } }] }), /environment variable/);

    // Restore drill: fresh tenant, mismatch refused, explicit override works.
    const restored = await identity.createOrganization({ system: true },
      { slug: 'acme-restored', name: 'Acme Restored', ownerEmail: 'owner@acme.test' });
    const restoredOwner = await identity.authenticate(restored.token);
    const operator = { system: true, tenantId: restoredOwner.tenantId }; // CLI restore actor
    await assert.rejects(importTenant(services, operator, bundle, {}),
      (error) => error.code === 'TENANT_MISMATCH');
    const dry = await importTenant(services, operator, bundle,
      { dryRun: true, allowOrgMismatch: true });
    assert.ok(dry.users.create.includes('member@acme.test'));
    const plan = await importTenant(services, operator, bundle,
      { allowOrgMismatch: true });
    assert.ok(plan.users.created.includes('member@acme.test'));
    const restoredUsers = await identity.listUsers(restoredOwner);
    assert.ok(restoredUsers.some((row) => row.user.email === 'member@acme.test'));
    const restoredGrants = await identity.listGrants(restoredOwner);
    assert.ok(restoredGrants.some((g) => g.server_id === 'docs' &&
      g.subject_type === 'role' && g.subject_id === 'member' && g.write_policy === 'deny'));
    const restoredClassifications = await approvals.listClassifications(restoredOwner, {});
    assert.equal(restoredClassifications[0].classification, 'read');
    assert.equal((await tenancy.profileFor(restoredOwner.tenantId)).quotas.tenant.requests, 777);
    // Same-deployment restore: the client_id already exists globally, so
    // it is skipped (a fresh deployment recreates it with a new secret
    // shown once to the importer; the old secret never travels).
    assert.deepEqual(plan.oauth_clients.created, []);
    assert.deepEqual(plan.oauth_clients.skipped_existing, ['chat-client']);
    // Re-import is a no-op for users/clients.
    const again = await importTenant(services, operator, bundle,
      { allowOrgMismatch: true });
    assert.deepEqual(again.users.created, []);
    assert.deepEqual(again.oauth_clients.skipped_existing, ['chat-client']);

    // Legacy config export strips user tokens and inline headers.
    const legacy = exportLegacyConfig({
      users: [{ id: 'alice', token: 'legacy-plaintext-token-123456' }],
      servers: [{ id: 'docs', endpoint: 'https://docs.example.com/mcp',
        headersEnv: { authorization: 'DOCS_MCP_AUTHORIZATION' } }],
    });
    assert.equal(JSON.stringify(legacy).includes('legacy-plaintext-token'), false);
    assert.equal(legacy.users[0].token_exported, false);
  } finally { await database.close(); }
});

test('CLI: init, doctor, server test, backup/restore guidance', async () => {
  const cli = path.join(__dirname, '..', 'scripts', 'cli.js');
  const run = (args, env = {}) => spawnSync(process.execPath, [cli, ...args],
    { encoding: 'utf8', env: { ...process.env, ...env } });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-bridge-cli-'));
  const upstream = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const payload = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    if (payload.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    let result = {};
    if (payload.method === 'initialize') {
      result = { protocolVersion: payload.params.protocolVersion,
        capabilities: { tools: {} }, serverInfo: { name: 'cli-upstream', version: '1' } };
    }
    if (payload.method === 'tools/list') {
      result = { tools: [
        { name: 'search_docs', description: 'Search', inputSchema: { type: 'object' },
          annotations: { readOnlyHint: true } },
        { name: 'delete_doc', description: 'Delete', inputSchema: { type: 'object' },
          annotations: { destructiveHint: true } },
        { name: 'frobnicate', description: 'Mystery', inputSchema: { type: 'object' } },
      ] };
    }
    res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'cli-session' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: payload.id, result }));
  });
  const upstreamPort = await listen(upstream);
  try {
    // init legacy + product, 0600, no overwrite, master key never printed.
    const legacy = run(['init', '--mode', 'legacy', '--dir', path.join(dir, 'legacy')]);
    assert.equal(legacy.status, 0, legacy.stderr);
    const legacyConfig = path.join(dir, 'legacy', 'mcp-bridge.config.json');
    assert.equal(fs.statSync(legacyConfig).mode & 0o777, 0o600);
    assert.equal(run(['init', '--mode', 'legacy', '--dir', path.join(dir, 'legacy')]).status, 1);
    const product = run(['init', '--mode', 'product', '--dir', path.join(dir, 'product')]);
    assert.equal(product.status, 0, product.stderr);
    const envLocal = fs.readFileSync(path.join(dir, 'product', '.env.local'), 'utf8');
    const masterKey = /MCP_BRIDGE_MASTER_KEY=(.+)/.exec(envLocal)[1];
    assert.ok(masterKey.length >= 40);
    assert.equal(product.stdout.includes(masterKey), false);

    // doctor: missing secret reference fails by name, values never shown.
    const configPath = path.join(dir, 'config.json');
    fs.writeFileSync(configPath, JSON.stringify({
      policy: { writePolicy: 'require_approval' },
      users: [{ id: 'owner', token: 'doctor-owner-token-1234567890' }],
      servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upstreamPort}/mcp`,
        headersEnv: { authorization: 'MISSING_DOCS_SECRET_XYZ' } }],
    }), { mode: 0o600 });
    const doctor = run(['doctor', '--config', configPath],
      { MCP_BRIDGE_CONFIG: configPath, NODE_ENV: 'development' });
    assert.equal(doctor.status, 1);
    assert.match(doctor.stdout, /MISSING_DOCS_SECRET_XYZ/);
    assert.equal(doctor.stdout.includes('doctor-owner-token'), false);
    const doctorOk = run(['doctor', '--config', configPath],
      { MCP_BRIDGE_CONFIG: configPath, NODE_ENV: 'development',
        MISSING_DOCS_SECRET_XYZ: 'Bearer doctor-secret-value' });
    assert.equal(doctorOk.status, 0, doctorOk.stdout);
    assert.equal(doctorOk.stdout.includes('doctor-secret-value'), false);

    // server list/test with classification suggestions + gateway-matching digests.
    const list = run(['server', 'list', '--config', configPath]);
    assert.equal(JSON.parse(list.stdout).servers[0].headers_env.authorization,
      'MISSING_DOCS_SECRET_XYZ');
    // Async spawn: the mock upstream lives in this process, so a blocking
    // spawnSync would starve it and the probe would time out.
    const probe = await new Promise((resolve) => {
      const child = spawn(process.execPath,
        [cli, 'server', 'test', '--server', 'docs', '--config', configPath, '--allow-private'],
        { env: { ...process.env, MISSING_DOCS_SECRET_XYZ: 'Bearer doctor-secret-value' } });
      let stdout = ''; let stderr = '';
      child.stdout.on('data', (chunk) => { stdout += chunk; });
      child.stderr.on('data', (chunk) => { stderr += chunk; });
      child.on('close', (status) => resolve({ status, stdout, stderr }));
    });
    assert.equal(probe.status, 0, probe.stderr);
    const probeBody = JSON.parse(probe.stdout);
    assert.equal(probeBody.ok, true);
    assert.equal(probeBody.tool_count, 3);
    const byName = Object.fromEntries(probeBody.tools.map((tool) => [tool.name, tool]));
    assert.equal(byName.search_docs.suggested, 'read');
    assert.equal(byName.delete_doc.suggested, 'destructive');
    assert.equal(byName.frobnicate.suggested, 'unknown');
    assert.equal(byName.search_docs.catalog_digest, catalogDigestForTool('docs',
      { name: 'search_docs', description: 'Search', inputSchema: { type: 'object' },
        annotations: { readOnlyHint: true } }, `http://127.0.0.1:${upstreamPort}`));
    assert.equal(probe.stdout.includes('doctor-secret-value'), false);

    // Backup/restore guidance paths are explicit and non-destructive.
    const physical = run(['backup', '--physical', '--out', path.join(dir, 'dump.custom')]);
    assert.ok([0, 2].includes(physical.status));
    assert.match(physical.stdout, /master keyring/);
    const restoreGuard = run(['restore', '--physical', '--file', path.join(dir, 'dump.custom')]);
    assert.equal(restoreGuard.status, 2);
    assert.match(restoreGuard.stdout, /--yes/);
    const version = run(['version']);
    assert.equal(JSON.parse(version.stdout).gateway_version, VERSION);
    assert.equal(JSON.parse(version.stdout).schema_version, 6);
  } finally {
    await close(upstream);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('release packaging: version sync, pack allowlist, docker/compose, examples', () => {
  const root = path.join(__dirname, '..');
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.version, VERSION);
  assert.equal(pkg.license, 'MIT');
  assert.equal(pkg.bin['mcp-bridge'], 'scripts/cli.js');
  assert.ok(pkg.devDependencies['@modelcontextprotocol/sdk']);
  assert.equal(pkg.dependencies['@modelcontextprotocol/sdk'], undefined);

  const pack = JSON.parse(execFileSync('npm', ['pack', '--dry-run', '--json'],
    { cwd: root, encoding: 'utf8' }))[0];
  const packed = pack.files.map((file) => file.path);
  for (const required of ['index.js', 'src/server.js', 'src/admin/transfer.js',
    'scripts/cli.js', 'Dockerfile', 'docker-compose.yml', 'docs/OPERATIONS.md',
    'examples/cursor/mcp.json']) {
    assert.ok(packed.includes(required), `pack missing ${required}`);
  }
  for (const forbidden of packed) {
    assert.ok(!forbidden.startsWith('test/'), `pack leaks ${forbidden}`);
    assert.ok(!forbidden.includes('.env.local'), `pack leaks ${forbidden}`);
    assert.ok(forbidden !== 'mcp-bridge.config.json', 'pack leaks operator config');
  }

  const dockerfile = fs.readFileSync(path.join(root, 'Dockerfile'), 'utf8');
  assert.match(dockerfile, /npm ci --omit=dev/);
  assert.match(dockerfile, /USER mcpbridge/);
  assert.match(dockerfile, /HEALTHCHECK/);
  const compose = fs.readFileSync(path.join(root, 'docker-compose.yml'), 'utf8');
  assert.match(compose, /POSTGRES_PASSWORD: \$\{POSTGRES_PASSWORD:\?/);
  assert.match(compose, /MCP_BRIDGE_MASTER_KEY: \$\{MCP_BRIDGE_MASTER_KEY:\?/);
  assert.doesNotMatch(compose, /POSTGRES_PASSWORD: [a-z0-9]/i);
  assert.match(compose, /127\.0\.0\.1:/);

  for (const example of ['examples/claude-code/mcp.json', 'examples/cursor/mcp.json',
    'examples/chatgpt/protocol-flow.json']) {
    const text = fs.readFileSync(path.join(root, example), 'utf8');
    JSON.parse(text);
    assert.doesNotMatch(text, /mb_[0-9a-f]{32}_/);
  }
  const changelog = fs.readFileSync(path.join(root, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, new RegExp(VERSION.replaceAll('.', '\\.')));
});
