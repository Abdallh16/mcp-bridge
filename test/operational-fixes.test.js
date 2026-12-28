'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { createGateway, configFromEnv, normalizePolicy } = require('../src/server');
const { pgEnvFromDatabaseUrl, pgEnvFromEnv } = require('../src/foundation/pg-env');

const root = path.join(__dirname, '..');
const read = (name) => fs.readFileSync(path.join(root, name), 'utf8');
const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
const close = (s) => new Promise((r) => s.close(r));
async function rpc(port, name, args, token) {
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
  return (await res.json()).result;
}
function upstream() {
  const seen = [];
  const server = http.createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const p = JSON.parse(Buffer.concat(chunks).toString() || '{}'); seen.push(p);
    if (p.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    let result;
    if (p.method === 'initialize') result = { protocolVersion: p.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'legacy-up', version: '1' } };
    else if (p.method === 'tools/list') result = { tools: [{ name: 'mutate', description: 'Unannotated mutation', inputSchema: { type: 'object' } }] };
    else if (p.method === 'tools/call') result = { content: [{ type: 'text', text: 'mutated' }], isError: false };
    else { res.writeHead(400, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, error: { code: -32601, message: 'no' } })); }
    res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'up-1' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, result }));
  });
  return { server, seen };
}
const TOKENS = { alice: 'alice-token-12345678901234567890', bob: 'bob-token-1234567890123456789012', carol: 'carol-token-12345678901234567890' };

test('legacy writePolicy normalization is idempotent through config file path', async () => {
  assert.equal(normalizePolicy(normalizePolicy({})).writePolicyExplicit, false);
  assert.equal(normalizePolicy(normalizePolicy({ writePolicy: 'allow' })).writePolicyExplicit, true);
  const up = upstream(); const upPort = await listen(up.server);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-legacy-policy-'));
  const configPath = path.join(dir, 'config.json');
  const writeConfig = (config) => fs.writeFileSync(configPath, JSON.stringify(config));
  const serverDef = (policy) => ({ id: 'up', endpoint: `http://127.0.0.1:${upPort}/mcp`, ...(policy ? { policy } : {}) });
  try {
    // User allow + no server policy (the proven defect) executes; explicit
    // user confirm/deny still deny and never reach the upstream.
    writeConfig({ users: [
      { id: 'alice', token: TOKENS.alice, policy: { writePolicy: 'allow' } },
      { id: 'bob', token: TOKENS.bob, policy: { writePolicy: 'confirm' } },
      { id: 'carol', token: TOKENS.carol, policy: { writePolicy: 'deny' } },
    ], servers: [serverDef()] });
    let cfg = configFromEnv({ NODE_ENV: 'production', MCP_BRIDGE_CONFIG: configPath });
    let gw = createGateway({ ...cfg, allowPrivateEndpoints: true });
    let port = await listen(gw.server);
    try {
      const allowed = await rpc(port, 'call_tool', { server_id: 'up', tool_name: 'mutate', arguments: {} }, TOKENS.alice);
      assert.equal(allowed.content[0].text, 'mutated');
      for (const token of [TOKENS.bob, TOKENS.carol]) {
        const blocked = await rpc(port, 'call_tool', { server_id: 'up', tool_name: 'mutate', arguments: {} }, token);
        assert.equal(blocked.structuredContent.error_type, 'POLICY_DENIED');
      }
      assert.equal(up.seen.filter((p) => p.method === 'tools/call').length, 1);
    } finally { await close(gw.server); }
    // Global allow + user without policy executes.
    writeConfig({ policy: { writePolicy: 'allow' },
      users: [{ id: 'alice', token: TOKENS.alice }], servers: [serverDef()] });
    cfg = configFromEnv({ NODE_ENV: 'production', MCP_BRIDGE_CONFIG: configPath });
    gw = createGateway({ ...cfg, allowPrivateEndpoints: true });
    port = await listen(gw.server);
    try {
      const allowed = await rpc(port, 'call_tool', { server_id: 'up', tool_name: 'mutate', arguments: {} }, TOKENS.alice);
      assert.equal(allowed.content[0].text, 'mutated');
    } finally { await close(gw.server); }
    // Explicit server confirm still vetoes user allow.
    writeConfig({ users: [{ id: 'alice', token: TOKENS.alice, policy: { writePolicy: 'allow' } }],
      servers: [serverDef({ writePolicy: 'confirm' })] });
    cfg = configFromEnv({ NODE_ENV: 'production', MCP_BRIDGE_CONFIG: configPath });
    gw = createGateway({ ...cfg, allowPrivateEndpoints: true });
    port = await listen(gw.server);
    try {
      const blocked = await rpc(port, 'call_tool', { server_id: 'up', tool_name: 'mutate', arguments: {} }, TOKENS.alice);
      assert.equal(blocked.structuredContent.error_type, 'POLICY_DENIED');
    } finally { await close(gw.server); }
  } finally { await close(up.server); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('physical backup connection uses libpq env, never password in argv', () => {
  const { env, database } = pgEnvFromDatabaseUrl(
    'postgres://user%40corp:p%40ss%3Aword@db.example.com:5433/mcp%20bridge?sslmode=verify-full&connect_timeout=7',
    { PATH: '/usr/bin', PGPASSWORD: 'stale', PGHOST: 'stale' });
  assert.equal(database, 'mcp bridge');
  assert.equal(env.PGHOST, 'db.example.com');
  assert.equal(env.PGPORT, '5433');
  assert.equal(env.PGUSER, 'user@corp');
  assert.equal(env.PGPASSWORD, 'p@ss:word');
  assert.equal(env.PGSSLMODE, 'verify-full');
  assert.equal(env.PGCONNECT_TIMEOUT, '7');
  const cli = read('scripts/cli.js');
  assert.doesNotMatch(cli, /, process\.env\.DATABASE_URL\]/);
  assert.doesNotMatch(cli, /--dbname=\$\{process\.env\.DATABASE_URL\}/);
  assert.match(cli, /pgEnvFromEnv\(process\.env\)/);
  assert.throws(() => pgEnvFromDatabaseUrl('mysql://u:p@h/db'), /postgres/);
  // Child env is allowlisted: no DATABASE_URL, master key or stale PG*.
  const child = pgEnvFromDatabaseUrl(
    'postgres://u:changeme@localhost/app?sslmode=verify-full&sslrootcert=/tmp/ca.pem&channel_binding=require',
    { PATH: '/usr/bin', DATABASE_URL: 'postgres://u:changeme@localhost/db',
      MCP_BRIDGE_MASTER_KEY: 'master-secret', PGPASSFILE: '/tmp/pgpass',
      PGSERVICE: 'svc', PGSSLCERT: '/tmp/stale', OAUTH_CLIENT_SECRET: 'oauth-secret' });
  assert.equal(child.env.PATH, '/usr/bin');
  assert.equal(child.env.PGSSLROOTCERT, '/tmp/ca.pem');
  assert.equal(child.env.PGCHANNELBINDING, 'require');
  for (const leaked of ['DATABASE_URL', 'MCP_BRIDGE_MASTER_KEY', 'PGPASSFILE',
    'PGSERVICE', 'PGSSLCERT', 'OAUTH_CLIENT_SECRET']) {
    assert.equal(child.env[leaked], undefined, `${leaked} must not reach pg tools`);
  }
  // Unsupported parameters are rejected by name, never silently dropped;
  // the secret value is not echoed.
  assert.throws(() => pgEnvFromDatabaseUrl('postgres://u:changeme@localhost/db?passfile=/tmp/secret'),
    (e) => /passfile/.test(e.message) && !e.message.includes('/tmp/secret'));
  assert.throws(() => pgEnvFromDatabaseUrl('postgres://u:changeme@localhost/db?options=-c%20role%3Dadmin'),
    /options/);
  assert.equal(pgEnvFromDatabaseUrl(
    'postgres://u:changeme@localhost/db?options=-c%20search_path%3Dapp').env.PGOPTIONS,
    '-c search_path=app');
  // IPv6, socket and multi-host forms.
  assert.equal(pgEnvFromDatabaseUrl('postgres://u:changeme@[::1]:5433/db').env.PGHOST, '::1');
  assert.equal(pgEnvFromDatabaseUrl('postgres://u:changeme@[::1]:5433/db').env.PGPORT, '5433');
  assert.equal(pgEnvFromDatabaseUrl('postgres://u:changeme@/db?host=/var/run/postgresql').env.PGHOST,
    '/var/run/postgresql');
  const multi = pgEnvFromDatabaseUrl('postgres://u:changeme@localhost:5432,127.0.0.1:5433/db');
  assert.equal(multi.env.PGHOST, 'localhost,127.0.0.1');
  assert.equal(multi.env.PGPORT, '5432,5433');
  assert.throws(() => pgEnvFromDatabaseUrl('postgres://u:p%zz@localhost/db'), /percent-encoding/);
  // Component form (Compose): arbitrary password, no URL interpolation.
  const components = pgEnvFromEnv({ PATH: '/usr/bin', DATABASE_HOST: 'postgres',
    DATABASE_PORT: '5432', DATABASE_USER: 'mcp_bridge',
    DATABASE_PASSWORD: 'p@ss:word/with?chars', DATABASE_NAME: 'mcp_bridge',
    MCP_BRIDGE_MASTER_KEY: 'master-secret' });
  assert.equal(components.env.PGPASSWORD, 'p@ss:word/with?chars');
  assert.equal(components.env.MCP_BRIDGE_MASTER_KEY, undefined);
});

test('compose from-scratch path is safe and self-contained', () => {
  const compose = read('docker-compose.yml');
  const scaled = read('docker-compose.scaled.yml');
  const envExample = read('.env.example');
  const dockerfile = read('Dockerfile');
  for (const name of ['POSTGRES_PASSWORD', 'MCP_BRIDGE_MASTER_KEY', 'REDIS_PASSWORD']) {
    assert.match(envExample, new RegExp(`^${name}=$`, 'm'), `${name} must be present and empty in .env.example`);
  }
  assert.match(envExample, /openssl rand -hex 32/);
  assert.match(envExample, /openssl rand -base64 32/);
  assert.doesNotMatch(compose, /\.\/mcp-bridge\.config\.json:\/app/);
  assert.match(compose, /MCP_BRIDGE_CONFIG_JSON:.*require_approval/);
  assert.match(compose, /stop_grace_period: 30s/);
  assert.match(compose, /\/health\/ready/);
  assert.match(scaled, /MCP_BRIDGE_SCALING_MODE: scaled/);
  // Redis password never in redis-server argv; Redis only in scaled file.
  assert.doesNotMatch(scaled, /--requirepass/);
  assert.match(scaled, /requirepass %s/);
  assert.doesNotMatch(compose, /^  redis:/m);
  assert.match(scaled, /^  redis:/m);
  assert.match(scaled, /redis:\s*\n\s+condition: service_healthy/);
  assert.match(compose, /DATABASE_HOST: postgres/);
  assert.doesNotMatch(compose, /DATABASE_URL: postgres:\/\//);
  assert.match(compose, /cap_drop: \["ALL"\]/);
  assert.match(compose, /no-new-privileges:true/);
  assert.match(compose, /internal: true/);
  assert.match(compose, /\/health\/live/);
  assert.match(dockerfile, /postgresql-client-16/);
  assert.match(dockerfile, /B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8/);
  assert.match(dockerfile, /\/health\/live/);
});
