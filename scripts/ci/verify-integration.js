'use strict';
/*
 * Release-candidate integration verification for CI.
 *
 * Builds nothing itself (CI builds the image first); orchestrates real
 * PostgreSQL, Redis and gateway containers on an isolated Docker network,
 * exercises product mode end to end, performs a physical pg_dump/pg_restore
 * into a second database, then runs outage/revocation/shutdown drills.
 * Every credential is generated per run and never written to evidence.
 */
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const IMAGE = process.env.MCP_BRIDGE_CI_IMAGE || 'mcp-bridge:ci';
const POSTGRES_IMAGE = process.env.MCP_BRIDGE_CI_POSTGRES_IMAGE || 'postgres:16-bookworm';
const REDIS_IMAGE = process.env.MCP_BRIDGE_CI_REDIS_IMAGE || 'redis:7-bookworm';
const EVIDENCE_DIR = process.env.MCP_BRIDGE_CI_EVIDENCE_DIR || 'ci-evidence';
const suffix = `${process.pid}-${crypto.randomBytes(3).toString('hex')}`;
const network = `mcp-bridge-ci-${suffix}`;
const pgName = `mcp-bridge-ci-pg-${suffix}`;
const redisName = `mcp-bridge-ci-redis-${suffix}`;
const gwName = `mcp-bridge-ci-gw-${suffix}`;
const gw2Name = `mcp-bridge-ci-gw2-${suffix}`;
const pgPassword = crypto.randomBytes(24).toString('base64url');
const masterKey = crypto.randomBytes(32).toString('base64');
const canary = `ci-canary-${crypto.randomBytes(18).toString('base64url')}`;
const evidence = { started_at: new Date().toISOString(), image: IMAGE, steps: [] };
let failures = 0;

function redact(text) {
  return String(text || '')
    .split(pgPassword).join('[redacted]')
    .split(masterKey).join('[redacted]')
    .split(canary).join('[redacted]')
    .replace(/mb_[0-9a-f]{32}_[A-Za-z0-9_-]+/g, '[redacted-token]');
}
function run(command, args, { input, allowFail = false, timeoutMs = 120000 } = {}) {
  const result = spawnSync(command, args, {
    input, timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024,
  });
  const stdout = result.stdout ? result.stdout.toString('utf8') : '';
  const stderr = result.stderr ? result.stderr.toString('utf8') : '';
  if (!allowFail && result.status !== 0) {
    throw new Error(`${command} ${args.slice(0, 4).join(' ')} failed (${result.status}): ${redact(stderr || stdout).slice(0, 2000)}`);
  }
  return { status: result.status, stdout, stderr, stdoutBuffer: result.stdout || Buffer.alloc(0) };
}
const docker = (args, options) => run('docker', args, options);
async function step(name, fn) {
  const started = Date.now();
  try {
    const detail = await fn();
    evidence.steps.push({ name, ok: true, ms: Date.now() - started, ...(detail ? { detail } : {}) });
    console.log(`PASS ${name} (${Date.now() - started}ms)`);
    return detail;
  } catch (error) {
    failures += 1;
    evidence.steps.push({ name, ok: false, ms: Date.now() - started, error: redact(error.message).slice(0, 2000) });
    console.error(`FAIL ${name}: ${redact(error.message)}`);
    throw error;
  }
}
function assert(condition, message) { if (!condition) throw new Error(message); }
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(label, fn, timeoutMs = 90000) {
  const deadline = Date.now() + timeoutMs;
  let lastError;
  while (Date.now() < deadline) {
    try { const value = await fn(); if (value) return value; } catch (error) { lastError = error; }
    await sleep(1000);
  }
  throw new Error(`Timed out waiting for ${label}${lastError ? `: ${redact(lastError.message)}` : ''}`);
}
function gatewayEnv(database) {
  const databaseUrl = new URL('postgres://postgres:5432/');
  databaseUrl.username = 'mcp_bridge';
  databaseUrl.password = pgPassword;
  databaseUrl.pathname = `/${database}`;
  return [
    '-e', 'NODE_ENV=production', '-e', 'HOST=0.0.0.0', '-e', 'PORT=10000',
    '-e', 'MCP_BRIDGE_MODE=product',
    '-e', `DATABASE_URL=${databaseUrl.toString()}`,
    '-e', 'MCP_BRIDGE_DATABASE_SSL=disable',
    '-e', `MCP_BRIDGE_MASTER_KEY=${masterKey}`,
    '-e', 'MCP_BRIDGE_CONFIG_JSON={"servers":[],"policy":{"allowDynamicServers":false,"writePolicy":"require_approval"}}',
    '-e', 'MCP_BRIDGE_SCALING_MODE=scaled',
    '-e', 'MCP_BRIDGE_REDIS_URL=redis://redis:6379/0',
    '-e', 'MCP_BRIDGE_REDIS_ALLOW_PLAINTEXT=true',
    '-e', `MCP_BRIDGE_REDIS_PREFIX=ci-${suffix}`,
    '-e', 'MCP_BRIDGE_DRAIN_PROPAGATION_MS=100',
    '-e', 'MCP_BRIDGE_AUDIT_STDOUT=false',
  ];
}
function admin(database, args) {
  const result = docker(['run', '--rm', '--network', network, ...gatewayEnv(database),
    IMAGE, 'node', 'scripts/admin.js', ...args]);
  return JSON.parse(result.stdout);
}
function startGateway(name, database) {
  docker(['run', '-d', '--name', name, '--network', network,
    '-p', '127.0.0.1::10000', ...gatewayEnv(database), IMAGE]);
  const portText = docker(['port', name, '10000/tcp']).stdout.trim();
  const port = Number(portText.split(':').pop());
  assert(Number.isInteger(port) && port > 0, `Could not resolve gateway port from ${portText}`);
  return `http://127.0.0.1:${port}`;
}
async function request(base, method, route, { token, session, body } = {}) {
  const headers = { 'content-type': 'application/json' };
  if (token) headers.authorization = `Bearer ${token}`;
  if (session) {
    headers['mcp-session-id'] = session;
    headers['mcp-protocol-version'] = '2025-06-18';
  }
  const response = await fetch(`${base}${route}`, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let parsed = null;
  try { parsed = text ? JSON.parse(text) : null; } catch { parsed = { raw: text.slice(0, 500) }; }
  return { status: response.status, headers: response.headers, body: parsed };
}
const rpc = (base, method, params, options = {}, id = 1) =>
  request(base, 'POST', '/mcp', { ...options, body: { jsonrpc: '2.0', id, method, params } });
async function initialize(base, token) {
  const init = await rpc(base, 'initialize',
    { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'ci-verify', version: '1' } },
    { token });
  assert(init.status === 200, `initialize returned ${init.status}`);
  const session = init.headers.get('mcp-session-id');
  assert(session, 'initialize did not return mcp-session-id');
  const initialized = await request(base, 'POST', '/mcp', {
    token, session, body: { jsonrpc: '2.0', method: 'notifications/initialized', params: {} },
  });
  assert(initialized.status === 202, `notifications/initialized returned ${initialized.status}`);
  return session;
}
function psql(database, sql) {
  return docker(['exec', pgName, 'psql', '-v', 'ON_ERROR_STOP=1', '-At',
    '-U', 'mcp_bridge', '-d', database, '-c', sql]).stdout.trim();
}

async function main() {
  fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
  let base;
  let boot;
  let other;
  let session;
  try {
    await step('docker image present and non-root', async () => {
      const inspect = JSON.parse(docker(['image', 'inspect', IMAGE]).stdout)[0];
      assert(inspect.Config.User && inspect.Config.User !== 'root', 'image must run as non-root');
      return { id: inspect.Id.slice(0, 19), user: inspect.Config.User,
        size_mb: Math.round(inspect.Size / 1048576) };
    });
    await step('start real PostgreSQL and Redis containers', async () => {
      docker(['network', 'create', network]);
      docker(['run', '-d', '--name', pgName, '--network', network, '--network-alias', 'postgres',
        '-e', 'POSTGRES_DB=mcp_bridge', '-e', 'POSTGRES_USER=mcp_bridge',
        '-e', `POSTGRES_PASSWORD=${pgPassword}`, POSTGRES_IMAGE]);
      docker(['run', '-d', '--name', redisName, '--network', network, '--network-alias', 'redis',
        REDIS_IMAGE, 'redis-server', '--appendonly', 'no']);
      await waitFor('PostgreSQL', () =>
        docker(['exec', pgName, 'pg_isready', '-U', 'mcp_bridge', '-d', 'mcp_bridge'],
          { allowFail: true }).status === 0);
      await waitFor('Redis', () =>
        docker(['exec', redisName, 'redis-cli', 'ping'], { allowFail: true }).stdout.includes('PONG'));
      return { postgres_image: POSTGRES_IMAGE, redis_image: REDIS_IMAGE };
    });
    await step('migrations and bootstrap on real PostgreSQL', async () => {
      boot = admin('mcp_bridge', ['bootstrap', '--slug', 'ci-acme', '--name', 'CI Acme',
        '--email', 'owner@ci.test']);
      other = admin('mcp_bridge', ['org', 'create', '--slug', 'ci-other', '--name', 'CI Other',
        '--owner-email', 'owner@other.test']);
      const version = psql('mcp_bridge', 'SELECT max(version) FROM schema_migrations');
      const rerun = docker(['run', '--rm', '--network', network, ...gatewayEnv('mcp_bridge'),
        IMAGE, 'node', 'scripts/migrate.js']);
      const rerunBody = JSON.parse(rerun.stdout);
      assert(rerunBody.newly_applied.length === 0, 'migration rerun was not idempotent');
      return { schema_version: Number(version), migration_rerun_newly_applied: 0 };
    });
    await step('encrypted secret and audit chain on real PostgreSQL', async () => {
      const script = `
        const { foundationConfigFromEnv, createFoundation } = require('./src/foundation');
        (async () => {
          const foundation = await createFoundation(foundationConfigFromEnv(process.env));
          const org = await foundation.identity.getOrganizationBySlug('ci-acme');
          const ref = { purpose: 'ci-verify', ownerType: 'server', ownerId: 'docs' };
          await foundation.repository.putSecret({ tenantId: org.id },
            { ...ref, plaintext: process.env.CI_CANARY, metadata: { label: 'ci' } });
          const roundTrip = await foundation.repository.getSecret({ tenantId: org.id }, ref);
          const other = await foundation.identity.getOrganizationBySlug('ci-other');
          const crossTenant = await foundation.repository.getSecret({ tenantId: other.id }, ref);
          const audit = await foundation.audit.verify();
          console.log(JSON.stringify({ round_trip: roundTrip === process.env.CI_CANARY,
            cross_tenant_null: crossTenant === null, audit_ok: audit.ok, audit_events: audit.checked }));
          await foundation.close();
        })().catch((error) => { console.error(error.message); process.exit(1); });`;
      const result = docker(['run', '--rm', '--network', network, ...gatewayEnv('mcp_bridge'),
        '-e', `CI_CANARY=${canary}`, IMAGE, 'node', '-e', script]);
      const body = JSON.parse(result.stdout.trim().split('\n').pop());
      assert(body.round_trip && body.cross_tenant_null && body.audit_ok, JSON.stringify(body));
      const raw = psql('mcp_bridge',
        "SELECT count(*) FROM encrypted_secrets WHERE encode(ciphertext,'escape') LIKE '%" + canary + "%'");
      assert(raw === '0', 'canary secret found in ciphertext column');
      return body;
    });
    await step('Docker gateway smoke: health, readiness, MCP initialize/tools/list', async () => {
      base = startGateway(gwName, 'mcp_bridge');
      const ready = await waitFor('gateway readiness', async () => {
        const response = await request(base, 'GET', '/health/ready');
        return response.status === 200 ? response : null;
      });
      const live = await request(base, 'GET', '/health/live');
      assert(live.status === 200, `live returned ${live.status}`);
      session = await initialize(base, boot.token);
      const tools = await rpc(base, 'tools/list', {}, { token: boot.token, session }, 2);
      assert(tools.status === 200, `tools/list returned ${tools.status}`);
      const names = tools.body.result.tools.map((tool) => tool.name);
      for (const expected of ['list_servers', 'search_tools', 'describe_tool', 'call_tool']) {
        assert(names.includes(expected), `missing meta-tool ${expected}`);
      }
      return { ready: ready.body, tool_count: names.length };
    });
    await step('tenant isolation and token revocation', async () => {
      const meA = await request(base, 'GET', '/api/v1/me', { token: boot.token });
      const meB = await request(base, 'GET', '/api/v1/me', { token: other.token });
      assert(meA.status === 200 && meB.status === 200, 'me endpoint failed');
      assert(meA.body.tenant_id !== meB.body.tenant_id, 'tenants are not distinct');
      const cross = await request(base, 'DELETE', `/api/v1/tokens/${other.token_record.id}`,
        { token: boot.token });
      assert(cross.status === 404, `cross-tenant token revoke returned ${cross.status}, expected 404`);
      const pingBefore = await rpc(base, 'ping', {}, { token: boot.token, session }, 3);
      assert(pingBefore.status === 200, 'ping before revocation failed');
      admin('mcp_bridge', ['token', 'revoke', '--org', 'ci-acme', '--token-id', boot.token_record.id]);
      const pingAfter = await rpc(base, 'ping', {}, { token: boot.token, session }, 4);
      assert(pingAfter.status === 401, `revoked token ping returned ${pingAfter.status}, expected 401`);
      // Restore an owner credential for later drills without resurrecting the revoked token.
      const replacement = admin('mcp_bridge', ['token', 'create', '--org', 'ci-acme',
        '--user-id', boot.owner.id, '--name', 'ci-replacement',
        '--scopes', 'mcp:read,mcp:call,mcp:write:request,admin:users,admin:tokens,admin:servers,admin:policies,approvals:decide']);
      boot = { ...boot, token: replacement.token, token_record: replacement.token_record };
      session = await initialize(base, boot.token);
      return { cross_tenant_revoke_status: cross.status, revoked_ping_status: pingAfter.status };
    });
    await step('approval workflow against real PostgreSQL', async () => {
      const approver = admin('mcp_bridge', ['user', 'create', '--org', 'ci-acme',
        '--email', 'approver@ci.test', '--role', 'admin']);
      const script = `
        const { foundationConfigFromEnv, createFoundation } = require('./src/foundation');
        const { currentPolicyVersion } = require('./src/foundation/policy-version');
        (async () => {
          const foundation = await createFoundation(foundationConfigFromEnv(process.env));
          const principal = await foundation.identity.authenticate(process.env.CI_TOKEN);
          const gatewaySession = await foundation.identity.createGatewaySession(principal,
            { protocolVersion: '2025-06-18' });
          principal.gatewaySessionId = gatewaySession.session.id;
          const policyVersion = await currentPolicyVersion(foundation.database, principal.tenantId);
          const requested = await foundation.approvals.requestApproval(principal, {
            serverId: 'docs', serverOrigin: 'https://docs.example.com', toolName: 'delete_doc',
            classification: 'destructive', catalogDigest: 'a'.repeat(64),
            policyVersion,
            args: { id: 'ci-doc' }, requiredApprovals: 1 });
          console.log(JSON.stringify({ approval_id: requested.approval.id,
            status: requested.approval.status }));
          await foundation.close();
        })().catch((error) => { console.error(error.message); process.exit(1); });`;
      const created = docker(['run', '--rm', '--network', network, ...gatewayEnv('mcp_bridge'),
        '-e', `CI_TOKEN=${boot.token}`, IMAGE, 'node', '-e', script]);
      const approval = JSON.parse(created.stdout.trim().split('\n').pop());
      assert(approval.status === 'pending', 'approval was not pending');
      const decided = admin('mcp_bridge', ['approval', 'decide', '--org', 'ci-acme',
        '--approval-id', approval.approval_id, '--user-id', approver.user.id,
        '--decision', 'approve', '--reason', 'ci verification']);
      assert(decided.approval.status === 'approved', 'approval did not become approved');
      const replay = docker(['run', '--rm', '--network', network, ...gatewayEnv('mcp_bridge'),
        IMAGE, 'node', 'scripts/admin.js', 'approval', 'decide', '--org', 'ci-acme',
        '--approval-id', approval.approval_id, '--user-id', approver.user.id,
        '--decision', 'approve'], { allowFail: true });
      assert(replay.status !== 0, 'approval decision replay unexpectedly succeeded');
      return { approval_status: decided.approval.status, replay_rejected: true };
    });
    await step('physical pg_dump and pg_restore into a fresh database', async () => {
      const dumpPath = path.join(EVIDENCE_DIR, 'mcp-bridge-ci.dump');
      const dump = docker(['exec', pgName, 'pg_dump', '--format=custom', '--no-owner',
        '-U', 'mcp_bridge', '-d', 'mcp_bridge']);
      fs.writeFileSync(dumpPath, dump.stdoutBuffer, { mode: 0o600 });
      assert(dump.stdoutBuffer.length > 1024, 'pg_dump output is unexpectedly small');
      psql('postgres', 'CREATE DATABASE mcp_bridge_restore OWNER mcp_bridge');
      const restore = docker(['exec', '-i', pgName, 'pg_restore', '--clean', '--if-exists',
        '--no-owner', '-U', 'mcp_bridge', '-d', 'mcp_bridge_restore'],
        { input: dump.stdoutBuffer });
      assert(restore.status === 0, 'pg_restore failed');
      const counts = psql('mcp_bridge_restore',
        "SELECT (SELECT count(*) FROM organizations)||','||(SELECT count(*) FROM api_tokens)||','||(SELECT count(*) FROM audit_events)||','||(SELECT max(version) FROM schema_migrations)");
      const [orgs, tokens, audits, version] = counts.split(',').map(Number);
      assert(orgs >= 2 && tokens >= 3 && audits > 0 && version >= 6, `restore counts implausible: ${counts}`);
      const audit = admin('mcp_bridge_restore', ['audit', 'verify']);
      assert(audit.ok === true, 'restored audit chain did not verify');
      return { dump_bytes: dump.stdoutBuffer.length, organizations: orgs, api_tokens: tokens,
        audit_events: audits, schema_version: version, audit_verified: true };
    });
    await step('restored database serves MCP with same master key', async () => {
      const restoredBase = startGateway(gw2Name, 'mcp_bridge_restore');
      await waitFor('restored gateway readiness', async () => {
        const response = await request(restoredBase, 'GET', '/health/ready');
        return response.status === 200 ? response : null;
      });
      const restoredSession = await initialize(restoredBase, boot.token);
      const tools = await rpc(restoredBase, 'tools/list', {}, { token: boot.token, session: restoredSession }, 2);
      assert(tools.status === 200, 'restored tools/list failed');
      docker(['stop', '--time', '20', gw2Name]);
      const exitCode = docker(['inspect', '-f', '{{.State.ExitCode}}', gw2Name]).stdout.trim();
      assert(exitCode === '0', `restored gateway exit code ${exitCode}`);
      return { tools_status: tools.status, exit_code: Number(exitCode) };
    });
    await step('Redis outage degrades bounded and recovers', async () => {
      docker(['stop', '--time', '5', redisName]);
      const ready = await waitFor('redis degraded readiness', async () => {
        const response = await request(base, 'GET', '/health/ready');
        return response.body?.redis === 'degraded' ? response : null;
      }, 30000);
      assert(ready.status === 200, 'redis outage should degrade, not fail readiness by default');
      const ping = await rpc(base, 'ping', {}, { token: boot.token, session }, 5);
      assert([200, 401, 404, 503].includes(ping.status), `unexpected ping status ${ping.status}`);
      docker(['start', redisName]);
      await waitFor('Redis recovery', () =>
        docker(['exec', redisName, 'redis-cli', 'ping'], { allowFail: true }).stdout.includes('PONG'));
      const recovered = await waitFor('redis ok readiness', async () => {
        const response = await request(base, 'GET', '/health/ready');
        return response.status === 200 && response.body?.redis === 'ok' ? response : null;
      }, 30000);
      return { degraded_status: ready.status, ping_during_outage: ping.status,
        recovered_redis: recovered.body.redis };
    });
    await step('PostgreSQL outage fails closed and recovers', async () => {
      docker(['stop', '--time', '10', pgName]);
      const ready = await waitFor('database unavailable readiness', async () => {
        const response = await request(base, 'GET', '/health/ready');
        return response.status === 503 ? response : null;
      }, 30000);
      const live = await request(base, 'GET', '/health/live');
      assert(live.status === 200, 'liveness should stay up during DB outage');
      const ping = await rpc(base, 'ping', {}, { token: boot.token, session }, 6);
      assert(ping.status !== 200, 'MCP unexpectedly succeeded during DB outage');
      docker(['start', pgName]);
      await waitFor('PostgreSQL recovery', () =>
        docker(['exec', pgName, 'pg_isready', '-U', 'mcp_bridge', '-d', 'mcp_bridge'],
          { allowFail: true }).status === 0);
      const recovered = await waitFor('gateway DB recovery', async () => {
        const response = await request(base, 'GET', '/health/ready');
        return response.status === 200 ? response : null;
      }, 60000);
      session = await initialize(base, boot.token);
      return { ready_during_outage: ready.status, live_during_outage: live.status,
        ping_during_outage: ping.status, recovered_database: recovered.body.database };
    });
    await step('graceful shutdown exits cleanly', async () => {
      docker(['stop', '--time', '25', gwName]);
      const exitCode = docker(['inspect', '-f', '{{.State.ExitCode}}', gwName]).stdout.trim();
      const logs = docker(['logs', gwName]).stdout + docker(['logs', gwName]).stderr;
      assert(exitCode === '0', `gateway exit code ${exitCode}`);
      assert(logs.includes('drain_complete'), 'drain_complete log not found');
      fs.writeFileSync(path.join(EVIDENCE_DIR, 'gateway.log'), redact(logs));
      return { exit_code: Number(exitCode), drain_complete: true };
    });
  } finally {
    evidence.finished_at = new Date().toISOString();
    evidence.ok = failures === 0;
    fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
    fs.writeFileSync(path.join(EVIDENCE_DIR, 'integration-evidence.json'),
      JSON.stringify(evidence, null, 2));
    for (const name of [gwName, gw2Name, redisName, pgName]) {
      docker(['rm', '-f', name], { allowFail: true });
    }
    docker(['network', 'rm', network], { allowFail: true });
  }
  if (failures) process.exit(1);
  console.log(`Integration verification passed: ${evidence.steps.length} steps.`);
}
main().catch((error) => {
  console.error(redact(error.stack || error.message));
  process.exit(1);
});
