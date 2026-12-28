'use strict';
/*
 * Literal Docker Compose smoke test for CI: from a clean checkout, write a
 * throwaway .env with per-run random secrets, `docker compose up --build
 * --wait`, verify PostgreSQL migrations + gateway health/readiness +
 * bootstrap + MCP initialize/tools/list + in-image physical backup CLI,
 * restart persistence, then the scaled override with authenticated Redis,
 * and always `docker compose down -v`. Secrets never reach evidence/logs.
 */
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..');
const EVIDENCE_DIR = process.env.MCP_BRIDGE_CI_EVIDENCE_DIR || 'ci-evidence';
const project = `mcp-bridge-compose-${process.pid}-${crypto.randomBytes(3).toString('hex')}`;
const hostPort = 20000 + (process.pid % 20000);
const secrets = {
  POSTGRES_PASSWORD: crypto.randomBytes(32).toString('hex'),
  MCP_BRIDGE_MASTER_KEY: crypto.randomBytes(32).toString('base64'),
  REDIS_PASSWORD: crypto.randomBytes(32).toString('hex'),
};
const evidence = { started_at: new Date().toISOString(), project, steps: [] };
let failures = 0;

function redact(text) {
  let out = String(text || '');
  for (const value of Object.values(secrets)) out = out.split(value).join('[redacted]');
  return out.replace(/mb_[0-9a-f]{32}_[A-Za-z0-9_-]+/g, '[redacted-token]');
}
function run(command, args, { allowFail = false, timeoutMs = 300000 } = {}) {
  const result = spawnSync(command, args, { cwd: ROOT, timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024 });
  const stdout = result.stdout ? result.stdout.toString('utf8') : '';
  const stderr = result.stderr ? result.stderr.toString('utf8') : '';
  if (!allowFail && result.status !== 0) {
    throw new Error(`${command} ${args.slice(0, 6).join(' ')} failed (${result.status}): ${redact(stderr || stdout).slice(-3000)}`);
  }
  return { status: result.status, stdout, stderr };
}
const compose = (args, options) => run('docker', ['compose', '-p', project, ...args], options);
const scaled = (args, options) => run('docker',
  ['compose', '-p', project, '-f', 'docker-compose.yml', '-f', 'docker-compose.scaled.yml',
    '--profile', 'scaled', ...args], options);
function assert(condition, message) { if (!condition) throw new Error(message); }
async function step(name, fn) {
  const started = Date.now();
  try {
    const detail = await fn();
    evidence.steps.push({ name, ok: true, ms: Date.now() - started, ...(detail ? { detail } : {}) });
    console.log(`PASS ${name} (${Date.now() - started}ms)`);
    return detail;
  } catch (error) {
    failures += 1;
    evidence.steps.push({ name, ok: false, ms: Date.now() - started, error: redact(error.message).slice(0, 3000) });
    console.error(`FAIL ${name}: ${redact(error.message)}`);
    throw error;
  }
}
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitForReady(label) {
  // Compose --wait proves container health; the host port mapping can lag
  // a moment after restart, so poll readiness instead of one fetch.
  let lastError;
  for (let attempt = 0; attempt < 30; attempt += 1) {
    try {
      const ready = await fetchJson('/health/ready', { headers: { connection: 'close' } });
      if (ready.status === 200) return ready;
      lastError = new Error(`${label} /health/ready ${ready.status}`);
    } catch (error) { lastError = error; }
    await sleep(1000);
  }
  throw lastError || new Error(`${label} readiness timed out`);
}
async function fetchJson(route, options = {}) {
  const response = await fetch(`http://127.0.0.1:${hostPort}${route}`, options);
  const text = await response.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = { raw: text.slice(0, 300) }; }
  return { status: response.status, headers: response.headers, body };
}

async function main() {
  const envPath = path.join(ROOT, '.env');
  assert(!fs.existsSync(envPath), 'refusing to overwrite an existing .env');
  fs.writeFileSync(envPath, [
    `POSTGRES_PASSWORD=${secrets.POSTGRES_PASSWORD}`,
    `MCP_BRIDGE_MASTER_KEY=${secrets.MCP_BRIDGE_MASTER_KEY}`,
    `REDIS_PASSWORD=${secrets.REDIS_PASSWORD}`,
    `MCP_BRIDGE_HOST_PORT=${hostPort}`,
    '',
  ].join('\n'), { mode: 0o600, flag: 'wx' });
  let ownerToken = null;
  try {
    await step('compose config renders from scratch', async () => {
      compose(['config', '--quiet']);
      scaled(['config', '--quiet']);
      return 'base + scaled override render with only .env secrets';
    });
    await step('docker compose up --build --wait (default profile)', async () => {
      compose(['up', '-d', '--build', '--wait', '--wait-timeout', '240']);
      const ps = compose(['ps', '--format', 'json']).stdout;
      assert(ps.includes('postgres') && ps.includes('gateway'), 'postgres/gateway missing from compose ps');
      return 'postgres + gateway healthy';
    });
    await step('gateway health and readiness', async () => {
      const live = await fetchJson('/health/live');
      const ready = await fetchJson('/health/ready');
      assert(live.status === 200, `/health/live ${live.status}`);
      assert(ready.status === 200, `/health/ready ${ready.status}: ${JSON.stringify(ready.body)}`);
      return JSON.stringify(ready.body).slice(0, 200);
    });
    await step('migrations applied in compose PostgreSQL', async () => {
      const out = compose(['exec', '-T', 'postgres', 'psql', '-v', 'ON_ERROR_STOP=1', '-At',
        '-U', 'mcp_bridge', '-d', 'mcp_bridge',
        '-c', 'SELECT COALESCE(MAX(version),0) FROM schema_migrations']).stdout.trim();
      assert(Number(out) >= 6, `schema version ${out}`);
      return `schema v${out}`;
    });
    await step('bootstrap + MCP initialize/tools/list through compose gateway', async () => {
      const boot = compose(['run', '--rm', 'gateway', 'node', 'scripts/cli.js', 'bootstrap',
        '--slug', 'acme', '--name', 'Acme', '--email', 'owner@acme.test']).stdout;
      const parsed = JSON.parse(boot.slice(boot.indexOf('{')));
      ownerToken = parsed.token || parsed.owner_token;
      assert(ownerToken, 'bootstrap did not return an owner token');
      const init = await fetchJson('/mcp', { method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${ownerToken}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize',
          params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'compose-smoke', version: '1' } } }) });
      assert(init.status === 200, `initialize ${init.status}`);
      const session = init.headers.get('mcp-session-id');
      assert(session, 'no mcp-session-id');
      const headers = { 'content-type': 'application/json', authorization: `Bearer ${ownerToken}`,
        'mcp-session-id': session, 'mcp-protocol-version': '2025-06-18' };
      await fetchJson('/mcp', { method: 'POST', headers,
        body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) });
      const listed = await fetchJson('/mcp', { method: 'POST', headers,
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) });
      const names = (listed.body?.result?.tools || []).map((t) => t.name);
      assert(names.includes('list_servers') && names.includes('call_tool'), `tools/list ${names}`);
      return `${names.length} meta-tools`;
    });
    await step('physical backup CLI inside gateway image (pg_dump 16, no argv secret)', async () => {
      const version = compose(['exec', '-T', 'gateway', 'pg_dump', '--version']).stdout.trim();
      assert(/pg_dump \(PostgreSQL\) 16\./.test(version), version);
      const backup = compose(['exec', '-T', 'gateway', 'node', 'scripts/cli.js',
        'backup', '--physical', '--out', '/tmp/compose-smoke.dump']).stdout;
      assert(!backup.includes(secrets.POSTGRES_PASSWORD), 'backup output leaked the database password');
      const size = compose(['exec', '-T', 'gateway', 'sh', '-c', 'wc -c < /tmp/compose-smoke.dump']).stdout.trim();
      assert(Number(size) > 1024, `dump size ${size}`);
      return `${version}; dump ${size} bytes`;
    });
    await step('restart persistence across compose down/up (volumes kept)', async () => {
      compose(['down']);
      compose(['up', '-d', '--wait', '--wait-timeout', '180']);
      await waitForReady('after restart');
      const orgs = compose(['run', '--rm', 'gateway', 'node', 'scripts/cli.js', 'org', 'list']).stdout;
      assert(orgs.includes('acme'), 'bootstrapped organization missing after restart');
      return 'organization survived restart';
    });
    await step('scaled override: authenticated Redis + scaled gateway ready', async () => {
      compose(['down']);
      scaled(['up', '-d', '--wait', '--wait-timeout', '240']);
      const ping = scaled(['exec', '-T', 'redis', 'redis-cli', 'ping']).stdout.trim();
      assert(ping === 'PONG', `redis ping ${ping}`);
      const ready = await waitForReady('scaled');
      return `redis PONG; ready ${JSON.stringify(ready.body).slice(0, 160)}`;
    });
  } finally {
    const logs = scaled(['logs', '--no-color', '--tail', '200'], { allowFail: true });
    fs.mkdirSync(path.join(ROOT, EVIDENCE_DIR), { recursive: true });
    fs.writeFileSync(path.join(ROOT, EVIDENCE_DIR, 'compose-gateway.log'),
      redact(`${logs.stdout}\n${logs.stderr}`));
    scaled(['down', '-v', '--remove-orphans'], { allowFail: true, timeoutMs: 120000 });
    fs.rmSync(envPath, { force: true });
    evidence.finished_at = new Date().toISOString();
    evidence.failures = failures;
    fs.writeFileSync(path.join(ROOT, EVIDENCE_DIR, 'compose-evidence.json'),
      JSON.stringify(evidence, null, 2) + '\n');
  }
  if (failures) process.exit(1);
  console.log(`Compose smoke: ${evidence.steps.length}/${evidence.steps.length} steps passed`);
}
main().catch((error) => { console.error(redact(error.message)); process.exit(1); });
