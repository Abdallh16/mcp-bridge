#!/usr/bin/env node
'use strict';
// Stage 7 unified operator CLI (`mcp-bridge`). Identity/policy/approval/
// audit verbs delegate to scripts/admin.js (the Stage 2-5 operator CLI,
// unchanged trust boundary: direct DATABASE_URL + master keyring access).
// New here: init, migrate, doctor, server list/test/classify, import,
// export, backup and restore guidance + logical backup/restore drills.
// No command prints a secret value except the one-time token/secret
// issuance already documented in admin.js.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const usage = `Usage: mcp-bridge <command> [options]

Setup and operations:
  init [--mode legacy|product] [--dir PATH]     Create config + .env.local (0600, never overwrites)
  migrate                                       Apply database migrations (product mode)
  doctor [--config PATH] [--url URL]             Diagnose config/env/DB/gateway without printing secrets
  version                                       Print gateway, Admin API and schema versions

Identity, policy, approvals, audit (delegates to the operator admin CLI):
  org create|list ...                           Organizations
  user create|list|set-role|disable|enable ...  Users and memberships
  token create|list|rotate|revoke ...           API tokens (plaintext shown once)
  policy grant set|list|delete ...              Server grants
  policy classify set|list|delete ...           Tool classifications
  approval list|show|decide|cancel ...          Human approval workflow
  audit verify|checkpoint|export|verify-export  Audit chain
  bootstrap|import-legacy|oauth-client|credential|quota|egress|job ...  (see admin help)

Servers:
  server list [--config PATH]                   Configured servers (sanitized)
  server test --server ID [--config PATH] [--allow-private]
                                                MCP initialize + tools/list probe with
                                                classification suggestions and catalog digests
  server classify --org SLUG --server ID --tool NAME --classification read|write|destructive|unknown
                  [--config PATH] [--allow-private] [--notes TEXT]
                                                Probe, bind the live catalog digest, classify

Transfer and backup:
  export --org SLUG --out FILE [--config PATH]  Tenant bundle (never contains secrets)
  export --config PATH --out FILE               Sanitized legacy-config bundle
  import --org SLUG --file FILE [--dry-run] [--allow-org-mismatch]
  backup --org SLUG --out DIR [--config PATH]   Logical backup: bundle + audit export + manifest
  backup --physical --out FILE                  pg_dump guidance/execution when pg_dump exists
  restore --org SLUG --in DIR [--dry-run]       Restore a logical backup (import + audit verify)
  restore --physical --file FILE --yes          pg_restore/psql guidance/execution (destructive)

Data lifecycle (operator only; audit events are never purged):
  data export --org SLUG --out FILE             Full tenant data export (no secrets/hashes)
  data purge [--org SLUG] [--yes]               Retention purge (dry-run counts without --yes)
  data delete-tenant --org SLUG [--confirm-slug SLUG --yes]
                                                Delete tenant data, scrub tombstone (dry-run default)

Run "mcp-bridge admin-help" for the full delegated admin command list.`;

function parseFlags(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2).replaceAll('-', '_');
      flags[key] = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : true;
    } else positional.push(arg);
  }
  return { positional, flags };
}
const print = (value) => console.log(JSON.stringify(value, null, 2));
function fail(message) { console.error(message); process.exit(1); }

// Load .env.local like index.js does, so doctor/migrate see the same env.
function loadDotEnvLocal(dir = ROOT) {
  try {
    for (const line of fs.readFileSync(path.join(dir, '.env.local'), 'utf8').split(/\r?\n/)) {
      const match = /^([A-Z0-9_]+)=(.*)$/.exec(line.trim());
      if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2];
    }
  } catch { /* optional */ }
}
function delegateAdmin(args) {
  const result = spawnSync(process.execPath, [path.join(__dirname, 'admin.js'), ...args],
    { stdio: 'inherit', env: process.env });
  process.exit(result.status ?? 1);
}
function loadConfigFile(flags) {
  const configPath = flags.config || process.env.MCP_BRIDGE_CONFIG ||
    path.join(ROOT, 'mcp-bridge.config.json');
  let raw;
  try { raw = JSON.parse(fs.readFileSync(configPath, 'utf8')); }
  catch { fail(`Config could not be read as JSON: ${configPath}`); }
  return { configPath, raw };
}

// ---- init -----------------------------------------------------------------
function cmdInit(flags) {
  const mode = flags.mode || 'legacy';
  if (!['legacy', 'product'].includes(mode)) fail('--mode must be legacy or product.');
  const dir = path.resolve(flags.dir || ROOT);
  fs.mkdirSync(dir, { recursive: true });
  const configPath = path.join(dir, 'mcp-bridge.config.json');
  const envPath = path.join(dir, '.env.local');
  for (const file of [configPath, envPath]) {
    if (fs.existsSync(file)) fail(`Refusing to overwrite ${file}`);
  }
  if (mode === 'legacy') {
    const token = crypto.randomBytes(32).toString('hex');
    const config = { policy: { writePolicy: 'require_approval', allowDynamicServers: false },
      users: [{ id: 'owner', token, policy: { writePolicy: 'require_approval' } }], servers: [] };
    fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
    fs.writeFileSync(envPath,
      'NODE_ENV=production\nHOST=127.0.0.1\nPORT=10000\n' +
      'MCP_BRIDGE_CONFIG=./mcp-bridge.config.json\nMCP_BRIDGE_AUDIT_STDOUT=true\n',
      { mode: 0o600, flag: 'wx' });
    print({ mode, created: [configPath, envPath], next: [
      'Add MCP servers to mcp-bridge.config.json (secrets via headersEnv env references).',
      'Run: mcp-bridge doctor && npm start',
      'Your owner Bearer token is stored only in mcp-bridge.config.json; do not commit it.',
    ] });
    return;
  }
  // Product mode: generate the master key into .env.local (0600) and never
  // print it; DATABASE_URL stays a placeholder the operator must replace.
  const masterKey = crypto.randomBytes(32).toString('base64');
  const config = { policy: { writePolicy: 'require_approval', allowDynamicServers: false },
    egress: { profile: 'public-https', allowedPorts: [443], dynamicAllowedOrigins: [] },
    servers: [] };
  fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
  fs.writeFileSync(envPath, [
    'NODE_ENV=production', 'HOST=127.0.0.1', 'PORT=10000',
    'MCP_BRIDGE_MODE=product',
    'MCP_BRIDGE_CONFIG=./mcp-bridge.config.json',
    '# Replace with your PostgreSQL connection string (keep this file out of git):',
    'DATABASE_URL=postgres://mcp_bridge:CHANGE_ME@127.0.0.1:5432/mcp_bridge',
    '# Generated master key: back it up separately from the database.',
    '# Losing it makes encrypted secrets unrecoverable.',
    `MCP_BRIDGE_MASTER_KEY=${masterKey}`,
    'MCP_BRIDGE_AUDIT_STDOUT=true', '',
  ].join('\n'), { mode: 0o600, flag: 'wx' });
  print({ mode, created: [configPath, envPath], next: [
    'Set a real DATABASE_URL in .env.local and back up MCP_BRIDGE_MASTER_KEY separately.',
    'Run: mcp-bridge migrate',
    'Run: mcp-bridge bootstrap --slug acme --name "Acme" --email owner@acme.test',
    'Add servers to mcp-bridge.config.json, then: mcp-bridge doctor && npm start',
  ] });
}

// ---- doctor ---------------------------------------------------------------
async function cmdDoctor(flags) {
  loadDotEnvLocal();
  const checks = [];
  const check = (name, status, detail) => checks.push({ name, status, detail });
  const [major, minor] = process.versions.node.split('.').map(Number);
  check('node_version', (major > 22 || (major === 22 && minor >= 12) || (major === 20 && minor >= 19)) ? 'ok' : 'fail',
    `node ${process.versions.node} (requires ^20.19 || ^22.12 || >=23)`);
  const { configFromEnv, normalizeServers, VERSION } = require('../src/server');
  check('gateway_version', 'ok', VERSION);
  let config = null;
  try {
    config = configFromEnv({ ...process.env, NODE_ENV: process.env.NODE_ENV || 'development' });
    check('config_parse', 'ok', `${config.servers.length} server(s), mode=${config.foundation.mode}`);
  } catch (error) {
    check('config_parse', 'fail', error.message);
  }
  // Secret references: report names that are missing, never values.
  const configPath = flags.config || process.env.MCP_BRIDGE_CONFIG;
  if (configPath && fs.existsSync(configPath)) {
    try {
      const stat = fs.statSync(configPath);
      check('config_permissions', (stat.mode & 0o077) === 0 ? 'ok' : 'warn',
        `${configPath} mode ${(stat.mode & 0o777).toString(8)} (0600 recommended)`);
      const raw = JSON.parse(fs.readFileSync(configPath, 'utf8'));
      const refs = new Set();
      for (const server of raw.servers || []) {
        for (const envName of Object.values(server.headersEnv || server.headers_env || {})) refs.add(envName);
        if (server.oauth?.clientSecretEnv) refs.add(server.oauth.clientSecretEnv);
        if (server.oauth?.refreshTokenEnv) refs.add(server.oauth.refreshTokenEnv);
        if (server.headers && Object.keys(server.headers).length) {
          check(`server_${server.id}_inline_headers`, 'warn',
            'inline header values in config; prefer headersEnv references');
        }
      }
      const missing = [...refs].filter((name) => !process.env[name]);
      check('secret_references', missing.length ? 'fail' : 'ok',
        refs.size ? `${refs.size} referenced, missing: ${missing.join(', ') || 'none'}` : 'no env secret references');
      try {
        normalizeServers(raw.servers || [], process.env);
        check('servers_shape', 'ok', `${(raw.servers || []).length} server definition(s) valid`);
      } catch (error) { check('servers_shape', 'fail', error.message); }
    } catch (error) { check('config_file', 'fail', error.message); }
  } else {
    check('config_file', 'warn', 'no MCP_BRIDGE_CONFIG file found (env-only configuration)');
  }
  const envLocal = path.join(ROOT, '.env.local');
  if (fs.existsSync(envLocal)) {
    const stat = fs.statSync(envLocal);
    check('env_local_permissions', (stat.mode & 0o077) === 0 ? 'ok' : 'warn',
      `.env.local mode ${(stat.mode & 0o777).toString(8)} (0600 recommended)`);
  }
  const mode = process.env.MCP_BRIDGE_MODE || ((process.env.DATABASE_URL || process.env.DATABASE_HOST || process.env.DATABASE_NAME) ? 'product' : 'legacy');
  check('mode', 'ok', mode);
  if (mode === 'product') {
    check('database_url', (process.env.DATABASE_URL || process.env.DATABASE_HOST || process.env.DATABASE_NAME) ? 'ok' : 'fail',
      (process.env.DATABASE_URL || process.env.DATABASE_HOST || process.env.DATABASE_NAME) ? 'set (value not shown)' : 'DATABASE_URL or DATABASE_HOST/DATABASE_NAME is required in product mode');
    try {
      const { loadKeyring } = require('../src/foundation/secrets');
      const keyring = loadKeyring(process.env);
      check('master_keyring', keyring ? 'ok' : 'fail',
        keyring ? `active key id ${keyring.activeKeyId}` : 'MCP_BRIDGE_MASTER_KEY(S) is required in product mode');
    } catch (error) { check('master_keyring', 'fail', error.message); }
    if (process.env.DATABASE_URL && !process.env.DATABASE_URL.includes('CHANGE_ME')) {
      try {
        const { PgDatabase, databaseConfigFromEnv } = require('../src/foundation/database');
        const { schemaVersion, LATEST_SCHEMA_VERSION } = require('../src/foundation/migrations');
        const database = new PgDatabase(databaseConfigFromEnv(process.env));
        try {
          const version = await Promise.race([
            schemaVersion(database),
            new Promise((_, reject) => setTimeout(() => reject(new Error('timed out')), 5000)),
          ]);
          check('database_schema', version === LATEST_SCHEMA_VERSION ? 'ok' : 'fail',
            `schema ${version}, expected ${LATEST_SCHEMA_VERSION}` +
            (version === LATEST_SCHEMA_VERSION ? '' : '; run: mcp-bridge migrate'));
        } finally { await database.close().catch(() => {}); }
      } catch (error) { check('database_schema', 'fail', `unreachable: ${error.message}`); }
    } else if (process.env.DATABASE_URL) {
      check('database_schema', 'warn', 'DATABASE_URL still contains the init placeholder');
    }
  }
  if (process.env.MCP_BRIDGE_SCALING_MODE === 'scaled') {
    const redisUrl = process.env.MCP_BRIDGE_REDIS_URL || '';
    check('redis_url', redisUrl ? 'ok' : 'fail',
      redisUrl ? `scheme ${redisUrl.split(':')[0]} (value not shown)` : 'scaled mode requires MCP_BRIDGE_REDIS_URL');
    if (process.env.NODE_ENV === 'production' && redisUrl.startsWith('redis://')) {
      check('redis_tls', 'fail', 'plaintext redis:// is refused in production; use rediss://');
    }
  }
  if (process.env.MCP_BRIDGE_PUBLIC_URL) {
    check('public_url', process.env.MCP_BRIDGE_PUBLIC_URL.startsWith('https://') ? 'ok' : 'warn',
      process.env.MCP_BRIDGE_PUBLIC_URL.startsWith('https://')
        ? 'https' : 'public URL should be https behind TLS termination');
  }
  if (process.env.MCP_BRIDGE_ALLOW_PRIVATE_ENDPOINTS === 'true' && process.env.NODE_ENV === 'production') {
    check('private_endpoints', 'warn', 'MCP_BRIDGE_ALLOW_PRIVATE_ENDPOINTS=true in production');
  }
  if (flags.url) {
    try {
      const response = await fetch(`${String(flags.url).replace(/\/$/, '')}/health`,
        { signal: AbortSignal.timeout(5000) });
      const body = await response.json().catch(() => ({}));
      check('gateway_health', response.ok ? 'ok' : 'fail',
        `HTTP ${response.status} version=${body.version || 'unknown'}`);
    } catch (error) { check('gateway_health', 'fail', error.message); }
  }
  const failed = checks.filter((c) => c.status === 'fail');
  print({ ok: failed.length === 0, checks });
  if (failed.length) process.exit(1);
}

// ---- server probe ---------------------------------------------------------
function suggestClassification(tool) {
  const annotations = tool.annotations || {};
  if (annotations.destructiveHint === true) {
    return { suggested: 'destructive', reason: 'upstream destructiveHint (untrusted hint; operator decides)' };
  }
  if (annotations.readOnlyHint === true) {
    return { suggested: 'read', reason: 'upstream readOnlyHint (untrusted hint; operator decides)' };
  }
  const name = String(tool.name || '').toLowerCase();
  if (/(^|_)(delete|remove|destroy|drop|purge|revoke)(_|$)/.test(name)) {
    return { suggested: 'destructive', reason: 'name heuristic only; operator decides' };
  }
  if (/(^|_)(get|list|search|read|describe|fetch|query)(_|$)/.test(name)) {
    return { suggested: 'unknown', reason: 'read-like name but no readOnlyHint; classify manually' };
  }
  return { suggested: 'unknown', reason: 'no trustworthy signal; classify manually' };
}
async function probeServer(server, { allowPrivate = false, env = process.env } = {}) {
  const { validateEndpoint, parseSse } = require('../src/server');
  const { catalogDigestForTool } = require('../src/approvals/service');
  const url = new URL(server.endpoint);
  const viaProxy = Boolean(env.MCP_BRIDGE_HTTPS_PROXY || env.HTTPS_PROXY);
  if (!allowPrivate && viaProxy) {
    // Proxy mode: the proxy resolves DNS, so apply the gateway's
    // hostname/port/origin policy without local resolution (fake-IP DNS
    // would otherwise fail the direct gate). The proxy itself must block
    // private/metadata space after resolution (egress verify-proxy).
    const { assertEgressAllowed, normalizeEgressProfile } = require('../src/tenancy/egress');
    assertEgressAllowed(url, server.egress ? normalizeEgressProfile(server.egress) : undefined);
  } else if (!allowPrivate) {
    // Same SSRF/egress gate as the gateway for operator-configured servers.
    await validateEndpoint(server.endpoint, { allowPrivateEndpoints: false });
  } else if (!['http:', 'https:'].includes(url.protocol)) {
    fail('endpoint must be http(s).');
  }
  const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
  for (const [name, envName] of Object.entries(server.headersEnv || server.headers_env || {})) {
    if (!env[envName]) fail(`Environment variable ${envName} (headersEnv.${name}) is not set.`);
    headers[name.toLowerCase()] = env[envName];
  }
  let sessionId = null;
  let nextId = 1;
  const rpc = async (method, params) => {
    const response = await fetch(server.endpoint, {
      method: 'POST',
      headers: { ...headers, ...(sessionId ? { 'mcp-session-id': sessionId } : {}) },
      body: JSON.stringify({ jsonrpc: '2.0', id: nextId++, method, params }),
      signal: AbortSignal.timeout(server.timeoutMs || 30000),
      redirect: 'error',
    });
    sessionId = response.headers.get('mcp-session-id') || sessionId;
    const text = await response.text();
    if (response.status === 202) return null;
    let payload;
    if ((response.headers.get('content-type') || '').includes('text/event-stream')) {
      payload = parseSse(text, nextId - 1) || parseSse(text);
    } else payload = JSON.parse(text);
    if (payload?.error) throw new Error(`${method} failed: ${payload.error.message || 'upstream error'}`);
    return payload?.result;
  };
  const started = Date.now();
  const initialize = await rpc('initialize', {
    protocolVersion: '2025-06-18', capabilities: {},
    clientInfo: { name: 'mcp-bridge-cli', version: require('../src/server').VERSION },
  });
  await fetch(server.endpoint, {
    method: 'POST',
    headers: { ...headers, ...(sessionId ? { 'mcp-session-id': sessionId } : {}) },
    body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    signal: AbortSignal.timeout(10000), redirect: 'error',
  }).catch(() => {});
  const tools = [];
  let cursor;
  do {
    const page = await rpc('tools/list', cursor ? { cursor } : {});
    tools.push(...(page?.tools || []));
    cursor = typeof page?.nextCursor === 'string' ? page.nextCursor : null;
  } while (cursor && tools.length < 2000);
  return {
    server_id: server.id,
    endpoint_origin: url.origin,
    egress_via_proxy: viaProxy && !allowPrivate,
    ok: true,
    latency_ms: Date.now() - started,
    protocol_version: initialize?.protocolVersion || null,
    server_info: initialize?.serverInfo || null,
    capabilities: Object.keys(initialize?.capabilities || {}),
    tool_count: tools.length,
    tools: tools.map((tool) => ({
      name: tool.name,
      description: String(tool.description || '').slice(0, 200),
      catalog_digest: catalogDigestForTool(server.id, tool, url.origin),
      ...suggestClassification(tool),
    })),
    note: 'Suggestions are not classifications. Nothing was written; ' +
      'classify with: mcp-bridge server classify --org <slug> --server ' + server.id +
      ' --tool <name> --classification <read|write|destructive|unknown>',
  };
}
function findServer(flags) {
  const { raw } = loadConfigFile(flags);
  const server = (raw.servers || []).find((entry) => entry.id === flags.server);
  if (!server) fail(`Server not found in config: ${flags.server || '(missing --server)'}`);
  return server;
}

// ---- transfer / backup (direct service access, like admin.js) -------------
async function withServices(callback) {
  loadDotEnvLocal();
  const { foundationConfigFromEnv } = require('../src/foundation');
  const { PgDatabase } = require('../src/foundation/database');
  const { migrate } = require('../src/foundation/migrations');
  const { AuditService } = require('../src/foundation/repositories');
  const { IdentityService } = require('../src/identity/service');
  const { ApprovalService } = require('../src/approvals/service');
  const { SecretCipher } = require('../src/foundation/secrets');
  const { OAuthStore } = require('../src/oauth/store');
  const { UpstreamCredentialVault } = require('../src/oauth/vault');
  const { TenancyService } = require('../src/tenancy/service');
  const config = foundationConfigFromEnv({ ...process.env, MCP_BRIDGE_MODE: 'product' });
  const database = new PgDatabase(config.database);
  try {
    await migrate(database);
    const audit = new AuditService(database, {
      signingKey: config.keyring.keys.get(config.keyring.activeKeyId),
      signingKeyId: config.keyring.activeKeyId });
    const identity = new IdentityService(database, audit);
    const approvals = new ApprovalService(database, audit, { approvalTtlMs: config.approvalTtlMs });
    const oauthStore = new OAuthStore(database, new SecretCipher(config.keyring), audit, identity);
    const vault = new UpstreamCredentialVault(oauthStore, { publicUrl: config.oauth?.publicUrl });
    const tenancy = new TenancyService(database, audit, { quotas: config.quotas || {},
      egress: config.egress || {}, allowPrivate: Boolean(config.allowPrivateEndpoints) });
    const { LifecycleService } = require('../src/lifecycle/service');
    const lifecycle = new LifecycleService(database, audit, { oauthStore });
    return await callback({ config, database, audit, identity, approvals, oauthStore, vault, tenancy, lifecycle });
  } finally { await database.close().catch(() => {}); }
}
async function tenantActor(identity, slug) {
  const org = await identity.getOrganizationBySlug(slug);
  if (!org) fail(`Organization not found: ${slug}`);
  return { system: true, tenantId: org.id };
}
function rawServersFromConfig(flags) {
  if (!flags.config && !process.env.MCP_BRIDGE_CONFIG) return [];
  try { return loadConfigFile(flags).raw.servers || []; } catch { return []; }
}
async function cmdExport(flags) {
  const { exportTenant, exportLegacyConfig } = require('../src/admin/transfer');
  const { VERSION } = require('../src/server');
  let bundle;
  if (flags.org) {
    bundle = await withServices(async (services) => exportTenant(
      services, await tenantActor(services.identity, flags.org),
      { servers: rawServersFromConfig(flags), gatewayVersion: VERSION }));
  } else if (flags.config) {
    bundle = exportLegacyConfig(loadConfigFile(flags).raw, { gatewayVersion: VERSION });
  } else fail('export requires --org SLUG (product) or --config PATH (legacy snapshot).');
  if (flags.out) {
    fs.writeFileSync(flags.out, JSON.stringify(bundle, null, 2) + '\n', { mode: 0o600 });
    print({ exported: flags.out, format: bundle.format, secrets_included: false,
      users: bundle.users.length, servers: bundle.servers.length,
      server_grants: bundle.server_grants.length,
      tool_classifications: bundle.tool_classifications.length });
  } else print(bundle);
}
async function cmdImport(flags) {
  if (!flags.org || !flags.file) fail('import requires --org SLUG --file FILE.');
  const { importTenant } = require('../src/admin/transfer');
  const bundle = JSON.parse(fs.readFileSync(flags.file, 'utf8'));
  const plan = await withServices(async (services) => importTenant(
    services, await tenantActor(services.identity, flags.org), bundle,
    { dryRun: Boolean(flags.dry_run), allowOrgMismatch: Boolean(flags.allow_org_mismatch),
      allowPrivate: Boolean(flags.allow_private) }));
  print(plan);
}
async function cmdBackup(flags) {
  if (flags.physical) {
    if (!flags.out) fail('backup --physical requires --out FILE.');
    const guidance = [
      'Physical backup = PostgreSQL dump + master keyring stored separately.',
      'The CLI passes connection settings to pg_dump via libpq environment variables, never the password in argv.',
      'Back up MCP_BRIDGE_MASTER_KEY(S) in your secret manager, never inside the dump or this repo.',
      'Also keep: mcp-bridge.config.json, .env.local (without committing), and a logical backup.',
    ];
    const probe = spawnSync('pg_dump', ['--version'], { encoding: 'utf8' });
    if (probe.error || probe.status !== 0) {
      print({ ok: false, executed: false, reason: 'pg_dump not found on PATH', guidance });
      process.exit(2);
    }
    const { pgEnvFromEnv } = require('../src/foundation/pg-env');
    let pg; try { pg = pgEnvFromEnv(process.env); } catch (error) { print({ ok: false, executed: false, reason: error.message, guidance }); process.exit(2); }
    if (!pg) {
      print({ ok: false, executed: false, reason: 'DATABASE_URL or DATABASE_HOST/DATABASE_NAME is required for a physical backup', guidance });
      process.exit(2);
    }
    const result = spawnSync('pg_dump',
      ['--format=custom', `--file=${flags.out}`, `--dbname=${pg.database}`],
      { stdio: 'inherit', env: pg.env });
    if (result.status !== 0) process.exit(result.status ?? 1);
    print({ ok: true, executed: true, out: flags.out, guidance });
    return;
  }
  if (!flags.org || !flags.out) fail('backup requires --org SLUG --out DIR (or --physical --out FILE).');
  const { exportTenant } = require('../src/admin/transfer');
  const { VERSION } = require('../src/server');
  fs.mkdirSync(flags.out, { recursive: true });
  const result = await withServices(async (services) => {
    const actor = await tenantActor(services.identity, flags.org);
    const bundle = await exportTenant(services, actor,
      { servers: rawServersFromConfig(flags), gatewayVersion: VERSION });
    const checkpoint = await services.audit.checkpoint().catch(() => null);
    const auditExport = await services.audit.exportAudit({ tenantId: actor.tenantId });
    return { bundle, checkpoint, auditExport };
  });
  const write = (name, value) => fs.writeFileSync(
    path.join(flags.out, name), JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
  write('bundle.json', result.bundle);
  write('audit-export.json', result.auditExport);
  write('manifest.json', {
    format: 'mcp-bridge.logical-backup/v1',
    created_at: new Date().toISOString(),
    gateway_version: VERSION,
    organization: flags.org,
    secrets_included: false,
    files: ['bundle.json', 'audit-export.json'],
    audit_checkpoint: result.checkpoint,
    restore: 'mcp-bridge restore --org <slug> --in <this-dir> [--dry-run]',
    warnings: [
      'Logical backup restores configuration/policy only. API tokens, OAuth secrets and upstream credentials must be re-issued.',
      'For full disaster recovery also take a physical pg_dump and back up the master keyring separately.',
    ],
  });
  print({ ok: true, out: flags.out, organization: flags.org, secrets_included: false,
    audit_events: result.auditExport.events.length });
}
async function cmdRestore(flags) {
  if (flags.physical) {
    const guidance = [
      'Physical restore is destructive: stop the gateway first, restore into a scratch database, verify, then cut over.',
      'Custom-format dump: this CLI runs pg_restore with libpq environment variables, never the password in argv.',
      'Plain SQL dumps are not executed by this CLI; restore them with psql using PG* environment variables.',
      'Restore the SAME master keyring that encrypted the secrets, then run: mcp-bridge migrate && mcp-bridge doctor && mcp-bridge audit verify',
    ];
    if (!flags.file) fail('restore --physical requires --file FILE.');
    if (!flags.yes) { print({ ok: false, executed: false, reason: 'pass --yes to execute', guidance }); process.exit(2); }
    const tool = spawnSync('pg_restore', ['--version'], { encoding: 'utf8' });
    if (tool.error || tool.status !== 0) {
      print({ ok: false, executed: false, reason: 'pg_restore not found on PATH', guidance });
      process.exit(2);
    }
    const { pgEnvFromEnv } = require('../src/foundation/pg-env');
    let pg; try { pg = pgEnvFromEnv(process.env); } catch (error) { print({ ok: false, executed: false, reason: error.message, guidance }); process.exit(2); }
    if (!pg) {
      print({ ok: false, executed: false, reason: 'DATABASE_URL or DATABASE_HOST/DATABASE_NAME is required for a physical restore', guidance });
      process.exit(2);
    }
    const result = spawnSync('pg_restore',
      ['--clean', '--if-exists', `--dbname=${pg.database}`, flags.file],
      { stdio: 'inherit', env: pg.env });
    if (result.status !== 0) process.exit(result.status ?? 1);
    print({ ok: true, executed: true, guidance });
    return;
  }
  if (!flags.org || !flags.in) fail('restore requires --org SLUG --in DIR (or --physical --file FILE --yes).');
  const { importTenant } = require('../src/admin/transfer');
  const { verifyAuditExport } = require('../src/foundation/repositories');
  const bundle = JSON.parse(fs.readFileSync(path.join(flags.in, 'bundle.json'), 'utf8'));
  const auditPath = path.join(flags.in, 'audit-export.json');
  const result = await withServices(async (services) => {
    const actor = await tenantActor(services.identity, flags.org);
    const plan = await importTenant(services, actor, bundle,
      { dryRun: Boolean(flags.dry_run), allowOrgMismatch: Boolean(flags.allow_org_mismatch),
        allowPrivate: Boolean(flags.allow_private) });
    let auditCheck = null;
    if (fs.existsSync(auditPath)) {
      const exported = JSON.parse(fs.readFileSync(auditPath, 'utf8'));
      auditCheck = verifyAuditExport(exported, {
        signingKey: services.config.keyring.keys.get(services.config.keyring.activeKeyId) });
    }
    return { plan, auditCheck };
  });
  print({ ok: true, dry_run: Boolean(flags.dry_run), import: result.plan,
    audit_export_verification: result.auditCheck,
    note: 'Audit events are verified, not re-inserted: the append-only chain of the target deployment stays authoritative.' });
}

// ---- main -----------------------------------------------------------------
async function main() {
  const argv = process.argv.slice(2);
  const [command, subcommand] = argv;
  const { flags } = parseFlags(argv.slice(1));
  if (!command || command === 'help' || command === '--help') { console.log(usage); return; }
  if (command === 'admin-help') delegateAdmin(['help']);
  if (command === 'version') {
    const { VERSION } = require('../src/server');
    const { ADMIN_API_VERSION } = require('../src/admin/openapi');
    const { LATEST_SCHEMA_VERSION } = require('../src/foundation/migrations');
    print({ gateway_version: VERSION, admin_api_version: ADMIN_API_VERSION,
      schema_version: LATEST_SCHEMA_VERSION, node: process.versions.node });
    return;
  }
  if (command === 'init') return cmdInit(flags);
  if (command === 'migrate') {
    loadDotEnvLocal();
    const result = spawnSync(process.execPath, [path.join(__dirname, 'migrate.js')],
      { stdio: 'inherit', env: process.env });
    process.exit(result.status ?? 1);
  }
  if (command === 'doctor') return cmdDoctor(flags);
  if (command === 'server' && subcommand === 'list') {
    const { sanitizeServer } = require('../src/admin/transfer');
    const { raw } = loadConfigFile(flags);
    print({ servers: (raw.servers || []).map((server) => {
      try { return sanitizeServer(server); } catch (error) { return { id: server.id, invalid: error.message }; }
    }) });
    return;
  }
  if (command === 'server' && subcommand === 'test') {
    print(await probeServer(findServer(flags), { allowPrivate: Boolean(flags.allow_private) }));
    return;
  }
  if (command === 'server' && subcommand === 'classify') {
    if (!flags.org || !flags.tool || !flags.classification) {
      fail('server classify requires --org, --server, --tool and --classification.');
    }
    const probe = await probeServer(findServer(flags), { allowPrivate: Boolean(flags.allow_private) });
    const tool = probe.tools.find((entry) => entry.name === flags.tool);
    if (!tool) fail(`Tool not found on server ${flags.server}: ${flags.tool}`);
    delegateAdmin(['classify', 'set', '--org', flags.org, '--server', flags.server,
      '--tool', flags.tool, '--classification', flags.classification,
      '--catalog-digest', tool.catalog_digest,
      ...(flags.notes ? ['--notes', flags.notes] : [])]);
    return;
  }
  if (command === 'data') {
    if (!['export', 'purge', 'delete-tenant'].includes(subcommand)) {
      fail('data requires: data export|purge|delete-tenant ...');
    }
    return withServices(async (services) => {
      const operator = { system: true };
      if (subcommand === 'export') {
        if (!flags.org) fail('data export requires --org SLUG.');
        const actor = await tenantActor(services.identity, flags.org);
        const bundle = await services.lifecycle.exportTenantData(operator, actor.tenantId);
        if (flags.out) {
          fs.writeFileSync(flags.out, JSON.stringify(bundle, null, 2) + '\n', { mode: 0o600 });
          print({ exported: flags.out, format: bundle.format, secrets_included: false,
            users: bundle.users.length, approvals: bundle.approvals.length,
            executions: bundle.executions.length });
        } else print(bundle);
        return;
      }
      if (subcommand === 'purge') {
        const tenantId = flags.org
          ? (await tenantActor(services.identity, flags.org)).tenantId : null;
        print(await services.lifecycle.purgeExpired(operator,
          { tenantId, dryRun: !flags.yes }));
        return;
      }
      if (!flags.org) fail('data delete-tenant requires --org SLUG.');
      const actor = await tenantActor(services.identity, flags.org);
      print(await services.lifecycle.deleteTenant(operator, actor.tenantId,
        { confirmSlug: flags.confirm_slug, dryRun: !flags.yes }));
    });
  }
  if (command === 'export') return cmdExport(flags);
  if (command === 'import') return cmdImport(flags);
  if (command === 'backup') return cmdBackup(flags);
  if (command === 'restore') return cmdRestore(flags);
  if (command === 'policy') {
    if (subcommand === 'grant' || subcommand === 'classify') {
      delegateAdmin([subcommand, ...argv.slice(2)]);
    }
    fail('policy requires: policy grant ... | policy classify ...');
  }
  // Everything else is the delegated operator admin surface.
  delegateAdmin(argv);
}
main().catch((error) => { console.error(error.message); process.exit(1); });
