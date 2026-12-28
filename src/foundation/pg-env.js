'use strict';
// Convert database connection settings to a minimal libpq environment so
// pg_dump/pg_restore never receive secrets in argv and never inherit the
// gateway's full environment (DATABASE_URL, master key, OAuth secrets,
// stale PG* connection overrides, ...).
const BASE_ENV_ALLOWLIST = [
  'PATH', 'HOME', 'LANG', 'LANGUAGE', 'TZ',
  'SSL_CERT_FILE', 'SSL_CERT_DIR',
];
const QUERY_ENV = {
  sslmode: 'PGSSLMODE',
  sslrootcert: 'PGSSLROOTCERT',
  sslcert: 'PGSSLCERT',
  sslkey: 'PGSSLKEY',
  sslpassword: 'PGSSLPASSWORD',
  channel_binding: 'PGCHANNELBINDING',
  connect_timeout: 'PGCONNECT_TIMEOUT',
  application_name: 'PGAPPNAME',
};
const ALLOWED_OPTION_KEYS = new Set([
  'search_path', 'statement_timeout', 'lock_timeout',
  'idle_in_transaction_session_timeout', 'timezone',
]);

function minimalBaseEnv(baseEnv = process.env) {
  const env = {};
  for (const key of BASE_ENV_ALLOWLIST) {
    if (typeof baseEnv[key] === 'string' && baseEnv[key]) env[key] = baseEnv[key];
  }
  for (const [key, value] of Object.entries(baseEnv)) {
    if (/^LC_[A-Z_]+$/.test(key) && typeof value === 'string' && value) env[key] = value;
  }
  return env;
}
function decode(value, label) {
  try { return decodeURIComponent(value); }
  catch { throw new Error(`DATABASE_URL ${label} has invalid percent-encoding.`); }
}
function validateOptions(value) {
  const tokens = String(value).trim().split(/\s+/).filter(Boolean);
  const normalized = [];
  for (let i = 0; i < tokens.length; i += 1) {
    let assignment;
    if (tokens[i] === '-c' && tokens[i + 1]) { assignment = tokens[i + 1]; i += 1; }
    else if (tokens[i].startsWith('-c') && tokens[i].length > 2) assignment = tokens[i].slice(2);
    else throw new Error('DATABASE_URL options parameter is not allowlisted.');
    const eq = assignment.indexOf('=');
    const key = eq > 0 ? assignment.slice(0, eq) : '';
    const val = eq > 0 ? assignment.slice(eq + 1) : '';
    if (!ALLOWED_OPTION_KEYS.has(key) || !/^[A-Za-z0-9_.,:+-]+$/.test(val)) {
      throw new Error('DATABASE_URL options parameter is not allowlisted.');
    }
    normalized.push(`-c ${key}=${val}`);
  }
  return normalized.join(' ');
}
function parseAuthority(authority) {
  let userinfo = '';
  let hostsPart = authority;
  const at = authority.lastIndexOf('@');
  if (at >= 0) { userinfo = authority.slice(0, at); hostsPart = authority.slice(at + 1); }
  let username = '', password = '';
  if (userinfo) {
    const colon = userinfo.indexOf(':');
    username = decode(colon >= 0 ? userinfo.slice(0, colon) : userinfo, 'username');
    password = colon >= 0 ? decode(userinfo.slice(colon + 1), 'password') : '';
  }
  const hosts = [];
  const ports = [];
  if (hostsPart) {
    // Split host list on commas that are not inside an IPv6 literal.
    const entries = [];
    let depth = 0, current = '';
    for (const ch of hostsPart) {
      if (ch === '[') depth += 1;
      if (ch === ']') depth -= 1;
      if (ch === ',' && depth === 0) { entries.push(current); current = ''; }
      else current += ch;
    }
    entries.push(current);
    for (const entry of entries) {
      if (!entry) throw new Error('DATABASE_URL host list is invalid.');
      let host, port = '';
      if (entry.startsWith('[')) {
        const close = entry.indexOf(']');
        if (close < 0) throw new Error('DATABASE_URL IPv6 host is invalid.');
        host = entry.slice(1, close);
        const rest = entry.slice(close + 1);
        if (rest) {
          if (!rest.startsWith(':')) throw new Error('DATABASE_URL host list is invalid.');
          port = rest.slice(1);
        }
      } else {
        const colon = entry.lastIndexOf(':');
        if (colon >= 0) { host = entry.slice(0, colon); port = entry.slice(colon + 1); }
        else host = entry;
        host = decode(host, 'host');
      }
      if (!host) throw new Error('DATABASE_URL host list is invalid.');
      if (port && !/^\d{1,5}$/.test(port)) throw new Error('DATABASE_URL port is invalid.');
      hosts.push(host);
      ports.push(port);
    }
  }
  return { username, password, hosts, ports };
}

function pgEnvFromDatabaseUrl(databaseUrl, baseEnv = process.env) {
  if (typeof databaseUrl !== 'string' || !databaseUrl) throw new Error('DATABASE_URL is invalid.');
  const match = /^(postgres|postgresql):\/\/([^/?#]*)(\/[^?#]*)?(?:\?([^#]*))?$/.exec(databaseUrl);
  if (!match) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(databaseUrl) && !/^postgres(?:ql)?:/i.test(databaseUrl)) {
      throw new Error('DATABASE_URL must use postgres:// or postgresql://.');
    }
    throw new Error('DATABASE_URL is invalid.');
  }
  const { username, password, hosts, ports } = parseAuthority(match[2]);
  const params = new URLSearchParams(match[4] || '');
  let database = decode((match[3] || '').replace(/^\//, ''), 'database');
  if (params.has('dbname')) database = params.get('dbname');
  if (!database) throw new Error('DATABASE_URL must name a database.');

  const env = minimalBaseEnv(baseEnv);
  let hostValue = hosts.join(',');
  let portValue = ports.some(Boolean) ? ports.map((p) => p || '5432').join(',') : '';
  if (params.has('host')) hostValue = params.get('host');
  if (params.has('port')) portValue = params.get('port');
  if (hostValue) env.PGHOST = hostValue;
  if (portValue) {
    if (!/^\d{1,5}(,\d{1,5})*$/.test(portValue)) throw new Error('DATABASE_URL port is invalid.');
    env.PGPORT = portValue;
  }
  const user = params.get('user') || username;
  const pass = params.has('password') ? params.get('password') : password;
  if (user) env.PGUSER = user;
  if (pass) env.PGPASSWORD = pass;
  env.PGDATABASE = database;

  for (const [param, value] of params.entries()) {
    if (['host', 'port', 'user', 'password', 'dbname'].includes(param)) continue;
    if (param === 'options') { env.PGOPTIONS = validateOptions(value); continue; }
    const envName = QUERY_ENV[param];
    if (!envName) {
      // Never silently drop a connection constraint (sslrootcert,
      // channel_binding, passfile, service, ...): reject by name only.
      throw new Error(`DATABASE_URL parameter "${param}" is not supported for physical backup/restore.`);
    }
    if (value) env[envName] = value;
  }
  return { env, database };
}

function hasDatabaseComponents(env = process.env) {
  return Boolean(env.DATABASE_HOST || env.DATABASE_NAME || env.DATABASE_USER || env.DATABASE_PASSWORD);
}
function pgEnvFromEnv(env = process.env) {
  if (env.DATABASE_URL) return pgEnvFromDatabaseUrl(env.DATABASE_URL, env);
  if (!hasDatabaseComponents(env)) return null;
  const database = env.DATABASE_NAME || '';
  if (!database) throw new Error('DATABASE_NAME is required with DATABASE_HOST components.');
  const out = minimalBaseEnv(env);
  out.PGHOST = env.DATABASE_HOST || 'localhost';
  out.PGPORT = env.DATABASE_PORT || '5432';
  if (!/^\d{1,5}$/.test(out.PGPORT)) throw new Error('DATABASE_PORT is invalid.');
  if (env.DATABASE_USER) out.PGUSER = env.DATABASE_USER;
  if (env.DATABASE_PASSWORD) out.PGPASSWORD = env.DATABASE_PASSWORD;
  out.PGDATABASE = database;
  const sslMode = (env.MCP_BRIDGE_DATABASE_SSL || '').toLowerCase();
  if (sslMode) out.PGSSLMODE = sslMode === 'verify-full' ? 'verify-full' : sslMode;
  return { env: out, database };
}
module.exports = { pgEnvFromDatabaseUrl, pgEnvFromEnv, hasDatabaseComponents, minimalBaseEnv };
