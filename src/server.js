'use strict';

const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');
const { PassThrough } = require('node:stream');
const { foundationConfigFromEnv } = require('./foundation');
const { handleAdminApi } = require('./identity/admin-api');
const { catalogDigestForTool, argumentsDigest } = require('./approvals/service');
const { canonicalJson, sha256Hex } = require('./foundation/canonical');
const approvalHttp = require('./approvals/http');
const { normalizeOAuthConfig, GATEWAY_SCOPES } = require('./oauth/config');
const { ExternalOidcVerifier } = require('./oauth/external');
const { EmbeddedAuthorizationServer, PAGE_HEADERS: OAUTH_PAGE_HEADERS, escapeHtml, parseCookies } = require('./oauth/embedded');
const { isBlockedIp, isPrivateIp, normalizeHostname, normalizeEgressProfile,
  egressFromEnv, assertEgressAllowed, connectAuthority } = require('./tenancy/egress');
const { TenancyService, QuotaError, normalizeQuotas, quotasFromEnv } = require('./tenancy/service');
const { scalingConfigFromEnv, normalizeScalingConfig } = require('./scaling/config');
const { RedisStore, encryptJson, decryptJson } = require('./scaling/store');
const { createGatewayMetrics } = require('./scaling/metrics');
const { Tracer, parseTraceparent } = require('./scaling/tracing');
const { CircuitBreaker } = require('./scaling/resilience');
const { createLogger } = require('./foundation/logger');
const { AsyncLocalStorage } = require('node:async_hooks');
const { parseJsonStrict } = require('./security/json');
const { SseParser, parseSse } = require('./security/sse');
const { ProxyHttpResponseParser } = require('./security/proxy-http');

const VERSION = '2.8.0-security.1';
const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18','2025-03-26','2024-11-05'];
const DEFAULT_PROTOCOL_VERSION = '2025-06-18';
const FORWARDED_HEADERS = new Set(['authorization', 'x-api-key']);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

class BridgeError extends Error {
  constructor(type, message, status = 400) {
    super(message);
    this.type = type;
    this.status = status;
  }
}

function parseBoolean(value, fallback = false) {
  if (value === undefined || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
}

function parsePositiveInt(value, fallback, maximum = Number.MAX_SAFE_INTEGER) {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
  return Math.min(parsed, maximum);
}


function parseJsonConfig(value, label) {
  if (!value) return undefined;
  try { return parseJsonStrict(value); } catch { throw new Error(`${label} must contain valid JSON without duplicate keys.`); }
}
function stringArray(value, label) {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.length > 500 || value.some(v=>typeof v!=='string'||!v||v.length>256)) throw new Error(`${label} must be an array of short strings.`);
  return [...value];
}
// Explicitness metadata for normalized policies. This WeakMap is the only
// authority for whether a writePolicy was operator-supplied: raw config
// cannot forge it (JSON has no object identity), and a normalized policy
// can be re-normalized idempotently because the exact object is recognized.
// A cloned/spread policy is treated as fresh raw config, so any writePolicy
// value present on it is explicit and can only restrict, never downgrade.
const normalizedPolicyMeta = new WeakMap();
function policyMeta(policy) {
  return (policy && typeof policy === 'object' && normalizedPolicyMeta.get(policy)) || null;
}
function normalizePolicy(raw={}, label='policy') {
  if (!raw || typeof raw!=='object' || Array.isArray(raw)) throw new Error(`${label} must be an object.`);
  const trusted = policyMeta(raw);
  const hasWritePolicy = Object.prototype.hasOwnProperty.call(raw, 'writePolicy') ||
    Object.prototype.hasOwnProperty.call(raw, 'write_policy');
  const rawWritePolicy = raw.writePolicy ?? raw.write_policy;
  const writePolicy = rawWritePolicy === 'require_approval' ? 'confirm' : (rawWritePolicy ?? 'confirm');
  if (!['allow','confirm','deny'].includes(writePolicy)) throw new Error(`${label}.writePolicy must be allow, confirm, require_approval or deny.`);
  // Never trust writePolicyExplicit from raw config: presence of a
  // writePolicy value is itself explicit. Only a previously normalized
  // object (recognized by identity) may carry implicit-default state.
  const writePolicyExplicit = trusted ? trusted.writePolicyExplicit : hasWritePolicy;
  const hasDynamic = Object.prototype.hasOwnProperty.call(raw, 'allowDynamicServers') ||
    Object.prototype.hasOwnProperty.call(raw, 'allow_dynamic_servers');
  const policy = {
    readOnly: Boolean(raw.readOnly ?? raw.read_only ?? false),
    writePolicy,
    writePolicyExplicit,
    allowServers: stringArray(raw.allowServers ?? raw.allow_servers, `${label}.allowServers`),
    denyServers: stringArray(raw.denyServers ?? raw.deny_servers, `${label}.denyServers`) || [],
    allowTools: stringArray(raw.allowTools ?? raw.allow_tools, `${label}.allowTools`),
    denyTools: stringArray(raw.denyTools ?? raw.deny_tools, `${label}.denyTools`) || [],
    // Operator classification for legacy reads. Upstream readOnlyHint is
    // never sufficient by itself; a tool must be listed here (glob,
    // server:tool supported) to execute as a read in legacy mode.
    readTools: stringArray(raw.readTools ?? raw.read_tools, `${label}.readTools`) || [],
    allowDynamicServers: Boolean(raw.allowDynamicServers ?? raw.allow_dynamic_servers ?? false),
  };
  normalizedPolicyMeta.set(policy, {
    writePolicyExplicit,
    allowDynamicExplicit: trusted ? trusted.allowDynamicExplicit : hasDynamic,
  });
  return policy;
}
function normalizeUsers(raw) {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length>1000) throw new Error('users must be an array.');
  const ids=new Set(), tokens=new Set();
  return raw.map((u,i)=>{
    if(!u||typeof u!=='object'||Array.isArray(u)) throw new Error(`users[${i}] must be an object.`);
    const id=String(u.id||''); const token=String(u.token||'');
    if(!/^[A-Za-z0-9._-]{1,64}$/.test(id)||ids.has(id)) throw new Error(`users[${i}].id is invalid or duplicated.`);
    if(token.length<24||token.length>4096||tokens.has(token)) throw new Error(`users[${i}].token is invalid or duplicated.`);
    ids.add(id); tokens.add(token);
    return {id,token,policy:normalizePolicy(u.policy||u,`users[${i}].policy`)};
  });
}
function normalizeServers(raw, env={}) {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length>200) throw new Error('servers must be an array.');
  const ids=new Set();
  return raw.map((srv,i)=>{
    if(!srv||typeof srv!=='object'||Array.isArray(srv)) throw new Error(`servers[${i}] must be an object.`);
    const id=String(srv.id||'');
    if(!/^[A-Za-z0-9._-]{1,64}$/.test(id)||ids.has(id)) throw new Error(`servers[${i}].id is invalid or duplicated.`);
    ids.add(id);
    if(typeof srv.endpoint!=='string'||!srv.endpoint) throw new Error(`servers[${i}].endpoint is required.`);
    const headers={...(srv.headers||{})};
    for(const [name,envName] of Object.entries(srv.headersEnv||srv.headers_env||{})) {
      if(typeof envName!=='string'||!env[envName]) throw new Error(`servers[${i}] references a missing environment secret.`);
      headers[name.toLowerCase()]=env[envName];
    }
    // sanitize later in gateway; here only shape
    let oauth;
    if(srv.oauth){
      const o=srv.oauth; if(!o||typeof o!=='object'||Array.isArray(o)) throw new Error(`servers[${i}].oauth must be an object.`);
      const secretEnv=o.clientSecretEnv||o.client_secret_env;
      oauth={
        issuer:o.issuer, authorizationEndpoint:o.authorizationEndpoint||o.authorization_endpoint,
        tokenEndpoint:o.tokenEndpoint||o.token_endpoint, clientId:o.clientId||o.client_id,
        clientSecret: secretEnv?env[secretEnv]:o.clientSecret,
        redirectUri:o.redirectUri||o.redirect_uri, scopes:stringArray(o.scopes,`servers[${i}].oauth.scopes`)||[],
        resource:o.resource, grantType:o.grantType||o.grant_type,
        // Product mode: shared config credentials are used only when the
        // operator explicitly declares them an organization service account.
        credentialMode: o.credentialMode||o.credential_mode,
        approvedEndpointOrigins: stringArray(o.approvedEndpointOrigins||o.approved_endpoint_origins,`servers[${i}].oauth.approvedEndpointOrigins`)||[],
        refreshToken: o.refreshTokenEnv?env[o.refreshTokenEnv]:o.refreshToken,
      };
      if(oauth.credentialMode!==undefined&&!['service','user'].includes(oauth.credentialMode)) throw new Error(`servers[${i}].oauth.credentialMode must be service or user.`);
      if(secretEnv&&!oauth.clientSecret) throw new Error(`servers[${i}] references a missing OAuth secret.`);
      if(o.refreshTokenEnv&&!oauth.refreshToken) throw new Error(`servers[${i}] references a missing OAuth refresh token.`);
    }
    return {id,name:String(srv.name||id).slice(0,128),description:String(srv.description||'').slice(0,1000),endpoint:srv.endpoint,headers,oauth,
      credentialMode: srv.credentialMode||srv.credential_mode,
      timeoutMs:srv.timeoutMs?parsePositiveInt(srv.timeoutMs,30000,300000):undefined,
      maxConcurrent:srv.maxConcurrent?parsePositiveInt(srv.maxConcurrent,5,1000):undefined,
      // Per-server egress profile override (public-https port allowlist or
      // allowlisted exact origins); absent = tenant/global profile.
      egress: srv.egress ? normalizeEgressProfile(srv.egress, `servers[${i}].egress`,
        { allowPrivate: Boolean(srv.allowPrivateEndpoints) }) : undefined,
      policy:normalizePolicy(srv.policy||{},`servers[${i}].policy`)};
  });
}
function loadFileConfig(env) {
  let raw;
  if(env.MCP_BRIDGE_CONFIG_JSON) raw=parseJsonConfig(env.MCP_BRIDGE_CONFIG_JSON,'MCP_BRIDGE_CONFIG_JSON');
  else if(env.MCP_BRIDGE_CONFIG) {
    let text; try{text=fs.readFileSync(env.MCP_BRIDGE_CONFIG,'utf8');}catch{throw new Error('MCP_BRIDGE_CONFIG could not be read.');}
    if(Buffer.byteLength(text)>1024*1024) throw new Error('MCP_BRIDGE_CONFIG is too large.');
    raw=parseJsonConfig(text,'MCP_BRIDGE_CONFIG');
  }
  if(raw!==undefined && (!raw||typeof raw!=='object'||Array.isArray(raw))) throw new Error('Gateway config must be a JSON object.');
  return raw||{};
}

function configFromEnv(env = process.env) {
  const production = env.NODE_ENV === 'production';
  const foundation = foundationConfigFromEnv(env);
  const productMode = foundation.mode === 'product';
  const token = env.MCP_BRIDGE_TOKEN || '';
  const allowUnauthenticated = parseBoolean(env.MCP_BRIDGE_ALLOW_UNAUTHENTICATED, false);

  if (production && !productMode && !token && !allowUnauthenticated && !env.MCP_BRIDGE_USERS_JSON && !env.MCP_BRIDGE_CONFIG && !env.MCP_BRIDGE_CONFIG_JSON) {
    throw new Error(
      'MCP_BRIDGE_TOKEN is required in production. Set a long random token, ' +
      'or explicitly set MCP_BRIDGE_ALLOW_UNAUTHENTICATED=true for a private deployment.'
    );
  }
  if (token && (token.length < 24 || token.length > 4096)) {
    throw new Error('MCP_BRIDGE_TOKEN must be between 24 and 4096 characters long.');
  }
  const protocolVersion = env.MCP_BRIDGE_PROTOCOL_VERSION || DEFAULT_PROTOCOL_VERSION;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(protocolVersion)) {
    throw new Error('MCP_BRIDGE_PROTOCOL_VERSION must look like YYYY-MM-DD.');
  }

  const fileConfig = loadFileConfig(env);
  const users = normalizeUsers(parseJsonConfig(env.MCP_BRIDGE_USERS_JSON,'MCP_BRIDGE_USERS_JSON') ?? fileConfig.users);
  const servers = normalizeServers(fileConfig.servers, env);
  const allowPrivateEndpoints = parseBoolean(env.MCP_BRIDGE_ALLOW_PRIVATE_ENDPOINTS, false);
  if (production && productMode && allowPrivateEndpoints) {
    throw new Error('MCP_BRIDGE_ALLOW_PRIVATE_ENDPOINTS must not be enabled in production product mode; use an allowlisted egress profile or a separate private connector.');
  }
  const proxyEgressPolicyVerified = parseBoolean(env.MCP_BRIDGE_PROXY_EGRESS_POLICY_VERIFIED, false);
  if (production && productMode && env.MCP_BRIDGE_HTTPS_PROXY && !proxyEgressPolicyVerified) {
    throw new Error('Verify the egress proxy blocks private/metadata destinations and non-allowlisted ports (node scripts/admin.js egress verify-proxy), then set MCP_BRIDGE_PROXY_EGRESS_POLICY_VERIFIED=true.');
  }
  const scaling = scalingConfigFromEnv(env);
  const quotas = quotasFromEnv(env, fileConfig);
  const egress = egressFromEnv(env, fileConfig);
  foundation.quotas = quotas;
  foundation.egress = egress;
  foundation.allowPrivateEndpoints = allowPrivateEndpoints;
  if (production && !productMode && !token && users.length===0 && !allowUnauthenticated) throw new Error('MCP_BRIDGE_TOKEN or configured users are required in production.');
  return {
    users, servers,
    // Raw (pre-normalization) server definitions keep headersEnv /
    // clientSecretEnv references, which the Stage 7 export needs; the
    // normalized copies have secrets already resolved into headers.
    rawServers: Array.isArray(fileConfig.servers) ? fileConfig.servers : [],
    policy: normalizePolicy(fileConfig.policy || {}, 'policy'),
    catalogTtlMs: parsePositiveInt(env.MCP_BRIDGE_CATALOG_TTL_MS, 300000, 86400000),
    maxCatalogItems: parsePositiveInt(env.MCP_BRIDGE_MAX_CATALOG_ITEMS, 2000, 20000),
    maxSearchResults: parsePositiveInt(env.MCP_BRIDGE_MAX_SEARCH_RESULTS, 20, 100),
    auditEnabled: parseBoolean(env.MCP_BRIDGE_AUDIT_ENABLED, true),
    auditFile: env.MCP_BRIDGE_AUDIT_FILE || '', auditStdout: parseBoolean(env.MCP_BRIDGE_AUDIT_STDOUT,false),
    host: env.HOST || '127.0.0.1',
    port: parsePositiveInt(env.PORT, 10000, 65535),
    token,
    production,
    allowUnauthenticated,
    allowPrivateEndpoints,
    quotas,
    egress,
    proxyEgressPolicyVerified,
    maxBodyBytes: parsePositiveInt(env.MCP_BRIDGE_MAX_BODY_BYTES, 256 * 1024, 10 * 1024 * 1024),
    maxResponseBytes: parsePositiveInt(env.MCP_BRIDGE_MAX_RESPONSE_BYTES, 2 * 1024 * 1024, 50 * 1024 * 1024),
    requestTimeoutMs: parsePositiveInt(env.MCP_BRIDGE_TIMEOUT_MS, 30_000, 300_000),
    bodyTimeoutMs: parsePositiveInt(env.MCP_BRIDGE_BODY_TIMEOUT_MS, 10_000, 120_000),
    sessionTtlMs: parsePositiveInt(env.MCP_BRIDGE_SESSION_TTL_MS, 30 * 60 * 1000, 24 * 60 * 60 * 1000),
    maxSessions: parsePositiveInt(env.MCP_BRIDGE_MAX_SESSIONS, 100, 10_000),
    maxSessionsPerPrincipal: parsePositiveInt(env.MCP_BRIDGE_MAX_SESSIONS_PER_PRINCIPAL, 100, 10_000),
    rateLimitWindowMs: parsePositiveInt(env.MCP_BRIDGE_RATE_LIMIT_WINDOW_MS, 60_000, 3_600_000),
    rateLimitMax: parsePositiveInt(env.MCP_BRIDGE_RATE_LIMIT_MAX, 120, 1_000_000),
    failedLookupLimitMax: parsePositiveInt(env.MCP_BRIDGE_FAILED_LOOKUP_LIMIT_MAX, 20, 1_000_000),
    maxRateBuckets: parsePositiveInt(env.MCP_BRIDGE_MAX_RATE_BUCKETS, 10_000, 1_000_000),
    maxConcurrentRequests: parsePositiveInt(env.MCP_BRIDGE_MAX_CONCURRENT_REQUESTS, 50, 10_000),
    maxConcurrentPerClient: parsePositiveInt(env.MCP_BRIDGE_MAX_CONCURRENT_PER_CLIENT, 10, 10_000),
    maxConnections: parsePositiveInt(env.MCP_BRIDGE_MAX_CONNECTIONS, 200, 100_000),
    maxJsonDepth: parsePositiveInt(env.MCP_BRIDGE_MAX_JSON_DEPTH, 32, 256),
    maxJsonNodes: parsePositiveInt(env.MCP_BRIDGE_MAX_JSON_NODES, 20_000, 1_000_000),
    maxSseEvents: parsePositiveInt(env.MCP_BRIDGE_MAX_SSE_EVENTS, 1000, 100_000),
    cleanupIntervalMs: parsePositiveInt(env.MCP_BRIDGE_CLEANUP_INTERVAL_MS, 60_000, 3_600_000),
    protocolVersion,
    httpsProxy: env.MCP_BRIDGE_HTTPS_PROXY || '',
    scaling,
    oauth: foundation.oauth,
    foundation,
  };
}

// ---------------------------------------------------------------------------
// Endpoint validation and DNS pinning
// ---------------------------------------------------------------------------

function normalizeHttpsProxy(raw) {
  if (!raw) return null;
  if (typeof raw !== 'string' || raw.length > 2048) throw new Error('MCP_BRIDGE_HTTPS_PROXY is invalid.');
  let url;
  try { url = new URL(raw); } catch { throw new Error('MCP_BRIDGE_HTTPS_PROXY is invalid.'); }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('MCP_BRIDGE_HTTPS_PROXY must be an http(s) proxy origin.');
  }
  let username = '', password = '';
  try { username = decodeURIComponent(url.username); password = decodeURIComponent(url.password); }
  catch { throw new Error('MCP_BRIDGE_HTTPS_PROXY credentials are invalid.'); }
  const hostname = normalizeHostname(url.hostname);
  if (!hostname) throw new Error('MCP_BRIDGE_HTTPS_PROXY hostname is invalid.');
  return {
    protocol: url.protocol,
    hostname,
    port: url.port ? Number(url.port) : (url.protocol === 'https:' ? 443 : 80),
    username, password,
  };
}

async function resolveEndpoint(rawEndpoint, options) {
  if (typeof rawEndpoint !== 'string' || rawEndpoint.length === 0 || rawEndpoint.length > 2048) {
    throw new BridgeError('INVALID_ENDPOINT', 'A valid MCP endpoint URL is required.');
  }
  let url;
  try {
    url = new URL(rawEndpoint);
  } catch {
    throw new BridgeError('INVALID_ENDPOINT', 'The MCP endpoint is not a valid URL.');
  }
  if (url.username || url.password) {
    throw new BridgeError('INVALID_ENDPOINT', 'Credentials must not be embedded in the endpoint URL.');
  }
  if (url.hash) {
    throw new BridgeError('INVALID_ENDPOINT', 'The MCP endpoint URL must not contain a fragment.');
  }
  if (url.protocol !== 'https:' && !(options.allowPrivateEndpoints && url.protocol === 'http:')) {
    throw new BridgeError('INVALID_ENDPOINT', 'Only HTTPS MCP endpoints are allowed.');
  }

  // WHATWG URL parsing already normalizes decimal/octal/hex IPv4 forms and
  // percent-encoded hosts to dotted-quad, so literal checks see the real
  // IP. Stage 5 egress profile then decides port/origin/dynamic policy on
  // the IDNA-normalized hostname, before DNS or proxy CONNECT, so direct
  // and proxy paths enforce identical destination policy.
  let egress;
  try {
    egress = assertEgressAllowed(url, options.egress, {
      allowPrivate: Boolean(options.allowPrivateEndpoints),
      dynamic: Boolean(options.dynamic),
    });
  } catch (error) {
    throw new BridgeError(error.type || 'EGRESS_DENIED', error.message, error.status || 403);
  }
  const hostname = egress.hostname;
  url.hostname = net.isIPv6(hostname) ? `[${hostname}]` : hostname;

  const signal = options.signal;
  if (signal?.aborted) {
    throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
  }
  if (options.httpsProxy && url.protocol === 'https:') {
    // Explicit operator-configured egress proxy: the proxy resolves and
    // connects to the public hostname (required behind fake-IP DNS and
    // corporate egress controls). Egress profile, port allowlist, exact
    // origin, literal/local/metadata targets were already enforced
    // above; what the gateway cannot see is the proxy's own DNS answer,
    // so the proxy must also block private/metadata space after
    // resolution (verify with `admin.js egress verify-proxy`, attest
    // with MCP_BRIDGE_PROXY_EGRESS_POLICY_VERIFIED=true).
    return { url, hostname, port: egress.port, origin: egress.origin,
      addresses: [{ proxy: true }], viaProxy: true };
  }
  if (signal?.aborted) {
    throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
  }
  let addresses;
  if (net.isIP(hostname)) {
    addresses = [{ address: hostname, family: net.isIP(hostname) }];
  } else {
    const timeoutMs = options.deadline
      ? Math.max(0, options.deadline - Date.now())
      : (options.requestTimeoutMs || 30_000);
    if (timeoutMs <= 0) {
      throw new BridgeError('TIMEOUT', 'The MCP endpoint hostname lookup timed out.', 504);
    }
    // One timer and at most one abort listener for the whole lookup, both
    // removed in finally. Note dns.lookup itself cannot be cancelled: on
    // abort/timeout we abandon its result and never connect with it.
    let timer;
    let onAbort;
    try {
      addresses = await Promise.race([
        options.dnsLookup(hostname, { all: true, verbatim: true }),
        new Promise((_, reject) => {
          timer = setTimeout(
            () => reject(new BridgeError('TIMEOUT', 'The MCP endpoint hostname lookup timed out.', 504)),
            timeoutMs
          );
        }),
        ...(signal
          ? [new Promise((_, reject) => {
              onAbort = () => reject(new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499));
              signal.addEventListener('abort', onAbort, { once: true });
            })]
          : []),
      ]);
    } catch (error) {
      if (error instanceof BridgeError) throw error;
      throw new BridgeError('CONNECT_FAILED', 'The MCP endpoint hostname could not be resolved.', 502);
    } finally {
      clearTimeout(timer);
      if (onAbort) signal.removeEventListener('abort', onAbort);
    }
  }
  if (signal?.aborted) {
    throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
  }

  if (!Array.isArray(addresses) || addresses.length === 0 || addresses.length > 32) {
    throw new BridgeError('CONNECT_FAILED', 'The MCP endpoint hostname could not be resolved.', 502);
  }
  const checked = addresses.map((entry) => {
    const address = typeof entry === 'string' ? entry : entry?.address;
    const family = net.isIP(address || '');
    if (!family) {
      throw new BridgeError('CONNECT_FAILED', 'The MCP endpoint hostname could not be resolved.', 502);
    }
    return { address, family };
  });
  // Reject the whole answer if any address is blocked: a mixed public+private
  // answer must never give the transport a private address to fall back to.
  if (!options.allowPrivateEndpoints && checked.some(({ address }) => isBlockedIp(address))) {
    throw new BridgeError('INVALID_ENDPOINT', 'Private or local MCP destinations are not allowed.');
  }

  return { url, hostname, port: egress.port, origin: egress.origin, addresses: checked };
}

async function validateEndpoint(rawEndpoint, options) {
  const { url } = await resolveEndpoint(rawEndpoint, options);
  return url.toString();
}

// ---------------------------------------------------------------------------
// Secret handling
// ---------------------------------------------------------------------------

const SECRET_PATTERNS = [
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|password|secret)\s*[:=]\s*[^\s,;"']+/gi,
  /\bsk-[A-Za-z0-9_-]{8,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{8,}\b/g,
  /\b(?:postgres(?:ql)?|rediss?):\/\/[^\s/@]+(?::[^\s/@]*)?@/gi,
];

function redactSecrets(text, knownSecrets = []) {
  let result = String(text ?? '');
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) result = result.split(secret).join('[redacted]');
  }
  for (const pattern of SECRET_PATTERNS) result = result.replace(pattern, '[redacted]');
  return result;
}

function sanitizeForwardedHeaders(input) {
  if (input === undefined) return {};
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new BridgeError('INVALID_ARGUMENTS', 'headers must be an object when provided.');
  }
  const headers = {};
  for (const [rawName, rawValue] of Object.entries(input)) {
    const name = rawName.toLowerCase();
    if (!FORWARDED_HEADERS.has(name)) {
      throw new BridgeError(
        'INVALID_ARGUMENTS',
        'Only the authorization and x-api-key headers can be forwarded.'
      );
    }
    if (Object.hasOwn(headers, name)) {
      throw new BridgeError('INVALID_ARGUMENTS', 'Duplicate forwarded headers are not allowed.');
    }
    if (
      typeof rawValue !== 'string' ||
      rawValue.length === 0 ||
      rawValue.length > 8192 ||
      /[\u0000-\u001f\u007f]/.test(rawValue)
    ) {
      throw new BridgeError('INVALID_ARGUMENTS', 'A forwarded header has an invalid value.');
    }
    headers[name] = rawValue;
  }
  return headers;
}

// ---------------------------------------------------------------------------
// JSON shape limits
// ---------------------------------------------------------------------------

function assertJsonShape(value, config, label = 'JSON value') {
  const stack = [{ value, depth: 0 }];
  let nodes = 0;
  while (stack.length) {
    const current = stack.pop();
    nodes += 1;
    if (nodes > config.maxJsonNodes || current.depth > config.maxJsonDepth) {
      throw new BridgeError('INVALID_ARGUMENTS', `${label} is too deeply nested or too large.`);
    }
    if (current.value && typeof current.value === 'object') {
      const children = Array.isArray(current.value) ? current.value : Object.values(current.value);
      for (const child of children) stack.push({ value: child, depth: current.depth + 1 });
    }
  }
}

function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest();
}

function timingSafeEqual(a, b) {
  // Hash first so comparison time does not reveal the expected length.
  return crypto.timingSafeEqual(sha256(a), sha256(b));
}

function capStoredJson(value, maxBytes = 16 * 1024) {
  if (value === undefined || value === null) return null;
  try {
    const text = JSON.stringify(value);
    if (!text || Buffer.byteLength(text) > maxBytes) return null;
    return JSON.parse(text);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Gateway
// ---------------------------------------------------------------------------

function createGateway(userConfig = {}) {
  const config = {
    host: '127.0.0.1',
    port: 10000,
    token: '',
    production: false,
    allowUnauthenticated: false,
    allowPrivateEndpoints: false,
    maxBodyBytes: 256 * 1024,
    maxResponseBytes: 2 * 1024 * 1024,
    requestTimeoutMs: 30_000,
    bodyTimeoutMs: 10_000,
    sessionTtlMs: 30 * 60 * 1000,
    maxSessions: 100,
    maxSessionsPerPrincipal: 100,
    rateLimitWindowMs: 60_000,
    rateLimitMax: 120,
    failedLookupLimitMax: 20,
    maxRateBuckets: 10_000,
    maxConcurrentRequests: 50,
    maxConcurrentPerClient: 10,
    maxConnections: 200,
    maxJsonDepth: 32,
    maxJsonNodes: 20_000,
    maxSseEvents: 1000,
    cleanupIntervalMs: 60_000,
    protocolVersion: DEFAULT_PROTOCOL_VERSION,
    users: [], servers: [], policy: normalizePolicy({}, 'policy'),
    catalogTtlMs: 300000, maxCatalogItems: 2000, maxSearchResults: 20,
    auditEnabled: true, auditFile: '', auditLog: null, foundation: null, oauth: null,
    dnsLookup: dns.lookup,
    httpsProxy: '',
    quotas: null, egress: null, proxyEgressPolicyVerified: false, scaling: null, logger: null,
    transportImpl: null,
    tlsCa: undefined,
    now: () => Date.now(),
    ...userConfig,
  };

  config.users = normalizeUsers(config.users);
  config.servers = normalizeServers(config.servers, {});
  config.policy = normalizePolicy(config.policy || {}, 'policy');
  config.httpsProxy = normalizeHttpsProxy(config.httpsProxy);
  // Stage 5 tenancy: durable quota counters/profiles/jobs in product
  // mode, bounded in-memory equivalents in legacy mode. Explicit
  // gateway quotas/egress override the foundation defaults.
  config.egress = normalizeEgressProfile(config.egress || {}, 'egress',
    { allowPrivate: config.allowPrivateEndpoints });
  if (config.egress.requireDynamicAllowlist === undefined) {
    // Dynamic destinations are admin-allowlisted by default in product
    // mode; legacy mode keeps policy-gated dynamic servers under the
    // public-https port profile unless the operator requires a list.
    config.egress.requireDynamicAllowlist = config.foundation?.mode === 'product';
  }
  config.quotas = normalizeQuotas(config.quotas || {});
  let tenancy = config.foundation?.tenancy || null;
  if (tenancy && (userConfig.quotas || userConfig.egress)) {
    // Mutate defaults in place so every holder of the foundation
    // tenancy reference sees the same profiles/counters.
    tenancy.defaultQuotas = config.quotas;
    tenancy.defaultEgress = config.egress;
    tenancy.allowPrivate = config.allowPrivateEndpoints;
    tenancy.profileCache.clear();
  }
  if (!tenancy) {
    tenancy = new TenancyService(config.foundation?.database || null,
      config.foundation?.audit || null,
      { quotas: config.quotas, egress: config.egress,
        allowPrivate: config.allowPrivateEndpoints, now: config.now });
    if (config.foundation) config.foundation.tenancy = tenancy;
  }
  // ---- Stage 6 scaling / observability ---------------------------------
  config.scaling = normalizeScalingConfig(config.scaling || {});
  const scaling = config.scaling;
  const replicaId = scaling.replicaId || crypto.randomUUID();
  const metrics = createGatewayMetrics();
  const logger = config.logger || config.foundation?.logger || createLogger();
  const tracer = new Tracer({
    endpoint: scaling.traceEndpoint, headers: scaling.traceHeaders,
    sampleRatio: scaling.traceSampleRatio, onSpan: scaling.traceOnSpan,
    onDropped: (n = 1) => metrics.inc('tracer_dropped_spans_total', {}, n),
  });
  const requestContext = new AsyncLocalStorage();
  const breakers = new Map(); // registryKey:serverId -> CircuitBreaker
  let draining = false;
  let inflightHttp = 0;
  const httpSockets = new Set();
  const inflightAborters = new Set();
  let lastDegradeLog = 0;
  function noteDegrade(component) {
    metrics.inc('redis_operations_total', { op: component, outcome: 'degraded' });
    const now = Date.now();
    if (now - lastDegradeLog > 30_000) {
      lastDegradeLog = now;
      logger.warn('coordination_degraded', { component, mode: scaling.mode });
    }
  }
  let store = scaling.store || null;
  if (!store && scaling.redisUrl) {
    store = new RedisStore({
      url: scaling.redisUrl, prefix: scaling.redisPrefix, replicaId,
      connectTimeoutMs: scaling.redisConnectTimeoutMs,
      commandTimeoutMs: scaling.redisCommandTimeoutMs,
      onEvent: (event) => {
        metrics.set('redis_up', {}, event === 'ready' ? 1 : 0);
        if (event === 'ready') logger.info('redis_ready', { mode: scaling.mode });
      },
    });
  }
  if (store) {
    metrics.set('redis_up', {}, 0);
    tenancy.store = store;
    tenancy.bulkheadQueueMax = scaling.bulkheadQueueMax;
    tenancy.bulkheadQueueTimeoutMs = scaling.bulkheadQueueTimeoutMs;
    tenancy.leaseTtlMs = Math.min(600_000, config.requestTimeoutMs + 60_000);
    tenancy.replicaId = replicaId;
    tenancy.onDegrade = noteDegrade;
  } else {
    tenancy.bulkheadQueueMax = scaling.bulkheadQueueMax;
    tenancy.bulkheadQueueTimeoutMs = scaling.bulkheadQueueTimeoutMs;
  }
  function breakerFor(principal, serverId) {
    const key = `${registryKey(principal)}:server:${serverId}`;
    let breaker = breakers.get(key);
    if (!breaker) {
      if (breakers.size > 10000) breakers.clear();
      breaker = new CircuitBreaker({
        failureThreshold: scaling.breakerFailureThreshold,
        resetTimeoutMs: scaling.breakerResetMs, now: config.now,
        onTransition: (state) => {
          logger.warn('circuit_breaker_transition', { state });
          let worst = 0;
          for (const b of breakers.values()) {
            worst = Math.max(worst, b.state === 'open' ? 2 : b.state === 'half_open' ? 1 : 0);
          }
          metrics.set('circuit_breaker_state', { scope: 'upstream' }, worst);
        },
      });
      breakers.set(key, breaker);
    }
    return breaker;
  }
  async function withBreaker(principal, serverId, run) {
    const breaker = breakerFor(principal, serverId);
    let token;
    try { token = breaker.acquire(); }
    catch (error) {
      metrics.inc('circuit_breaker_rejections_total', { scope: 'upstream' });
      throw error;
    }
    try {
      const result = await run();
      breaker.succeed(token);
      return result;
    } catch (error) {
      breaker.fail(token, error);
      throw error;
    }
  }
  function publishInvalidation(type, logicalKey) {
    if (!store) return;
    const keyHash = crypto.createHash('sha256').update(String(logicalKey)).digest('hex');
    store.publish('invalidation', { type, keyHash, replicaId }).catch(() => {});
  }
  let storeReadyPromise = null;
  function storeReady() {
    if (!store) return Promise.resolve(null);
    if (!storeReadyPromise) {
      storeReadyPromise = (async () => {
        await store.start();
        metrics.set('redis_up', {}, (await store.ping()) ? 1 : 0);
        await store.subscribe('invalidation', (message) => {
          if (!message || message.replicaId === replicaId) return;
          if (message.type === 'profile') {
            for (const tenantId of tenancy.profileCache.keys()) {
              const hash = crypto.createHash('sha256').update(String(tenantId)).digest('hex');
              if (hash === message.keyHash) tenancy.invalidateProfile(tenantId);
            }
          } else if (message.type === 'session') {
            for (const map of [sessions, clientSessions]) {
              for (const id of map.keys()) {
                const hash = crypto.createHash('sha256').update(String(id)).digest('hex');
                if (hash === message.keyHash) map.delete(id);
              }
            }
          } else if (message.type === 'catalog') {
            for (const registry of registries.values()) {
              for (const state of registry.values()) {
                const hash = crypto.createHash('sha256').update(state.cacheKey).digest('hex');
                if (hash === message.keyHash) {
                  invalidateCatalog(state, { publish: false }); state.catalogExpiresAt = 0;
                }
              }
            }
          }
        }).catch(() => noteDegrade('subscribe'));
        return store;
      })().catch(() => { noteDegrade('start'); return store; });
    }
    return storeReadyPromise;
  }
  // Start coordination eagerly; requests degrade safely until it is up.
  if (store) storeReady();
  const sessions = new Map();
  const clientSessions = new Map();
  const registries = new Map();
  const oauthFlows = new Map();
  // Stage 4 gateway OAuth. Config comes from env (via foundation) or
  // programmatically; it requires the product foundation for persistence.
  config.oauth = config.oauth && config.oauth.mode
    ? config.oauth : normalizeOAuthConfig(config.oauth || { mode: 'off' });
  if (config.oauth.mode !== 'off' &&
      !(config.foundation?.mode === 'product' && config.foundation.oauthStore)) {
    throw new Error('Gateway OAuth requires product mode with the OAuth store.');
  }
  let externalVerifier = null;
  let embeddedAuthServer = null;
  let oauthReadyPromise = null;
  const rateBuckets = new Map();
  const concurrentByClient = new Map();
  let concurrentRequests = 0;
  let pendingConnects = 0;
  const pendingByPrincipal = new Map();

  let lastOAuthCleanup = 0;
  function cleanup() {
    const now = config.now();
    if (config.foundation?.oauthStore && now - lastOAuthCleanup > 10 * 60000) {
      lastOAuthCleanup = now;
      config.foundation.oauthStore.cleanupExpired().catch(() => {});
    }
    for (const [id, session] of sessions) {
      if (session.expiresAt <= now) sessions.delete(id);
    }
    for (const [key, bucket] of rateBuckets) {
      if (bucket.resetAt <= now) rateBuckets.delete(key);
    }
    for (const [id, session] of clientSessions) if (session.expiresAt <= now) clientSessions.delete(id);
    for (const [state, flow] of oauthFlows) if (flow.expiresAt <= now) oauthFlows.delete(state);
    for (const [key, count] of concurrentByClient) {
      if (count <= 0) concurrentByClient.delete(key);
    }
  }

  const cleanupTimer = setInterval(cleanup, config.cleanupIntervalMs);
  cleanupTimer.unref?.();

  function legacyPrincipalFor(req) {
    const header = req.headers.authorization || '';
    const match = /^Bearer[ \t]+([^\s]+)$/i.exec(header);
    if (match && match[1].length <= 4096) {
      let found = null;
      for (const user of config.users) if (timingSafeEqual(match[1], user.token)) found = user;
      if (found) return { id: found.id, authenticated: true, policy: found.policy };
      if (config.token && timingSafeEqual(match[1], config.token)) {
        return { id: 'legacy:' + sha256(config.token).toString('hex'), authenticated: true, policy: config.policy };
      }
    }
    if (!config.token && config.users.length === 0) return { id: 'unauthenticated', authenticated: false, policy: config.policy };
    throw new BridgeError('UNAUTHORIZED', 'A valid Bearer token is required.', 401);
  }
  function wwwAuthenticate() {
    if (config.oauth.mode === 'off' || !config.oauth.publicUrl) return 'Bearer';
    return `Bearer resource_metadata="${config.oauth.publicUrl}/.well-known/oauth-protected-resource", scope="mcp:read mcp:call"`;
  }
  async function principalFor(req) {
    const identity = config.foundation?.identity;
    if (config.foundation?.mode === 'product' && identity) {
      const header = req.headers.authorization || '';
      const match = /^Bearer[ \t]+([^\s]+)$/i.exec(header);
      if (!match || match[1].length > 8192) throw new BridgeError('UNAUTHORIZED', 'A valid Bearer ' + 'token is required.', 401);
      const presented = match[1];
      // Routing only (never authorization): API tokens carry the mb_ prefix;
      // JWTs go to the external verifier, which verifies signature, issuer,
      // audience and expiry with jose; anything else is tried as an embedded
      // opaque access token, then as an imported legacy API token.
      const isApiToken = presented.startsWith('mb_');
      const jwtParts = presented.split('.');
      const looksJwt = jwtParts.length === 3 && jwtParts.every((p) => /^[A-Za-z0-9_-]+$/.test(p));
      try {
        if (!isApiToken && looksJwt && externalVerifier) {
          return await externalVerifier.authenticate(presented);
        }
        if (!isApiToken && embeddedAuthServer) {
          try { return await embeddedAuthServer.authenticate(presented); }
          catch (error) { if (error?.status !== 401) throw error; }
        }
        return await identity.authenticate(presented);
      } catch (error) {
        if (error?.status === 401) throw new BridgeError('UNAUTHORIZED', 'A valid Bearer ' + 'token is required.', 401);
        throw error;
      }
    }
    return legacyPrincipalFor(req);
  }
  function requireScope(principal, scopes) {
    if (!principal.tenantId) return; // legacy principals are governed by static policy only
    if (!scopes.some((scope) => (principal.scopes || []).includes(scope))) {
      throw new BridgeError('FORBIDDEN', 'API token scope does not allow this operation.', 403);
    }
  }

  function clientKey(req) {
    return req.socket.remoteAddress || 'unknown';
  }

  function checkRateLimitLocal(key, max) {
    const now = config.now();
    let bucket = rateBuckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      if (!bucket && rateBuckets.size >= config.maxRateBuckets) {
        cleanup();
        if (rateBuckets.size >= config.maxRateBuckets) {
          throw new BridgeError('RATE_LIMITED', 'Too many requests. Try again later.', 429);
        }
      }
      bucket = { count: 0, resetAt: now + config.rateLimitWindowMs };
      rateBuckets.set(key, bucket);
    }
    bucket.count += 1;
    if (bucket.count > max) {
      const error = new BridgeError('RATE_LIMITED', 'Too many requests. Try again later.', 429);
      error.retryAfterMs = Math.max(1, bucket.resetAt - now);
      throw error;
    }
  }
  // Scaled mode: fixed-window counters are shared across replicas in
  // Redis (atomic Lua INCR+PEXPIRE). An outage degrades to the bounded
  // per-replica limiter — still limited, never unlimited, and a denied
  // request is denied either way.
  async function checkRateLimit(key, max = config.rateLimitMax) {
    const bucketClass = String(key).split('|')[0].slice(0, 32) || 'other';
    try {
      if (store) {
        try {
          const result = await store.rateLimit(key, max, config.rateLimitWindowMs);
          metrics.inc('redis_operations_total', { op: 'rate_limit', outcome: 'ok' });
          metrics.set('redis_up', {}, 1);
          if (!result.allowed) {
            const error = new BridgeError('RATE_LIMITED', 'Too many requests. Try again later.', 429);
            error.retryAfterMs = result.retryAfterMs;
            throw error;
          }
          return;
        } catch (error) {
          if (error?.type === 'RATE_LIMITED') throw error;
          metrics.set('redis_up', {}, 0);
          noteDegrade('rate_limit');
          checkRateLimitLocal(key, max);
          return;
        }
      }
      checkRateLimitLocal(key, max);
    } catch (error) {
      if (error?.type === 'RATE_LIMITED') {
        metrics.inc('rate_limit_denials_total', { bucket: bucketClass });
      }
      throw error;
    }
  }

  function acquireConcurrency(req, principal) {
    const key = `${clientKey(req)}|${principal.id}`;
    const perClient = concurrentByClient.get(key) || 0;
    if (concurrentRequests >= config.maxConcurrentRequests || perClient >= config.maxConcurrentPerClient) {
      throw new BridgeError('RATE_LIMITED', 'Too many concurrent requests. Try again later.', 429);
    }
    concurrentRequests += 1;
    concurrentByClient.set(key, perClient + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      concurrentRequests = Math.max(0, concurrentRequests - 1);
      const current = (concurrentByClient.get(key) || 1) - 1;
      if (current <= 0) concurrentByClient.delete(key);
      else concurrentByClient.set(key, current);
    };
  }

  // Quota consumption with audit on denial. QuotaError becomes a 429
  // BridgeError carrying metric + retry-after; the destination/arguments
  // are never included.
  async function consumeQuota(principal, amounts, { serverId = null } = {}) {
    try {
      return await tenancy.consume(principal, amounts, { serverId });
    } catch (error) {
      if (error instanceof QuotaError) {
        metrics.inc('quota_denials_total', { metric: error.metric || 'other' });
        audit({ event: 'quota_exceeded', principal: principal?.id,
          tenantId: principal?.tenantId, userId: principal?.userId,
          tokenId: principal?.tokenId, role: principal?.role,
          server: serverId, outcome: 'denied', errorType: 'QUOTA_EXCEEDED',
          metric: error.metric });
        const denied = new BridgeError('QUOTA_EXCEEDED', error.message, 429);
        denied.metric = error.metric;
        denied.retryAfterMs = error.retryAfterMs;
        throw denied;
      }
      throw error;
    }
  }
  async function egressProfileFor(principal, definition = null) {
    if (definition?.egress) return definition.egress;
    if (principal?.tenantId) return (await tenancy.profileFor(principal.tenantId)).egress;
    return config.egress;
  }
  function registryKey(principal) {
    // Explicit tenant-prefixed cache/registry key: catalogs, dynamic
    // servers and upstream sessions are never shared across tenants or
    // users, even when server IDs collide.
    return principal?.tenantId
      ? `tenant:${principal.tenantId}:user:${principal.userId}`
      : `principal:${principal?.id || 'unauthenticated'}`;
  }

  // One pinned HTTP(S) request: DNS was resolved and validated once, and the
  // socket connects to that exact address. TLS SNI and certificate identity
  // still use the original hostname, and the Host header is preserved. With
  // an explicit egress proxy, CONNECT delegates public-host resolution to
  // that trusted proxy, then TLS still terminates at the original hostname.
  async function pinnedRequest({ resolved, address, headers, body, signal, deadline, method = 'POST' }) {
    if (config.transportImpl) {
      return config.transportImpl({ resolved, address, headers, body, signal, deadline, method });
    }
    const { url, hostname } = resolved;
    const isHttps = url.protocol === 'https:';
    const targetPort = url.port ? Number(url.port) : (isHttps ? 443 : 80);
    const hostHeader = url.port
      ? `${net.isIPv6(hostname) ? `[${hostname}]` : hostname}:${url.port}`
      : (net.isIPv6(hostname) ? `[${hostname}]` : hostname);

    let activeRequest = null;
    let activeSocket = null;
    let timer = null;
    let onAbort = null;
    let cleanedUp = false;
    const cleanupTransport = () => {
      if (cleanedUp) return;
      cleanedUp = true;
      if (timer) clearTimeout(timer);
      if (onAbort) signal?.removeEventListener?.('abort', onAbort);
    };
    const interrupt = (code, message) => {
      const error = new Error(message);
      error.code = code;
      activeRequest?.destroy?.(error);
      activeSocket?.destroy?.(error);
    };
    timer = setTimeout(
      () => interrupt('BRIDGE_TIMEOUT', 'Remote request timed out.'),
      Math.max(1, deadline - Date.now())
    );
    if (signal) {
      onAbort = () => interrupt('BRIDGE_CLIENT_ABORT', 'Client disconnected.');
      if (signal.aborted) queueMicrotask(onAbort);
      else signal.addEventListener('abort', onAbort, { once: true });
    }

    async function proxyTlsSocket() {
      const proxy = config.httpsProxy;
      const authority = connectAuthority(hostname, targetPort);
      const proxyTransport = proxy.protocol === 'https:' ? https : http;
      const proxyHeaders = { host: authority, 'proxy-connection': 'keep-alive' };
      if (proxy.username || proxy.password) {
        proxyHeaders['proxy-authorization'] =
          `Basic ${Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64')}`;
      }
      const tunnel = await new Promise((resolve, reject) => {
        let settled = false;
        const fail = (error) => { if (!settled) { settled = true; reject(error); } };
        const req = proxyTransport.request({
          protocol: proxy.protocol,
          host: proxy.hostname,
          port: proxy.port,
          method: 'CONNECT',
          path: authority,
          agent: false,
          headers: proxyHeaders,
          ...(proxy.protocol === 'https:'
            ? { servername: net.isIP(proxy.hostname) ? undefined : proxy.hostname, rejectUnauthorized: true, ca: config.tlsCa, ALPNProtocols: ['http/1.1'] }
            : {}),
        });
        activeRequest = req;
        req.once('connect', (response, socket, head) => {
          if (response.statusCode !== 200) {
            socket.destroy();
            const error = new Error('Egress proxy refused the connection.');
            error.code = 'BRIDGE_PROXY_REFUSED';
            return fail(error);
          }
          if (head?.length) socket.unshift(head);
          if (!settled) { settled = true; resolve(socket); }
        });
        req.once('response', (response) => {
          response.destroy();
          const error = new Error('Egress proxy refused the connection.');
          error.code = 'BRIDGE_PROXY_REFUSED';
          fail(error);
        });
        req.once('error', fail);
        req.end();
      });
      activeSocket = tunnel;
      activeRequest = null;
      return await new Promise((resolve, reject) => {
        let settled = false;
        const socket = tls.connect({
          socket: tunnel,
          servername: net.isIP(hostname) ? undefined : hostname,
          rejectUnauthorized: true,
          ca: config.tlsCa,
          ALPNProtocols: ['http/1.1'],
          checkServerIdentity: (_host, cert) => tls.checkServerIdentity(hostname, cert),
        });
        activeSocket = socket;
        socket.once('secureConnect', () => { if (!settled) { settled = true; resolve(socket); } });
        socket.once('error', (error) => { if (!settled) { settled = true; reject(error); } });
      });
    }

    async function proxyHttpRequest(socket) {
      const headerLines = [
        `${method} ${url.pathname}${url.search} HTTP/1.1`,
        `host: ${hostHeader}`,
        'connection: close',
        'accept-encoding: identity',
      ];
      for (const [name, value] of Object.entries(headers)) {
        const lower = name.toLowerCase();
        if (['host', 'connection', 'content-length', 'accept-encoding', 'proxy-authorization'].includes(lower)) continue;
        if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(name) || /[\r\n]/.test(String(value))) {
          throw new Error('Invalid upstream request header.');
        }
        headerLines.push(`${lower}: ${value}`);
      }
      if (body) headerLines.push(`content-length: ${Buffer.byteLength(body)}`);
      const requestHead = `${headerLines.join('\r\n')}\r\n\r\n`;

      return await new Promise((resolve, reject) => {
        let settled = false;
        let response = null;
        // Strict anti-smuggling parser (src/security/proxy-http.js):
        // duplicate framing headers, CL+TE, non-chunked TE, obs-fold,
        // control bytes, oversized heads/trailers/bodies and bytes
        // after the body are all protocol errors. Decoded body bytes
        // are capped inside the parser, and socket reads pause when
        // the downstream consumer applies backpressure.
        const parser = new ProxyHttpResponseParser({
          maxBodyBytes: config.maxResponseBytes,
        });
        const fail = (error) => {
          if (!settled) { settled = true; reject(error); }
          else response?.destroy?.(error);
        };
        const handleEvents = (events) => {
          for (const event of events) {
            if (event.type === 'headers') {
              response = new PassThrough();
              response.statusCode = event.statusCode;
              response.headers = event.headers;
              const destroyResponse = response.destroy.bind(response);
              response.destroy = (error) => {
                socket.destroy(error); return destroyResponse(error);
              };
              activeRequest = response;
              if (!settled) { settled = true; resolve(response); }
            } else if (event.type === 'body') {
              if (response && !response.destroyed) {
                if (!response.write(event.chunk)) {
                  socket.pause();
                  response.once('drain', () => socket.resume());
                }
              }
            } else if (event.type === 'end') {
              if (response && !response.destroyed && !response.writableEnded) {
                response.end();
              }
              socket.destroy();
            }
          }
        };
        socket.on('data', (chunk) => {
          try { handleEvents(parser.push(chunk)); }
          catch (error) { socket.destroy(error); fail(error); }
        });
        socket.once('error', fail);
        socket.once('close', () => {
          cleanupTransport();
          if (!settled) {
            const error = new Error('Egress proxy connection closed before a response.');
            error.code = 'BRIDGE_PROXY_CLOSED';
            fail(error);
          } else if (response && !response.destroyed && !response.writableEnded) {
            try { handleEvents(parser.eof()); }
            catch (error) { response.destroy(error); }
          }
        });
        socket.write(requestHead);
        if (body) socket.write(body);
      });
    }

    try {
      if (resolved.viaProxy) {
        const socket = await proxyTlsSocket();
        if (signal?.aborted) {
          socket.destroy();
          const error = new Error('Client disconnected.');
          error.code = 'BRIDGE_CLIENT_ABORT';
          throw error;
        }
        return await proxyHttpRequest(socket);
      }
      const transport = isHttps ? https : http;
      return await new Promise((resolve, reject) => {
        let settled = false;
        const fail = (error) => { if (!settled) { settled = true; reject(error); } };
        const request = transport.request(
          {
            protocol: url.protocol,
            host: address.address,
            family: address.family,
            port: targetPort,
            path: `${url.pathname}${url.search}`,
            method,
            agent: false,
            headers: { ...headers, host: hostHeader, ...(body ? { 'content-length': Buffer.byteLength(body) } : {}) },
            ...(isHttps
              ? {
                  servername: net.isIP(hostname) ? undefined : hostname,
                  rejectUnauthorized: true,
                  ca: config.tlsCa,
                  ALPNProtocols: ['http/1.1'],
                  checkServerIdentity: (_host, cert) => tls.checkServerIdentity(hostname, cert),
                }
              : {}),
          },
          (response) => { if (!settled) { settled = true; resolve(response); } }
        );
        activeRequest = request;
        // Timer/listener live until request close, not merely headers, so
        // abort/deadline also stop a streaming response body.
        request.on('error', (error) => { cleanupTransport(); fail(error); });
        request.on('close', cleanupTransport);
        request.end(body || undefined);
      });
    } catch (error) {
      cleanupTransport();
      activeSocket?.destroy?.();
      throw error;
    }
  }

  async function readRemoteBody(response, deadline, signal) {
    const declared = Number(response.headers?.['content-length']);
    if (Number.isFinite(declared) && declared > config.maxResponseBytes) {
      response.destroy?.();
      throw new BridgeError('REMOTE_RESPONSE_TOO_LARGE', 'The remote MCP response exceeded the configured size limit.', 502);
    }
    if (signal?.aborted) {
      response.destroy?.();
      throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
    }
    const chunks = [];
    let total = 0;
    const iterator = response[Symbol.asyncIterator]
      ? response[Symbol.asyncIterator]()
      : (async function* () { yield Buffer.from(String(response.body ?? '')); })();

    // Exactly one abort listener and one deadline timer for the entire
    // body, however many chunks arrive. The previous implementation added
    // a fresh { once: true } abort listener inside every Promise.race
    // iteration and never removed it on success, so a long SSE stream
    // accumulated listeners on the request signal until Node emitted
    // MaxListenersExceededWarning (and retained every reject closure).
    // Both are removed/cleared in finally on every exit path: success,
    // upstream error, client abort, deadline and size-limit breach.
    let timer;
    let onAbort;
    const interrupted = new Promise((_, reject) => {
      const remaining = deadline - Date.now();
      timer = setTimeout(
        () => reject(new BridgeError('TIMEOUT', 'The remote MCP request timed out.', 504)),
        Math.max(0, remaining)
      );
      if (signal) {
        onAbort = () => reject(new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499));
        signal.addEventListener('abort', onAbort, { once: true });
      }
    });
    // The race below attaches handlers, but if the body finishes first and
    // the timer/abort somehow fires before finally runs, this keeps the
    // rejection from ever being unhandled.
    interrupted.catch(() => {});

    try {
      while (true) {
        const step = await Promise.race([iterator.next(), interrupted]);
        if (step.done) break;
        const chunk = Buffer.isBuffer(step.value) ? step.value : Buffer.from(step.value);
        total += chunk.length;
        if (total > config.maxResponseBytes) {
          throw new BridgeError('REMOTE_RESPONSE_TOO_LARGE', 'The remote MCP response exceeded the configured size limit.', 502);
        }
        chunks.push(chunk);
      }
    } catch (error) {
      // Stop the upstream stream/iterator, not just our reading of it.
      // Do not await iterator.return(): a hostile iterator could make it
      // hang past the deadline; destroy() is what closes the real socket.
      response.destroy?.();
      try { iterator.return?.()?.catch?.(() => {}); } catch { /* already broken */ }
      throw error;
    } finally {
      clearTimeout(timer);
      if (onAbort) signal.removeEventListener('abort', onAbort);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  // Incremental upstream SSE consumption (Stage 6 backpressure): events
  // are parsed as they arrive with per-event, total-byte, event-count
  // and idle-drip caps, and the upstream socket is destroyed as soon as
  // the matching JSON-RPC response arrives instead of buffering a whole
  // (potentially endless) stream. Exactly one abort listener is held for
  // the whole stream, as in readRemoteBody.
  async function readRemoteSse(response, deadline, signal, expectedId) {
    const declared = Number(response.headers?.['content-length']);
    if (Number.isFinite(declared) && declared > config.maxResponseBytes) {
      response.destroy?.();
      throw new BridgeError('REMOTE_RESPONSE_TOO_LARGE', 'The remote MCP response exceeded the configured size limit.', 502);
    }
    if (signal?.aborted) {
      response.destroy?.();
      throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
    }
    const iterator = response[Symbol.asyncIterator]
      ? response[Symbol.asyncIterator]()
      : (async function* () { yield Buffer.from(String(response.body ?? '')); })();
    const decoder = new TextDecoder();
    const parser = new SseParser();
    let total = 0;
    let events = 0;
    let onAbort;
    let rejectInterrupted;
    const interrupted = new Promise((_, reject) => { rejectInterrupted = reject; });
    interrupted.catch(() => {});
    if (signal) {
      onAbort = () => rejectInterrupted(new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499));
      signal.addEventListener('abort', onAbort, { once: true });
    }
    const parseBlock = (block) => {
      // Every dispatched block counts against the event cap, including
      // empty/comment-shaped ones, so floods cannot hide behind data
      // that never parses.
      events += 1;
      if (events > config.maxSseEvents) {
        metrics.inc('sse_events_total', { outcome: 'too_many' });
        throw new BridgeError('REMOTE_TOOL_ERROR', 'Remote MCP returned too many SSE events.', 502);
      }
      if (Buffer.byteLength(block.data) > scaling.maxSseEventBytes) {
        throw new BridgeError('REMOTE_RESPONSE_TOO_LARGE', 'The remote MCP SSE event exceeded the configured size limit.', 502);
      }
      if (!block.data || block.data === '[DONE]') return undefined;
      let message;
      try { message = parseJsonStrict(block.data); }
      catch { metrics.inc('sse_events_total', { outcome: 'invalid' }); return undefined; }
      const matched = message && typeof message === 'object' && !Array.isArray(message) &&
        (expectedId !== undefined
          ? message.id === expectedId
          : (message.result !== undefined || message.error !== undefined));
      metrics.inc('sse_events_total', { outcome: matched ? 'matched' : 'notification' });
      return matched ? message : undefined;
    };
    try {
      while (true) {
        let timer;
        const idleMs = Math.min(scaling.sseIdleTimeoutMs, Math.max(0, deadline - Date.now()));
        const step = await Promise.race([
          iterator.next(),
          interrupted,
          new Promise((_, reject) => {
            timer = setTimeout(() => reject(new BridgeError(
              Date.now() >= deadline ? 'TIMEOUT' : 'CONNECT_FAILED',
              Date.now() >= deadline
                ? 'The remote MCP request timed out.'
                : 'The remote MCP SSE stream stalled.', Date.now() >= deadline ? 504 : 502)),
            Math.max(0, idleMs));
          }),
        ]).finally(() => clearTimeout(timer));
        if (step.done) break;
        const chunk = Buffer.isBuffer(step.value) ? step.value : Buffer.from(step.value);
        total += chunk.length;
        if (total > config.maxResponseBytes) {
          throw new BridgeError('REMOTE_RESPONSE_TOO_LARGE', 'The remote MCP response exceeded the configured size limit.', 502);
        }
        const blocks = parser.push(decoder.decode(chunk, { stream: true }));
        if (parser.pendingBytes > scaling.maxSseEventBytes) {
          throw new BridgeError('REMOTE_RESPONSE_TOO_LARGE', 'The remote MCP SSE event exceeded the configured size limit.', 502);
        }
        for (const block of blocks) {
          const matched = parseBlock(block);
          if (matched !== undefined) {
            // Early termination: stop pulling from the upstream instead
            // of draining notifications we will never use.
            response.destroy?.();
            try { iterator.return?.()?.catch?.(() => {}); } catch { /* already broken */ }
            return matched;
          }
        }
      }
      for (const block of [...parser.push(decoder.decode()), ...parser.end()]) {
        const matched = parseBlock(block);
        if (matched !== undefined) return matched;
      }
      return null;
    } catch (error) {
      response.destroy?.();
      try { iterator.return?.()?.catch?.(() => {}); } catch { /* already broken */ }
      if (error instanceof BridgeError) throw error;
      if (signal?.aborted) throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
      if (Date.now() >= deadline) throw new BridgeError('TIMEOUT', 'The remote MCP request timed out.', 504);
      throw new BridgeError('CONNECT_FAILED', 'The remote MCP connection closed before a complete response.', 502);
    } finally {
      if (onAbort) signal.removeEventListener('abort', onAbort);
    }
  }

  async function remoteRequestOnce(sessionLike, payload, signal, options = {}) {
    const deadline = options.deadline || Date.now() + (options.timeoutMs || sessionLike.timeoutMs || config.requestTimeoutMs);
    // Resolve and validate on every request, then pin the socket to a
    // validated address. A later DNS answer that turns private is rejected
    // before connecting, and the transport never re-resolves the hostname.
    const resolved = await resolveEndpoint(sessionLike.endpoint, { ...config, signal, deadline,
      egress: sessionLike.egress || config.egress, dynamic: Boolean(sessionLike.dynamic) });
    const headers = {
      'content-type': options.contentType || 'application/json',
      accept: options.accept || 'application/json, text/event-stream',
      ...sessionLike.headers,
      ...(options.headers || {}),
    };
    const traceSpan = requestContext.getStore()?.span;
    if (traceSpan?.traceparent) headers.traceparent = traceSpan.traceparent;
    if (sessionLike.sessionId) headers['mcp-session-id'] = sessionLike.sessionId;
    if (sessionLike.protocolVersion) headers['mcp-protocol-version'] = sessionLike.protocolVersion;
    const body = options.rawBody !== undefined ? options.rawBody : JSON.stringify(payload);

    let lastConnectError = null;
    // Try at most four validated addresses, and only fall through on a
    // connection failure before any response was received.
    for (const address of resolved.addresses.slice(0, 4)) {
      if (signal?.aborted) {
        throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
      }
      let response;
      try {
        response = await pinnedRequest({ resolved, address, headers, body, signal, deadline, method: options.method || 'POST' });
      } catch (error) {
        if (error?.code === 'BRIDGE_TIMEOUT') {
          throw new BridgeError('TIMEOUT', 'The remote MCP request timed out.', 504);
        }
        if (error?.code === 'BRIDGE_CLIENT_ABORT' || signal?.aborted) {
          throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
        }
        lastConnectError = error;
        if (Date.now() >= deadline) break;
        continue;
      }

      if (signal?.aborted) {
        response.destroy?.();
        throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
      }
      const status = response.statusCode ?? response.status;
      const responseHeaders = response.headers || {};
      const headerValue = (name) =>
        typeof responseHeaders.get === 'function' ? responseHeaders.get(name) : responseHeaders[name];

      if (REDIRECT_STATUSES.has(status)) {
        response.destroy?.();
        throw new BridgeError('CONNECT_FAILED', 'Redirects from MCP endpoints are not allowed.', 502);
      }
      if (status < 200 || status >= 300) {
        // Never read or reflect the upstream error body: it may contain
        // credentials or other secrets echoed by a hostile/buggy server.
        response.destroy?.();
        const type = status === 401 || status === 403 ? 'AUTH_REQUIRED' : 'REMOTE_TOOL_ERROR';
        throw new BridgeError(type, `Remote MCP returned HTTP ${status}.`, 502);
      }

      let sessionId = headerValue('mcp-session-id') || sessionLike.sessionId || null;
      if (sessionId !== null && (typeof sessionId !== 'string' || sessionId.length > 512 || /[\u0000-\u001f\u007f]/.test(sessionId))) {
        response.destroy?.();
        throw new BridgeError('REMOTE_TOOL_ERROR', 'Remote MCP returned an invalid session header.', 502);
      }
      if (status === 202) {
        response.destroy?.();
        return { data: null, sessionId };
      }

      const responseContentType = String(headerValue('content-type') || '');
      if (responseContentType.includes('text/event-stream') &&
          options.expectJsonRpc !== false) {
        const data = await readRemoteSse(response, deadline, signal, payload.id);
        if (!data || typeof data !== 'object' || Array.isArray(data)) {
          throw new BridgeError('REMOTE_TOOL_ERROR', 'Remote MCP returned an invalid JSON-RPC response.', 502);
        }
        if (payload.id !== undefined && data.id !== payload.id) {
          throw new BridgeError('REMOTE_TOOL_ERROR', 'Remote MCP returned a mismatched JSON-RPC response.', 502);
        }
        assertJsonShape(data, config, 'Remote MCP response');
        return { data, sessionId };
      }
      let text;
      try { text = await readRemoteBody(response, deadline, signal); }
      catch (error) {
        if (error instanceof BridgeError) throw error;
        if (signal?.aborted) throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
        if (Date.now() >= deadline) throw new BridgeError('TIMEOUT', 'The remote MCP request timed out.', 504);
        throw new BridgeError('CONNECT_FAILED', 'The remote MCP connection closed before a complete response.', 502);
      }
      if (text.trim() === '') return { data: null, sessionId };

      const contentType = String(headerValue('content-type') || '');
      let data;
      if (contentType.includes('text/event-stream')) {
        data = parseSse(text, payload.id, config.maxSseEvents, scaling.maxSseEventBytes);
      } else {
        try {
          data = parseJsonStrict(text);
        } catch {
          data = parseSse(text, payload.id, config.maxSseEvents, scaling.maxSseEventBytes);
        }
      }
      if (options.expectJsonRpc === false) {
        assertJsonShape(data, config, 'Remote response');
        return { data, sessionId, status, headers: responseHeaders };
      }
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        throw new BridgeError('REMOTE_TOOL_ERROR', 'Remote MCP returned an invalid JSON-RPC response.', 502);
      }
      if (payload.id !== undefined && data.id !== payload.id) {
        throw new BridgeError('REMOTE_TOOL_ERROR', 'Remote MCP returned a mismatched JSON-RPC response.', 502);
      }
      assertJsonShape(data, config, 'Remote MCP response');
      return { data, sessionId };
    }

    if (Date.now() >= deadline) {
      throw new BridgeError('TIMEOUT', 'The remote MCP request timed out.', 504);
    }
    void lastConnectError;
    throw new BridgeError('CONNECT_FAILED', 'Could not reach the remote MCP endpoint.', 502);
  }

  const RETRYABLE_REMOTE_METHODS = new Set([
    'initialize', 'notifications/initialized', 'ping', 'tools/list',
    'resources/list', 'resources/read', 'prompts/list', 'prompts/get',
  ]);
  async function remoteRequest(sessionLike, payload, signal, options = {}) {
    const deadline = Date.now() + (options.timeoutMs || sessionLike.timeoutMs || config.requestTimeoutMs);
    const retryable = options.method === undefined && RETRYABLE_REMOTE_METHODS.has(payload?.method);
    for (let attempt = 0; attempt < (retryable ? 3 : 1); attempt++) {
      try {
        return await remoteRequestOnce(sessionLike, payload, signal, { ...options, deadline });
      } catch (error) {
        // Live servers/proxies occasionally close after headers. Retry idempotent
        // requests only; never retry tools/call or OAuth writes.
        if (!retryable || attempt > 1 || error?.type !== 'CONNECT_FAILED' || signal?.aborted || Date.now() + (attempt + 1) * 250 >= deadline) throw error;
        metrics.inc('upstream_retries_total',
          { method_class: String(payload?.method || 'other').replace('/', '_') });
        // Jittered backoff so a failure storm does not retry in lockstep.
        // Only the idempotent method set above ever reaches this line;
        // tools/call and OAuth writes are never retried.
        const backoff = (attempt + 1) * 250 + Math.floor(Math.random() * 100);
        await new Promise(resolve => setTimeout(resolve, backoff));
      }
    }
    throw new BridgeError('CONNECT_FAILED', 'Could not reach the remote MCP endpoint.', 502);
  }

  function unwrapRemote(data) {
    if (!data) return null;
    if (data.error) {
      // Do not reflect upstream error text or data; both can carry secrets.
      const code = Number.isInteger(data.error.code) ? ` (code ${data.error.code})` : '';
      throw new BridgeError('REMOTE_TOOL_ERROR', `Remote MCP returned an error${code}.`, 502);
    }
    return data.result !== undefined ? data.result : data;
  }

  function publicSession(session, { includeId = true } = {}) {
    let origin = null;
    try {
      origin = new URL(session.endpoint).origin;
    } catch {
      origin = null;
    }
    return {
      ...(includeId ? { connection_id: session.id } : {}),
      // Origin only: endpoint paths/queries can themselves contain tokens.
      endpoint_origin: origin,
      server_info: session.serverInfo,
      protocol_version: session.protocolVersion,
      connected_at: session.connectedAt,
      last_used_at: session.lastUsedAt,
      expires_at: new Date(session.expiresAt).toISOString(),
    };
  }

  async function connect(params, principal, signal) {
    cleanup();
    const owned = [...sessions.values()].filter((session) => session.ownerId === principal.id).length;
    const pendingOwned = pendingByPrincipal.get(principal.id) || 0;
    if (
      sessions.size + pendingConnects >= config.maxSessions ||
      owned + pendingOwned >= config.maxSessionsPerPrincipal
    ) {
      throw new BridgeError('SESSION_LIMIT', 'The maximum number of MCP sessions has been reached.', 429);
    }
    // Reserve the slot before any await so parallel connects cannot race
    // past the session limits.
    pendingConnects += 1;
    pendingByPrincipal.set(principal.id, pendingOwned + 1);
    try {
      await consumeQuota(principal, { dynamic_servers: 1, cost_units: 10 });
      if (typeof params.endpoint !== 'string') {
        throw new BridgeError('INVALID_ENDPOINT', 'A valid MCP endpoint URL is required.');
      }
      const endpoint = params.endpoint;
      const headers = sanitizeForwardedHeaders(params.headers);
      const draft = { endpoint, headers, sessionId: null, protocolVersion: null,
        dynamic: true, egress: await egressProfileFor(principal) };
      const initializeId = crypto.randomUUID();
      const initialized = await remoteRequest(draft, {
        jsonrpc: '2.0',
        id: initializeId,
        method: 'initialize',
        params: {
          protocolVersion: config.protocolVersion,
          capabilities: {},
          clientInfo: { name: 'mcp-bridge', version: VERSION },
        },
      }, signal);
      const result = unwrapRemote(initialized.data);
      const negotiatedProtocol =
        typeof result?.protocolVersion === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(result.protocolVersion)
          ? result.protocolVersion
          : config.protocolVersion;
      const now = config.now();
      const session = {
        id: crypto.randomBytes(32).toString('base64url'),
        ownerId: principal.id,
        tenantId: principal.tenantId || null,
        userId: principal.userId || null,
        endpoint,
        headers,
        dynamic: true,
        egress: draft.egress,
        sessionId: initialized.sessionId,
        protocolVersion: negotiatedProtocol,
        serverInfo: capStoredJson(result?.serverInfo),
        capabilities: capStoredJson(result?.capabilities),
        connectedAt: new Date(now).toISOString(),
        lastUsedAt: new Date(now).toISOString(),
        expiresAt: now + config.sessionTtlMs,
      };
      sessions.set(session.id, session);

      await remoteRequest(session, {
        jsonrpc: '2.0',
        method: 'notifications/initialized',
        params: {},
      }, signal).catch((error) => {
        if (error?.type === 'CLIENT_ABORTED') {
          // The client never received the connection_id; do not leave an
          // orphaned session (with forwarded credentials) behind.
          sessions.delete(session.id);
          throw error;
        }
      });
      if (signal?.aborted) {
        sessions.delete(session.id);
        throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
      }
      // Scaled mode: share the dynamic session across replicas only as an
      // AES-256-GCM envelope (it may carry forwarded credentials). Without
      // a session encryption key it stays local to this replica (sticky
      // routing required); plaintext credentials never enter Redis.
      if (store && scaling.sessionEncryptionKey) {
        try {
          const { egress, ...persisted } = session;
          await store.set('dynsession', session.id,
            encryptJson(scaling.sessionEncryptionKey, persisted, session.id),
            config.sessionTtlMs);
          metrics.inc('redis_operations_total', { op: 'session', outcome: 'ok' });
        } catch {
          sessions.delete(session.id);
          metrics.set('redis_up', {}, 0);
          throw new BridgeError('SCALING_UNAVAILABLE',
            'Coordination store is temporarily unavailable.', 503);
        }
      }

      return publicSession(session);
    } finally {
      pendingConnects = Math.max(0, pendingConnects - 1);
      const current = (pendingByPrincipal.get(principal.id) || 1) - 1;
      if (current <= 0) pendingByPrincipal.delete(principal.id);
      else pendingByPrincipal.set(principal.id, current);
    }
  }

  async function getSession(connectionId, principal, req) {
    cleanup();
    let session = typeof connectionId === 'string' ? sessions.get(connectionId) : undefined;
    if (!session && store && scaling.sessionEncryptionKey &&
        typeof connectionId === 'string' && connectionId.length <= 128) {
      try {
        const envelope = await store.get('dynsession', connectionId);
        const persisted = envelope
          ? decryptJson(scaling.sessionEncryptionKey, envelope, connectionId) : null;
        if (persisted && persisted.id === connectionId &&
            persisted.expiresAt > config.now()) {
          session = { ...persisted, egress: await egressProfileFor(principal) };
          sessions.set(session.id, session);
        }
      } catch { noteDegrade('session'); /* fail closed below */ }
    }
    if (!session || session.ownerId !== principal.id ||
        (session.tenantId || null) !== (principal.tenantId || null)) {
      // Stricter bucket for guessing/enumeration attempts. The error is the
      // same for unknown, expired and other-owner IDs.
      await checkRateLimit(`failed-lookup|${clientKey(req)}|${principal.id}`, config.failedLookupLimitMax);
      throw new BridgeError('UNKNOWN_CONNECTION', 'Unknown or expired connection_id.', 404);
    }
    const now = config.now();
    session.lastUsedAt = new Date(now).toISOString();
    session.expiresAt = now + config.sessionTtlMs;
    if (store && scaling.sessionEncryptionKey) {
      const { egress, ...persisted } = session;
      store.set('dynsession', session.id,
        encryptJson(scaling.sessionEncryptionKey, persisted, session.id),
        config.sessionTtlMs).catch(() => noteDegrade('session'));
    }
    return session;
  }

  // -------------------------------------------------------------------------
  // Product layer: multi-server registry, policies, catalog, OAuth, audit
  // -------------------------------------------------------------------------
  function audit(event) {
    if (!config.auditEnabled) return;
    const safe = {
      ts: new Date(config.now()).toISOString(), event: event.event,
      principal: event.principal || null, tenant_id: event.tenantId || null,
      user_id: event.userId || null, token_id: event.tokenId || null, role: event.role || null,
      server: event.server || null,
      tool: event.tool || null, outcome: event.outcome || null,
      duration_ms: event.durationMs ?? null, response_bytes: event.responseBytes ?? null,
      error_type: event.errorType || null, metric: event.metric || null,
      origin: event.origin || null,
    };
    try {
      if (typeof config.auditLog === 'function') config.auditLog(safe);
      else if (config.auditFile) fs.appendFileSync(config.auditFile, JSON.stringify(safe) + '\n', { mode: 0o600 });
      else if (config.auditEnabled && config.auditStdout) console.log(JSON.stringify(safe));
    } catch { /* local audit sink must never break or leak into the request path */ }
    if (config.foundation?.audit) {
      config.foundation.audit.append({
        tenantId: safe.tenant_id, actorType: safe.user_id ? 'user' : 'principal',
        actorId: safe.user_id || safe.principal, eventType: safe.event,
        resourceType: safe.server ? 'mcp_server' : null, resourceId: safe.server,
        outcome: safe.outcome === 'error' ? 'error' : 'ok',
        details: { tool: safe.tool, token_id: safe.token_id, role: safe.role, duration_ms: safe.duration_ms, response_bytes: safe.response_bytes, error_type: safe.error_type, metric: safe.metric, origin: safe.origin },
      }).catch(() => config.foundation.logger?.error('durable_audit_failed', { event_type: safe.event }));
    }
  }
  function globMatch(pattern, value) {
    const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
    return new RegExp(`^${escaped}$`, 'i').test(value);
  }
  function allowedByList(list, value) { return !list || list.some(p => globMatch(p, value)); }
  function deniedByList(list, value) { return (list || []).some(p => globMatch(p, value)); }
  function policyLayers(principal, definition) {
    // Global, user/principal and server policies all apply cumulatively.
    // Dedupe by identity so a legacy token principal that reuses the global
    // policy object is not double-counted.
    const layers = [];
    for (const policy of [config.policy, principal?.policy, definition?.policy]) {
      if (policy && !layers.includes(policy)) layers.push(policy);
    }
    return layers;
  }
  function intersectAllowLists(lists) {
    const defined = lists.filter((list) => Array.isArray(list));
    if (!defined.length) return undefined;
    // Keep patterns from the first list that overlap every other list;
    // assertToolListed additionally checks the concrete tool against the
    // merged result, and deny lists below always veto.
    return defined[0].filter((pattern) => defined.slice(1).every((list) =>
      list.some((other) => globMatch(other, pattern) || globMatch(pattern, other))));
  }
  function effectivePolicy(principal, definition) {
    const layers = policyLayers(principal, definition);
    const explicit = layers.filter((policy) => policy.writePolicyExplicit);
    return {
      readOnly: layers.some((policy) => policy.readOnly),
      // Most restrictive explicit write policy wins: deny > confirm > allow.
      // With no explicit policy the default is confirm (fail-closed).
      writePolicy: ['deny','confirm','allow'].find((v) =>
        explicit.some((policy) => policy.writePolicy === v)) || 'confirm',
      writePolicyExplicit: explicit.length > 0,
      allowServers: intersectAllowLists(layers.map((policy) => policy.allowServers)),
      denyServers: [...new Set(layers.flatMap((policy) => policy.denyServers || []))],
      allowTools: intersectAllowLists(layers.map((policy) => policy.allowTools)),
      denyTools: [...new Set(layers.flatMap((policy) => policy.denyTools || []))],
      readTools: [...new Set(layers.flatMap((policy) => policy.readTools || []))],
      // Dynamic servers need an explicit allow and no explicit disable at
      // any layer; an absent/default false does not veto a user allow.
      allowDynamicServers: layers.some((policy) => policy.allowDynamicServers) &&
        !layers.some((policy) => policyMeta(policy)?.allowDynamicExplicit && !policy.allowDynamicServers),
    };
  }
  function grantFor(principal, definition) {
    if (!principal.tenantId) return null;
    if (definition.dynamic) return { server_id: definition.id, allowed_tools: null, denied_tools: [], write_policy: 'require_approval', unknown_tool_policy: 'require_approval', required_approvers: null };
    const applicable = (principal.grants || []).filter((g) =>
      g.server_id === definition.id || g.server_id === '*');
    if (!applicable.length) return null;
    // Merge every applicable grant fail-closed instead of most-specific
    // wins: a role/wildcard restriction must not vanish behind a user or
    // exact-server allow. Deny lists union, allow lists intersect, the
    // most restrictive write/unknown policy wins, approvers take the max.
    const rank = { deny: 0, require_approval: 1, confirm: 1, allow: 2 };
    const mostRestrictive = (values, fallback) => values
      .map((v) => (v === 'confirm' ? 'require_approval' : v))
      .filter((v) => v in rank)
      .sort((a, b) => rank[a] - rank[b])[0] || fallback;
    const approvers = applicable.map((g) => g.required_approvers)
      .filter((v) => Number.isInteger(v) && v > 0);
    return {
      server_id: definition.id,
      allowed_tools: intersectAllowLists(applicable.map((g) => g.allowed_tools)),
      denied_tools: [...new Set(applicable.flatMap((g) => g.denied_tools || []))],
      write_policy: mostRestrictive(applicable.map((g) => g.write_policy), 'require_approval'),
      unknown_tool_policy: mostRestrictive(applicable.map((g) => g.unknown_tool_policy), 'require_approval'),
      required_approvers: approvers.length ? Math.max(...approvers) : null,
    };
  }
  function assertServerAllowed(principal, definition) {
    const policy = effectivePolicy(principal, definition);
    if (!allowedByList(policy.allowServers, definition.id) || deniedByList(policy.denyServers, definition.id)) {
      throw new BridgeError('POLICY_DENIED', 'This MCP server is not allowed for this user.', 403);
    }
    if (principal.tenantId) {
      if (Array.isArray(principal.serverRestrictions) && !principal.serverRestrictions.includes(definition.id)) {
        throw new BridgeError('POLICY_DENIED', 'This MCP server is outside the API token restrictions.', 403);
      }
      const grant = grantFor(principal, definition);
      if (!grant) throw new BridgeError('POLICY_DENIED', 'No server grant allows this MCP server for this user.', 403);
      policy.grant = grant;
    }
    return policy;
  }
  function toolKey(serverId, toolName) { return `${serverId}:${toolName}`; }
  function assertToolListed(principal, definition, tool) {
    const policy = assertServerAllowed(principal, definition);
    const key = toolKey(definition.id, tool.name);
    if ((!allowedByList(policy.allowTools, key) && !allowedByList(policy.allowTools, tool.name)) || deniedByList(policy.denyTools, key) || deniedByList(policy.denyTools, tool.name)) {
      throw new BridgeError('POLICY_DENIED', 'This MCP tool is not allowed for this user.', 403);
    }
    const grant = policy.grant;
    if (grant && ((!allowedByList(grant.allowed_tools, key) && !allowedByList(grant.allowed_tools, tool.name)) ||
        deniedByList(grant.denied_tools, key) || deniedByList(grant.denied_tools, tool.name))) {
      throw new BridgeError('POLICY_DENIED', 'This MCP tool is not allowed by the server grant.', 403);
    }
    return policy;
  }
  // Policy precedence (documented in docs/APPROVALS.md), fail-closed:
  //   1. denyTools/denyServers/allow-list exclusion at any layer vetoes.
  //   2. readOnly at any layer vetoes writes/unknown tools.
  //   3. Explicit writePolicy deny > confirm/require_approval > allow,
  //      across global + user + server (+ grant in product mode).
  //   4. No explicit allow means no direct write execution.
  // Upstream annotations are untrusted hints in both modes. Legacy mode
  // has no approval channel or durable classification, so a tool executes
  // as a read only when the operator classified it via policy.readTools
  // and it carries no destructiveHint; otherwise it is a write/unknown
  // tool governed by writePolicy. Product mode uses operator
  // classification bound to the catalog digest instead.
  function legacyWriteAllowed(principal, definition) {
    const layers = policyLayers(principal, definition);
    if (layers.some((policy) => policy.readOnly)) return false;
    const explicit = layers.filter((policy) => policy.writePolicyExplicit);
    if (explicit.some((policy) => policy.writePolicy !== 'allow')) return false;
    return explicit.some((policy) => policy.writePolicy === 'allow');
  }
  function legacyOperatorRead(principal, definition, tool) {
    if (tool.annotations?.destructiveHint === true) return false;
    const key = toolKey(definition.id, tool.name);
    return policyLayers(principal, definition).some((policy) =>
      (policy.readTools || []).some((pattern) => globMatch(pattern, key) || globMatch(pattern, tool.name)));
  }
  function productWritePolicy(principal, definition, grant) {
    const layers = policyLayers(principal, definition);
    if (principal.role === 'readonly' || layers.some((policy) => policy.readOnly)) return 'deny';
    const values = [
      grant?.write_policy,
      ...layers.filter((policy) => policy.writePolicyExplicit)
        .map((policy) => (policy.writePolicy === 'confirm' ? 'require_approval' : policy.writePolicy)),
    ].filter(Boolean);
    if (values.includes('deny')) return 'deny';
    if (values.includes('require_approval')) return 'require_approval';
    return values.includes('allow') ? 'allow' : 'require_approval';
  }
  function registryFor(principal) {
    const key = registryKey(principal);
    let registry = registries.get(key);
    if (!registry) { registry = new Map(); registries.set(key, registry); }
    for (const definition of config.servers) {
      if (!registry.has(definition.id)) registry.set(definition.id, newServerState(definition, false, principal));
    }
    return registry;
  }
  function newServerState(definition, dynamic, principal = null) {
    return {
      definition, dynamic, connected: false, connecting: null, catalogRefreshing: null, active: 0,
      cacheKey: `${registryKey(principal)}:server:${definition.id}`,
      upstream: { endpoint: definition.endpoint, headers: sanitizeForwardedHeaders(definition.headers), sessionId: null, protocolVersion: null, timeoutMs: definition.timeoutMs, dynamic, egress: definition.egress },
      serverInfo: null, capabilities: null, catalog: null, catalogExpiresAt: 0,
      lastUsedAt: null, lastErrorType: null,
      oauth: definition.oauth ? { ...definition.oauth, accessToken: null, expiresAt: 0, refreshToken: definition.oauth.refreshToken || null } : null,
    };
  }
  function publicServer(principal, state) {
    let origin = null; try { origin = new URL(state.definition.endpoint).origin; } catch {}
    let allowed = true; try { assertServerAllowed(principal, state.definition); } catch { allowed = false; }
    return { id: state.definition.id, name: state.definition.name, description: state.definition.description,
      endpoint_origin: origin, dynamic: state.dynamic, allowed, connected: state.connected,
      server_info: state.serverInfo, catalog_cached: Boolean(state.catalog && state.catalogExpiresAt > config.now()),
      tool_count: state.catalog?.tools.length ?? null, resource_count: state.catalog?.resources.length ?? null,
      prompt_count: state.catalog?.prompts.length ?? null, last_used_at: state.lastUsedAt, last_error_type: state.lastErrorType,
      oauth_configured: Boolean(state.oauth),
      egress_profile: (state.definition.egress || config.egress).profile };
  }
  async function secureJsonRequest(url, { method='GET', headers={}, body='', contentType, signal, timeoutMs, egress } = {}) {
    const fake = { endpoint: url, headers: {}, sessionId: null, protocolVersion: null, timeoutMs, egress };
    const response = await remoteRequest(fake, {}, signal, { method, rawBody: body, headers, contentType, accept: 'application/json', expectJsonRpc: false, timeoutMs });
    return response.data;
  }
  // Raw pinned request for OAuth libraries (openid-client / jose): same
  // DNS validation, socket pinning, proxy policy, redirect rejection, size
  // and deadline limits as MCP traffic, but non-2xx statuses are returned
  // (OAuth error responses are protocol data for the library, never
  // reflected to gateway callers).
  async function rawRemoteRequest(url, { method = 'GET', headers = {}, body = '', signal, timeoutMs, egress } = {}) {
    const deadline = Date.now() + (timeoutMs || config.requestTimeoutMs);
    const resolved = await resolveEndpoint(url, { ...config, signal, deadline,
      egress: egress || config.egress });
    const requestHeaders = { accept: 'application/json', ...headers };
    let lastError = null;
    for (const address of resolved.addresses.slice(0, 4)) {
      if (signal?.aborted) throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
      let response;
      try {
        response = await pinnedRequest({ resolved, address, headers: requestHeaders, body, signal, deadline, method });
      } catch (error) {
        if (error?.code === 'BRIDGE_TIMEOUT') throw new BridgeError('TIMEOUT', 'The remote request timed out.', 504);
        if (error?.code === 'BRIDGE_CLIENT_ABORT' || signal?.aborted) {
          throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
        }
        lastError = error;
        if (Date.now() >= deadline) break;
        continue;
      }
      const status = response.statusCode ?? response.status;
      if (REDIRECT_STATUSES.has(status)) {
        response.destroy?.();
        throw new BridgeError('CONNECT_FAILED', 'Redirects from OAuth endpoints are not allowed.', 502);
      }
      const text = await readRemoteBody(response, deadline, signal);
      const responseHeaders = {};
      const rawHeaders = response.headers || {};
      if (typeof rawHeaders.forEach === 'function') rawHeaders.forEach((v, k) => { responseHeaders[k.toLowerCase()] = v; });
      else for (const [k, v] of Object.entries(rawHeaders)) responseHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
      return { status, headers: responseHeaders, text };
    }
    void lastError;
    throw new BridgeError('CONNECT_FAILED', 'Could not reach the remote OAuth endpoint.', 502);
  }
  // Fetch-API adapter over rawRemoteRequest for openid-client/jose customFetch.
  async function pinnedFetch(url, options = {}) {
    const headers = {};
    const rawHeaders = options.headers || {};
    if (typeof rawHeaders.forEach === 'function') rawHeaders.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    else if (Array.isArray(rawHeaders)) for (const [k, v] of rawHeaders) headers[String(k).toLowerCase()] = v;
    else for (const [k, v] of Object.entries(rawHeaders)) headers[k.toLowerCase()] = v;
    let body = '';
    if (options.body !== undefined && options.body !== null) {
      body = typeof options.body === 'string' ? options.body
        : options.body instanceof URLSearchParams ? options.body.toString()
        : Buffer.isBuffer(options.body) ? options.body.toString('utf8')
        : String(options.body);
    }
    const result = await rawRemoteRequest(String(url), {
      method: options.method || 'GET', headers, body, signal: options.signal || null,
      egress: options.egress,
    });
    return new Response(result.text, { status: result.status, headers: result.headers });
  }
  async function fetchJsonPinned(url, { signal, timeoutMs, egress } = {}) {
    return secureJsonRequest(url, { signal, timeoutMs, egress });
  }
  // Attach egress transport to the vault and build gateway OAuth verifiers.
  // Defined here because the gateway owns SSRF/proxy policy.
  if (config.foundation?.vault) {
    config.foundation.vault.transport = { fetchJson: fetchJsonPinned, pinnedFetch };
    config.foundation.vault.publicUrl = config.oauth.publicUrl;
    config.foundation.vault.allowPrivate = config.allowPrivateEndpoints;
  }
  if (config.oauth.external) {
    externalVerifier = new ExternalOidcVerifier(config.oauth.external,
      config.foundation.oauthStore, config.foundation.identity,
      { fetchJson: fetchJsonPinned, pinnedFetch });
  }
  if (config.oauth.embedded) {
    embeddedAuthServer = new EmbeddedAuthorizationServer(config.oauth.embedded,
      config.foundation.oauthStore, config.foundation.identity,
      { resource: config.oauth.resource });
  }
  function oauthReady() {
    if (!embeddedAuthServer) return Promise.resolve(null);
    if (!oauthReadyPromise) oauthReadyPromise = embeddedAuthServer.init();
    return oauthReadyPromise;
  }
  // Legacy/shared-config upstream OAuth discovery, now issuer/origin
  // pinned: metadata must claim the configured issuer (or, for
  // protected-resource discovery, the advertised authorization server),
  // and endpoints must share the issuer origin unless the operator listed
  // the exact cross-origin origins in oauth.approvedEndpointOrigins.
  async function discoverOAuth(state, signal) {
    const oauth = state.oauth; if (!oauth) return null;
    if (oauth.authorizationEndpoint && oauth.tokenEndpoint && oauth.discoveryValidated) return oauth;
    const { validateUpstreamMetadata } = require('./oauth/vault');
    let metadata = null;
    let expectedIssuer = oauth.issuer ? oauth.issuer.replace(/\/$/, '') : null;
    if (expectedIssuer) {
      metadata = await secureJsonRequest(`${expectedIssuer}/.well-known/oauth-authorization-server`, { signal, timeoutMs: state.definition.timeoutMs }).catch(() => null)
        || await secureJsonRequest(`${expectedIssuer}/.well-known/openid-configuration`, { signal, timeoutMs: state.definition.timeoutMs }).catch(() => null);
    }
    if (!metadata && !oauth.tokenEndpoint) {
      const origin = new URL(state.definition.endpoint).origin;
      const resourceMeta = await secureJsonRequest(`${origin}/.well-known/oauth-protected-resource`, { signal, timeoutMs: state.definition.timeoutMs }).catch(() => null);
      const authServer = resourceMeta?.authorization_servers?.[0];
      if (authServer) {
        expectedIssuer = String(authServer).replace(/\/$/, '');
        metadata = await secureJsonRequest(`${expectedIssuer}/.well-known/oauth-authorization-server`, { signal, timeoutMs: state.definition.timeoutMs }).catch(() => null)
          || await secureJsonRequest(`${expectedIssuer}/.well-known/openid-configuration`, { signal, timeoutMs: state.definition.timeoutMs }).catch(() => null);
        if (resourceMeta.resource && !oauth.resource) oauth.resource = resourceMeta.resource;
      }
    }
    if (metadata || oauth.tokenEndpoint) {
      const validated = validateUpstreamMetadata(metadata || {
        issuer: expectedIssuer || new URL(oauth.tokenEndpoint).origin,
        authorization_endpoint: oauth.authorizationEndpoint,
        token_endpoint: oauth.tokenEndpoint,
      }, {
        issuer: expectedIssuer || (oauth.tokenEndpoint ? new URL(oauth.tokenEndpoint).origin : null),
        authorization_endpoint: oauth.authorizationEndpoint,
        token_endpoint: oauth.tokenEndpoint,
        approved_endpoint_origins: oauth.approvedEndpointOrigins || [],
      }, { allowPrivate: config.allowPrivateEndpoints });
      oauth.issuer = validated.issuer;
      oauth.authorizationEndpoint = validated.authorization_endpoint || oauth.authorizationEndpoint;
      oauth.tokenEndpoint = validated.token_endpoint;
      oauth.discoveryValidated = true;
    }
    return oauth;
  }
  async function oauthTokenRequest(state, params, signal) {
    await discoverOAuth(state, signal);
    const oauth = state.oauth;
    if (!oauth?.tokenEndpoint || !oauth.clientId) throw new BridgeError('AUTH_REQUIRED', 'OAuth is not fully configured for this MCP server.', 502);
    const form = new URLSearchParams(params);
    form.set('client_id', oauth.clientId);
    if (oauth.resource) form.set('resource', oauth.resource);
    const headers = {};
    if (oauth.clientSecret) headers.authorization = 'Basic ' + Buffer.from(`${encodeURIComponent(oauth.clientId)}:${encodeURIComponent(oauth.clientSecret)}`).toString('base64');
    const data = await secureJsonRequest(oauth.tokenEndpoint, { method: 'POST', body: form.toString(), contentType: 'application/x-www-form-urlencoded', headers, signal, timeoutMs: state.definition.timeoutMs });
    if (!data || typeof data.access_token !== 'string' || !data.access_token || data.access_token.length > 8192) {
      throw new BridgeError('AUTH_REQUIRED', 'OAuth token endpoint returned an invalid response.', 502);
    }
    oauth.accessToken = data.access_token;
    oauth.expiresAt = config.now() + Math.max(30, Math.min(Number(data.expires_in) || 3600, 86400)) * 1000 - 30000;
    if (typeof data.refresh_token === 'string' && data.refresh_token) oauth.refreshToken = data.refresh_token;
    return oauth.accessToken;
  }
  function sharedCredentialAllowed(state) {
    // Legacy mode keeps the historical shared-config behavior. Product mode
    // requires an explicit organization service-account declaration.
    if (config.foundation?.mode !== 'product') return true;
    return state.definition.oauth?.credentialMode === 'service' ||
      state.definition.credentialMode === 'service';
  }
  // Resolve upstream auth headers for one request. Product mode order:
  // per-user vault credential, explicit org service vault credential, then
  // shared config only when declared a service account. Otherwise the
  // caller must authorize their own upstream account.
  async function upstreamAuthHeaders(principal, state, signal) {
    if (config.foundation?.mode === 'product' && principal.tenantId && config.foundation.vault) {
      const resolved = await config.foundation.vault.getAccessToken(principal, state.definition.id, { signal });
      if (resolved?.headers) return { ...resolved.headers };
      if (resolved?.token) return { authorization: `Bearer ${resolved.token}` };
      if (!sharedCredentialAllowed(state) &&
          (state.oauth || state.upstream.headers.authorization || state.upstream.headers['x-api-key'])) {
        throw new BridgeError('AUTH_REQUIRED',
          'This server requires your own upstream credential in product mode; shared config credentials are not used unless declared an organization service account.', 401);
      }
    }
    if (state.oauth) {
      const token = await ensureOAuthToken(state, signal);
      if (token) return { authorization: `Bearer ${token}` };
    }
    return {};
  }
  async function ensureOAuthToken(state, signal) {
    if (!state.oauth) return null;
    if (state.oauth.accessToken && state.oauth.expiresAt > config.now()) return state.oauth.accessToken;
    if (state.oauth.refreshToken) {
      try { return await oauthTokenRequest(state, { grant_type: 'refresh_token', refresh_token: state.oauth.refreshToken }, signal); }
      catch (e) { if (state.oauth.grantType !== 'client_credentials') throw e; }
    }
    if (state.oauth.grantType === 'client_credentials' || (state.oauth.clientSecret && !state.oauth.authorizationEndpoint)) {
      return oauthTokenRequest(state, { grant_type: 'client_credentials', ...(state.oauth.scopes.length ? { scope: state.oauth.scopes.join(' ') } : {}) }, signal);
    }
    throw new BridgeError('AUTH_REQUIRED', 'OAuth authorization is required for this MCP server.', 401);
  }
  async function upstreamRequestInner(principal, state, method, params, signal, options = {}) {
    assertServerAllowed(principal, state.definition);
    const maxConcurrent = state.definition.maxConcurrent || 5;
    if (state.active >= maxConcurrent) throw new BridgeError('RATE_LIMITED', 'Too many concurrent requests for this MCP server.', 429);
    // Noisy-neighbor bulkheads: tenant, user, tenant+server and global
    // per-server concurrency, fail-fast (no unbounded queue).
    let releaseBulkheads;
    try {
      releaseBulkheads = await tenancy.acquireUpstreamBulkheads(principal, state.definition.id, signal);
    } catch (error) {
      if (error instanceof QuotaError) {
        metrics.inc('bulkhead_rejections_total', { scope: 'upstream' });
        const denied = new BridgeError('QUOTA_EXCEEDED', error.message, 429);
        denied.metric = error.metric; denied.retryAfterMs = error.retryAfterMs;
        throw denied;
      }
      throw error;
    }
    state.active += 1;
    const started = Date.now();
    try {
      state.upstream.egress = await egressProfileFor(principal, state.definition);
      const authHeaders = await upstreamAuthHeaders(principal, state, signal);
      const baseHeaders = { ...state.upstream.headers };
      if (config.foundation?.mode === 'product' && !sharedCredentialAllowed(state)) {
        delete baseHeaders.authorization; delete baseHeaders['x-api-key'];
      }
      const response = await remoteRequest(
        { ...state.upstream, headers: { ...baseHeaders, ...authHeaders } },
        { jsonrpc: '2.0', id: crypto.randomUUID(), method, params }, signal);
      state.upstream.sessionId = response.sessionId;
      state.lastUsedAt = new Date(config.now()).toISOString(); state.lastErrorType = null;
      const result = unwrapRemote(response.data);
      const responseBytes = Buffer.byteLength(JSON.stringify(result ?? null));
      audit({ event: 'upstream_request', principal: principal.id, tenantId: principal.tenantId, userId: principal.userId, tokenId: principal.tokenId, role: principal.role, server: state.definition.id, tool: method === 'tools/call' ? params?.name : null, outcome: 'ok', durationMs: Date.now()-started, responseBytes });
      // Response-byte budget. Reads/catalog/search results are withheld
      // when the budget is exhausted; a write that may already have
      // executed upstream is always reported truthfully (record mode)
      // and the exhausted budget blocks subsequent work.
      try {
        await consumeQuota(principal, { response_bytes: responseBytes },
          { serverId: state.definition.id });
      } catch (error) {
        if (options.byteQuotaMode !== 'record') throw error;
      }
      return result;
    } catch (error) {
      state.lastErrorType = error?.type || 'INTERNAL_ERROR';
      audit({ event: 'upstream_request', principal: principal.id, tenantId: principal.tenantId, userId: principal.userId, tokenId: principal.tokenId, role: principal.role, server: state.definition.id, tool: method === 'tools/call' ? params?.name : null, outcome: 'error', durationMs: Date.now()-started, errorType: state.lastErrorType });
      throw error;
    } finally {
      state.active = Math.max(0, state.active - 1);
      releaseBulkheads();
    }
  }
  const METHOD_CLASSES = { 'tools/call': 'tools_call', 'tools/list': 'tools_list',
    'resources/list': 'resources_list', 'resources/read': 'resources_read',
    'prompts/list': 'prompts_list', 'prompts/get': 'prompts_get',
    initialize: 'initialize', ping: 'ping' };
  async function upstreamRequest(principal, state, method, params, signal, options = {}) {
    const methodClass = METHOD_CLASSES[method] || 'other';
    const parent = requestContext.getStore()?.span?.context || null;
    const span = tracer.startSpan('mcp.upstream', {
      parent, attributes: { 'mcp.method_class': methodClass } });
    const started = Date.now();
    try {
      const result = await requestContext.run({ span }, () =>
        withBreaker(principal, state.definition.id, () =>
          upstreamRequestInner(principal, state, method, params, signal, options)));
      metrics.inc('upstream_requests_total', { method_class: methodClass, outcome: 'ok' });
      metrics.observe('upstream_request_duration_seconds', { method_class: methodClass },
        (Date.now() - started) / 1000);
      span.end({ outcome: 'ok' });
      return result;
    } catch (error) {
      metrics.inc('upstream_requests_total', { method_class: methodClass, outcome: 'error' });
      metrics.observe('upstream_request_duration_seconds', { method_class: methodClass },
        (Date.now() - started) / 1000);
      span.end({ outcome: 'error', 'error.type': error?.type || 'INTERNAL_ERROR' });
      throw error;
    }
  }
  async function ensureConnected(principal, state, signal) {
    assertServerAllowed(principal, state.definition);
    if (state.connected) return state;
    if (state.connecting) return state.connecting;
    state.connecting = (async () => {
      state.upstream.egress = await egressProfileFor(principal, state.definition);
      const authHeaders = await upstreamAuthHeaders(principal, state, signal);
      const baseHeaders = { ...state.upstream.headers };
      if (config.foundation?.mode === 'product' && !sharedCredentialAllowed(state)) {
        delete baseHeaders.authorization; delete baseHeaders['x-api-key'];
      }
      const upstream = { ...state.upstream, headers: { ...baseHeaders, ...authHeaders } };
      const { initialized, result } = await withBreaker(principal, state.definition.id, async () => {
        const init = await remoteRequest(upstream, { jsonrpc:'2.0', id:crypto.randomUUID(), method:'initialize', params:{ protocolVersion: config.protocolVersion, capabilities:{}, clientInfo:{name:'mcp-bridge',version:VERSION} } }, signal);
        return { initialized: init, result: unwrapRemote(init.data) };
      });
      state.upstream.sessionId = initialized.sessionId;
      state.upstream.protocolVersion = typeof result?.protocolVersion === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(result.protocolVersion) ? result.protocolVersion : config.protocolVersion;
      state.serverInfo = capStoredJson(result?.serverInfo); state.capabilities = capStoredJson(result?.capabilities) || {};
      await remoteRequest({ ...upstream, sessionId: state.upstream.sessionId, protocolVersion: state.upstream.protocolVersion }, { jsonrpc:'2.0', method:'notifications/initialized', params:{} }, signal).catch(e => { if (e?.type==='CLIENT_ABORTED') throw e; });
      state.connected = true; state.lastUsedAt = new Date(config.now()).toISOString(); state.lastErrorType = null;
      return state;
    })().catch(error => { state.connected=false; state.lastErrorType=error?.type||'CONNECT_FAILED'; throw error; })
      .finally(() => { state.connecting = null; });
    return state.connecting;
  }
  async function fetchCatalogPage(principal, state, method, key, signal) {
    const items = []; let cursor;
    for (let page=0; page<20 && items.length<config.maxCatalogItems; page++) {
      const result = await upstreamRequest(principal, state, method, cursor ? {cursor} : {}, signal);
      const batch = Array.isArray(result?.[key]) ? result[key] : [];
      for (const item of batch) { if (items.length>=config.maxCatalogItems) break; items.push(capStoredJson(item, 64*1024) || {}); }
      cursor = typeof result?.nextCursor === 'string' && result.nextCursor.length<=4096 ? result.nextCursor : null;
      if (!cursor) break;
    }
    return items;
  }
  function catalogCacheKey(state) {
    // Tenant/user/server scoped (state.cacheKey) plus endpoint origin, so
    // a repointed server never serves another origin's catalog.
    return `${state.cacheKey}:origin:${serverOrigin(state) || 'invalid'}`;
  }
  function validCatalog(value) {
    return value && Array.isArray(value.tools) && Array.isArray(value.resources) &&
      Array.isArray(value.prompts) &&
      value.tools.length <= config.maxCatalogItems &&
      value.resources.length <= config.maxCatalogItems &&
      value.prompts.length <= config.maxCatalogItems;
  }
  async function readSharedCatalog(state) {
    if (!store) return null;
    try {
      const cached = await store.get('catalog', catalogCacheKey(state));
      if (validCatalog(cached?.catalog) && cached.expiresAt > config.now()) {
        metrics.inc('cache_operations_total', { result: 'hit' });
        return cached;
      }
      metrics.inc('cache_operations_total', { result: 'miss' });
      return null;
    } catch {
      metrics.inc('cache_operations_total', { result: 'error' });
      noteDegrade('catalog_cache');
      return null;
    }
  }
  function invalidateCatalog(state, { publish = true } = {}) {
    state.catalog = null;
    state.catalogExpiresAt = 0;
    if (store) {
      store.del('catalog', catalogCacheKey(state)).catch(() => noteDegrade('catalog_cache'));
      if (publish) publishInvalidation('catalog', state.cacheKey);
    }
  }
  async function ensureCatalog(principal, state, signal, force=false) {
    await ensureConnected(principal, state, signal);
    if (!force && state.catalog && state.catalogExpiresAt > config.now()) {
      metrics.inc('cache_operations_total', { result: 'local_hit' });
      return state.catalog;
    }
    // Single-flight per tenant/user/server cache key: concurrent searches
    // share one refresh instead of stampeding the upstream, and only the
    // actual refresh consumes catalog quota. In scaled mode the catalog
    // itself and the refresh lock are shared across replicas via Redis;
    // a lock loser polls the shared cache briefly, then falls back to a
    // bulkhead-bounded local fetch rather than hanging.
    if (state.catalogRefreshing) return state.catalogRefreshing;
    state.catalogRefreshing = (async () => {
      if (!force) {
        const shared = await readSharedCatalog(state);
        if (shared) {
          state.catalog = shared.catalog;
          state.catalogExpiresAt = shared.expiresAt;
          return shared.catalog;
        }
      }
      let lockToken = null;
      if (store) {
        try {
          lockToken = await store.acquireLock(`catalog:${catalogCacheKey(state)}`,
            Math.min(120_000, config.requestTimeoutMs * 3 + 10_000));
          if (!lockToken && !force) {
            for (let i = 0; i < 20 && !signal?.aborted; i++) {
              await new Promise((r) => setTimeout(r, 100));
              const shared = await readSharedCatalog(state);
              if (shared) {
                state.catalog = shared.catalog;
                state.catalogExpiresAt = shared.expiresAt;
                return shared.catalog;
              }
            }
          }
        } catch { noteDegrade('catalog_lock'); }
      }
      try {
        await consumeQuota(principal, { catalog_refreshes: 1, cost_units: 5 },
          { serverId: state.definition.id });
        const caps = state.capabilities || {};
        // Fetch one catalog type at a time per server. Parallel catalog calls
        // must not fail merely because an operator set maxConcurrent below 3;
        // different servers still refresh in parallel at the registry layer.
        const tools = await fetchCatalogPage(principal, state, 'tools/list', 'tools', signal)
          .catch(e => { if (caps.tools) throw e; return []; });
        const resources = caps.resources
          ? await fetchCatalogPage(principal, state, 'resources/list', 'resources', signal) : [];
        const prompts = caps.prompts
          ? await fetchCatalogPage(principal, state, 'prompts/list', 'prompts', signal) : [];
        const catalog = { tools, resources, prompts };
        state.catalog = catalog;
        state.catalogExpiresAt = config.now() + config.catalogTtlMs;
        if (store) {
          try {
            await store.set('catalog', catalogCacheKey(state),
              { catalog, expiresAt: state.catalogExpiresAt },
              config.catalogTtlMs);
            metrics.inc('cache_operations_total', { result: 'store' });
          } catch { noteDegrade('catalog_cache'); }
        }
        // Return the captured catalog: a pub/sub invalidation landing
        // during the store write may clear state.catalog, and callers
        // must never receive null from a successful refresh.
        return catalog;
      } finally {
        if (store && lockToken) {
          store.releaseLock(`catalog:${catalogCacheKey(state)}`, lockToken)
            .catch(() => {});
        }
      }
    })().finally(() => { state.catalogRefreshing = null; });
    return state.catalogRefreshing;
  }
  function getState(principal, serverId) {
    if (typeof serverId !== 'string' || !serverId) throw new BridgeError('INVALID_ARGUMENTS', 'server_id is required.');
    const state = registryFor(principal).get(serverId);
    if (!state) throw new BridgeError('UNKNOWN_SERVER', 'Unknown MCP server.', 404);
    assertServerAllowed(principal, state.definition);
    return state;
  }
  function searchScore(query, fields) {
    const terms = query.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    if (!terms.length) return 1;
    let score = 0;
    const [name, description, server] = fields.map(x => String(x||'').toLowerCase());
    for (const term of terms) {
      if (name === term) score += 100; else if (name.startsWith(term)) score += 60; else if (name.includes(term)) score += 40;
      if (server.includes(term)) score += 15;
      if (description.includes(term)) score += 10;
    }
    return score;
  }
  function serverOrigin(state) {
    try { return new URL(state.definition.endpoint).origin; } catch { return null; }
  }
  function compactTool(state, tool, score, classificationRow = null, productMode = false) {
    const catalogDigest = catalogDigestForTool(state.definition.id, tool, serverOrigin(state));
    const stale = Boolean(classificationRow && classificationRow.catalog_digest !== catalogDigest);
    const classification = productMode
      ? (classificationRow && !stale ? classificationRow.classification : 'unknown') : 'unknown';
    return { server_id: state.definition.id, server_name: state.definition.name, name: tool.name,
      description: String(tool.description||'').slice(0,1000),
      // read_only is operator classification in product mode; the upstream
      // hint is reported separately and never authorizes anything there.
      read_only: productMode ? classification === 'read' : false,
      read_only_hint: tool.annotations?.readOnlyHint === true,
      destructive_hint: tool.annotations?.destructiveHint === true,
      classification, classification_stale: stale, catalog_digest: catalogDigest, score };
  }
  const META_TOOLS = [
    {name:'list_servers',description:'List configured MCP servers and connection/catalog status without exposing secrets.',inputSchema:{type:'object',properties:{refresh:{type:'boolean'}},additionalProperties:false},annotations:{readOnlyHint:true}},
    {name:'search_tools',description:'Search tools across allowed MCP servers by name, description and server. Returns compact matches only.',inputSchema:{type:'object',properties:{query:{type:'string'},server_id:{type:'string'},limit:{type:'integer',minimum:1,maximum:100}},additionalProperties:false},annotations:{readOnlyHint:true}},
    {name:'describe_tool',description:'Get the full input schema and annotations for one upstream tool.',inputSchema:{type:'object',properties:{server_id:{type:'string'},tool_name:{type:'string'}},required:['server_id','tool_name'],additionalProperties:false},annotations:{readOnlyHint:true}},
    {name:'call_tool',description:'Call one upstream tool. In product mode write/destructive/unknown tools require a human approval: first call returns APPROVAL_REQUIRED with approval_id and approval_nonce; retry with the exact same arguments plus approval_id and approval_nonce after a human approves in the approval channel. confirm_write is a deprecated no-op and never approves anything.',inputSchema:{type:'object',properties:{server_id:{type:'string'},tool_name:{type:'string'},arguments:{type:'object'},approval_id:{type:'string'},approval_nonce:{type:'string'},idempotency_key:{type:'string'},confirm_write:{type:'boolean',description:'Deprecated no-op; not an approval.'}},required:['server_id','tool_name'],additionalProperties:false},annotations:{readOnlyHint:false}},
    {name:'list_resources',description:'List resources across allowed MCP servers, optionally filtered by query/server.',inputSchema:{type:'object',properties:{query:{type:'string'},server_id:{type:'string'},limit:{type:'integer',minimum:1,maximum:100}},additionalProperties:false},annotations:{readOnlyHint:true}},
    {name:'read_resource',description:'Read one resource from an allowed MCP server by URI.',inputSchema:{type:'object',properties:{server_id:{type:'string'},uri:{type:'string'}},required:['server_id','uri'],additionalProperties:false},annotations:{readOnlyHint:true}},
    {name:'list_prompts',description:'List prompts across allowed MCP servers, optionally filtered by query/server.',inputSchema:{type:'object',properties:{query:{type:'string'},server_id:{type:'string'},limit:{type:'integer',minimum:1,maximum:100}},additionalProperties:false},annotations:{readOnlyHint:true}},
    {name:'get_prompt',description:'Get one prompt from an allowed MCP server.',inputSchema:{type:'object',properties:{server_id:{type:'string'},name:{type:'string'},arguments:{type:'object'}},required:['server_id','name'],additionalProperties:false},annotations:{readOnlyHint:true}},
    {name:'manage_server',description:'Connect, disconnect, reconnect or refresh catalog for one configured/dynamic MCP server.',inputSchema:{type:'object',properties:{server_id:{type:'string'},action:{type:'string',enum:['connect','disconnect','reconnect','refresh']}},required:['server_id','action'],additionalProperties:false},annotations:{readOnlyHint:false}},
    {name:'add_dynamic_server',description:'Add a remote HTTPS MCP server for this user only, if dynamic servers are allowed by policy. Prefer configured servers for secrets.',inputSchema:{type:'object',properties:{id:{type:'string'},endpoint:{type:'string'},name:{type:'string'},description:{type:'string'}},required:['id','endpoint'],additionalProperties:false},annotations:{readOnlyHint:false}},
  ];
  function toolResult(value) {
    return { content: [{ type:'text', text: JSON.stringify(value) }], structuredContent: value, isError:false };
  }
  const DEFINITE_EXECUTION_FAILURES = new Set(['POLICY_DENIED','FORBIDDEN','RATE_LIMITED','CIRCUIT_OPEN','SCALING_UNAVAILABLE',
    'QUOTA_EXCEEDED','EGRESS_DENIED',
    'AUTH_REQUIRED','INVALID_ARGUMENTS','INVALID_ENDPOINT','UNKNOWN_TOOL','UNKNOWN_SERVER','REMOTE_TOOL_ERROR']);
  async function executeTracked(principal, state, tool, toolArgs, signal, execution, begin, classification = 'unknown') {
    const record = execution || await begin();
    try {
      const result = await upstreamRequest(principal, state, 'tools/call',
        { name: tool.name, arguments: toolArgs }, signal,
        { byteQuotaMode: classification === 'read' ? 'withhold' : 'record' });
      const text = canonicalJson(result ?? null);
      try {
        await config.foundation.approvals.finishExecution(principal, record.id,
          { status: 'succeeded', responseBytes: Buffer.byteLength(text), responseDigest: sha256Hex(text) });
      } catch { config.foundation.logger?.error('execution_finish_failed', { execution_id: record.id }); }
      return result;
    } catch (error) {
      // Ambiguous outcomes (timeout, abort, reset, oversized/truncated
      // response) may already have executed upstream: mark
      // execution_unknown and never retry the write automatically.
      const status = DEFINITE_EXECUTION_FAILURES.has(error?.type) ? 'failed' : 'execution_unknown';
      try {
        await config.foundation.approvals.finishExecution(principal, record.id,
          { status, errorType: error?.type || 'INTERNAL_ERROR' });
      } catch { config.foundation.logger?.error('execution_finish_failed', { execution_id: record.id }); }
      if (status === 'execution_unknown' && record.approval_id) {
        error.executionUnknown = true; error.executionId = record.id;
      }
      throw error;
    }
  }
  async function callUpstreamTool(principal, state, tool, args, toolArgs, signal) {
    const policy = assertToolListed(principal, state.definition, tool);
    if (!principal.tenantId) {
      // readOnlyHint/destructiveHint come from the upstream and are never
      // authorization. Only operator readTools classification (with no
      // destructive hint) executes as a legacy read; everything else is
      // write/unknown and needs explicit writePolicy:"allow" with no veto.
      const operatorRead = legacyOperatorRead(principal, state.definition, tool);
      if (!operatorRead && !legacyWriteAllowed(principal, state.definition)) {
        throw new BridgeError('POLICY_DENIED',
          'Legacy mode restricts write/unknown tools: confirm_write is a deprecated no-op and does not approve writes, ' +
          'and upstream readOnlyHint is not trusted. Classify reads with policy.readTools, migrate to product mode ' +
          'approvals, or explicitly set writePolicy:"allow" for permissive legacy mode.', 403);
      }
      await consumeQuota(principal,
        { tool_calls: 1, cost_units: operatorRead ? 1 : 5 },
        { serverId: state.definition.id });
      return upstreamRequest(principal, state, 'tools/call', { name: tool.name, arguments: toolArgs }, signal,
        { byteQuotaMode: operatorRead ? 'withhold' : 'record' });
    }
    const approvals = config.foundation?.approvals;
    if (!approvals) throw new BridgeError('POLICY_DENIED', 'Approval service is unavailable; writes fail closed.', 503);
    const origin = serverOrigin(state);
    const catalogDigest = catalogDigestForTool(state.definition.id, tool, origin);
    const row = await approvals.getClassification(principal.tenantId, state.definition.id, tool.name);
    const stale = Boolean(row && row.catalog_digest !== catalogDigest);
    const classification = row && !stale ? row.classification : 'unknown';
    const policyVersion = await approvals.policyVersion(principal.tenantId);
    if (classification === 'read') {
      requireScope(principal, ['mcp:read', 'mcp:call']);
    } else {
      requireScope(principal, ['mcp:call']);
      requireScope(principal, ['mcp:write:request']);
    }
    const costUnits = { read: 1, write: 5, destructive: 10, unknown: 5 }[classification];
    await consumeQuota(principal, { tool_calls: 1, cost_units: costUnits },
      { serverId: state.definition.id });
    const begin = () => approvals.beginExecution(principal, {
      serverId: state.definition.id, toolName: tool.name, classification, catalogDigest,
      policyVersion, args: toolArgs, idempotencyKey: args.idempotency_key });
    if (classification === 'read') {
      return executeTracked(principal, state, tool, toolArgs, signal, null, begin, classification);
    }
    const grant = policy.grant || {};
    const writePolicy = productWritePolicy(principal, state.definition, grant);
    if (writePolicy === 'deny' || (classification === 'unknown' && grant.unknown_tool_policy === 'deny')) {
      throw new BridgeError('POLICY_DENIED',
        classification === 'unknown'
          ? 'Unclassified tools are denied by policy until an operator classifies them.'
          : 'Write tools are denied by policy for this server grant.', 403);
    }
    // Grant "allow" only ever covers operator-classified low-risk writes.
    // Destructive and unknown tools always require human approval.
    if (classification === 'write' && writePolicy === 'allow' && !args.approval_id) {
      return executeTracked(principal, state, tool, toolArgs, signal, null, begin, classification);
    }
    if (!args.approval_id) {
      // Approval spam controls: per-window quota plus standing pending
      // caps per tenant/user, checked before creating the approval.
      await consumeQuota(principal, { approvals: 1, cost_units: 2 },
        { serverId: state.definition.id });
      const profile = await tenancy.profileFor(principal.tenantId);
      const [pendingTenant, pendingUser] = await Promise.all([
        tenancy.countPendingApprovals(principal.tenantId),
        tenancy.countPendingApprovals(principal.tenantId, principal.userId)]);
      if (pendingTenant >= profile.quotas.maxPendingApprovalsPerTenant ||
          pendingUser >= profile.quotas.maxPendingApprovalsPerUser) {
        const denied = new BridgeError('QUOTA_EXCEEDED',
          'Too many pending approvals for this tenant. Try again later.', 429);
        denied.metric = 'approvals'; denied.retryAfterMs = 60_000;
        throw denied;
      }
      const requiredApprovals = grant.required_approvers ??
        (classification === 'write' ? 1 : 2);
      const { approval, nonce } = await approvals.requestApproval(principal, {
        serverId: state.definition.id, serverOrigin: origin, toolName: tool.name,
        classification, catalogDigest, policyVersion, args: toolArgs, requiredApprovals });
      const structured = { approval_required: true, error_type: 'APPROVAL_REQUIRED',
        approval_id: approval.id, approval_nonce: nonce, status: approval.status,
        classification, required_approvals: approval.required_approvals,
        approvals_received: approval.approvals_received, expires_at: approval.expires_at,
        arguments_digest: argumentsDigest(toolArgs), catalog_digest: catalogDigest,
        policy_version: policyVersion,
        instructions: 'A human must approve in the approval channel (web UI, API or CLI). ' +
          'Then retry call_tool with the exact same arguments plus approval_id and approval_nonce. ' +
          'confirm_write does not approve anything.' };
      return { content: [{ type: 'text', text: JSON.stringify(structured) }],
        structuredContent: structured, isError: true };
    }
    const { execution } = await approvals.consumeApproval(principal, {
      approvalId: args.approval_id, nonce: args.approval_nonce, serverId: state.definition.id, serverOrigin: origin,
      toolName: tool.name, classification, catalogDigest, policyVersion, args: toolArgs });
    return executeTracked(principal, state, tool, toolArgs, signal, execution, begin, classification);
  }
  async function executeMetaTool(principal, name, args, signal) {
    if (!args || typeof args!=='object' || Array.isArray(args)) throw new BridgeError('INVALID_ARGUMENTS','arguments must be an object.');
    if (['list_servers','search_tools','describe_tool','list_resources','read_resource','list_prompts','get_prompt'].includes(name)) requireScope(principal, ['mcp:read', 'mcp:call']);
    if (['call_tool','manage_server'].includes(name)) requireScope(principal, ['mcp:call']);
    if (name === 'add_dynamic_server') requireScope(principal, ['admin:servers']);
    const limit = Math.min(Math.max(Number.parseInt(args.limit,10)||config.maxSearchResults,1), config.maxSearchResults, 100);
    if (name === 'list_servers') {
      const states=[...registryFor(principal).values()];
      let truncatedServers = 0;
      if (args.refresh) {
        const profile = await tenancy.profileFor(principal.tenantId);
        const fanout = states.slice(0, profile.quotas.maxSearchFanoutServers);
        truncatedServers = states.length - fanout.length;
        await consumeQuota(principal,
          { search_fanout: Math.max(1, fanout.length), cost_units: Math.max(1, fanout.length) });
        await Promise.allSettled(fanout.map(s=>ensureCatalog(principal,s,signal,true)));
      }
      return toolResult({ servers: states.map(s=>publicServer(principal,s)),
        ...(truncatedServers ? { truncated_servers: truncatedServers } : {}) });
    }
    if (name === 'add_dynamic_server') {
      // Dynamic-server governance: off unless policy allows, tenant
      // owner/admin only in product mode, admin exact-origin allowlist
      // (required by default in product mode), creation quota + standing
      // caps, audit on add/deny, rollback if the first catalog fails.
      const denyDynamic = (error) => {
        audit({ event: 'dynamic_server_denied', principal: principal.id,
          tenantId: principal.tenantId, userId: principal.userId,
          tokenId: principal.tokenId, role: principal.role,
          server: typeof args.id === 'string' ? args.id.slice(0, 64) : null,
          outcome: 'denied', errorType: error.type || 'POLICY_DENIED' });
        throw error;
      };
      if (!effectivePolicy(principal).allowDynamicServers) {
        denyDynamic(new BridgeError('POLICY_DENIED','Dynamic MCP servers are disabled by policy.',403));
      }
      if (principal.tenantId && !['owner','admin'].includes(principal.role)) {
        denyDynamic(new BridgeError('FORBIDDEN','Only a tenant owner/admin can add dynamic MCP servers.',403));
      }
      const definition = normalizeServers([{id:args.id,endpoint:args.endpoint,name:args.name,description:args.description}],{})[0];
      const registry=registryFor(principal);
      if (registry.has(definition.id)) throw new BridgeError('INVALID_ARGUMENTS','server_id already exists.');
      const profile = await tenancy.profileFor(principal.tenantId);
      const dynamicForUser = [...registry.values()].filter((entry) => entry.dynamic).length;
      let dynamicForTenant = dynamicForUser;
      if (principal.tenantId) {
        dynamicForTenant = 0;
        for (const [key, entries] of registries) {
          if (key.startsWith(`tenant:${principal.tenantId}:`)) {
            dynamicForTenant += [...entries.values()].filter((entry) => entry.dynamic).length;
          }
        }
      }
      if (dynamicForUser >= profile.quotas.maxDynamicServersPerUser ||
          dynamicForTenant >= profile.quotas.maxDynamicServersPerTenant ||
          registry.size >= 200) {
        denyDynamic(new BridgeError('QUOTA_EXCEEDED','Dynamic MCP server quota exceeded for this tenant.',429));
      }
      definition.dynamic = true;
      definition.egress = profile.egress;
      // Validate egress (port/origin/allowlist/private) before any quota
      // consumption or network attempt; origin only is audited.
      let origin = null;
      try {
        const parsed = new URL(definition.endpoint);
        origin = assertEgressAllowed(parsed, profile.egress, {
          allowPrivate: config.allowPrivateEndpoints, dynamic: true }).origin;
      } catch (error) {
        denyDynamic(new BridgeError(error.type || 'EGRESS_DENIED', error.message, error.status || 403));
      }
      await consumeQuota(principal, { dynamic_servers: 1, cost_units: 10 },
        { serverId: definition.id });
      const state = newServerState(definition, true, principal);
      registry.set(definition.id, state);
      try {
        await ensureCatalog(principal, state, signal, true);
      } catch (error) {
        registry.delete(definition.id);
        denyDynamic(error);
      }
      audit({ event: 'dynamic_server_added', principal: principal.id,
        tenantId: principal.tenantId, userId: principal.userId,
        tokenId: principal.tokenId, role: principal.role,
        server: definition.id, origin, outcome: 'ok' });
      return toolResult({ server: publicServer(principal,state) });
    }
    if (name === 'manage_server') {
      const state=getState(principal,args.server_id);
      if (args.action==='disconnect') { state.connected=false; state.upstream.sessionId=null; state.upstream.protocolVersion=null; invalidateCatalog(state); }
      else if (args.action==='connect') await ensureConnected(principal,state,signal);
      else if (args.action==='reconnect') { state.connected=false; state.upstream.sessionId=null; state.upstream.protocolVersion=null; invalidateCatalog(state); await ensureCatalog(principal,state,signal,true); }
      else if (args.action==='refresh') await ensureCatalog(principal,state,signal,true);
      else throw new BridgeError('INVALID_ARGUMENTS','Unknown manage_server action.');
      return toolResult({ server: publicServer(principal,state) });
    }
    if (['search_tools','list_resources','list_prompts'].includes(name)) {
      const allStates=args.server_id?[getState(principal,args.server_id)]:[...registryFor(principal).values()].filter(s=>{try{assertServerAllowed(principal,s.definition);return true;}catch{return false;}});
      const profile = await tenancy.profileFor(principal.tenantId);
      const states = allStates.slice(0, profile.quotas.maxSearchFanoutServers);
      const truncatedServers = allStates.length - states.length;
      await consumeQuota(principal,
        { search_fanout: Math.max(1, states.length), cost_units: Math.max(1, states.length) });
      const settled=await Promise.allSettled(states.map(async state=>({state,catalog:await ensureCatalog(principal,state,signal),
        classifications: principal.tenantId && config.foundation?.approvals
          ? await config.foundation.approvals.getClassifications(principal.tenantId, state.definition.id).catch(()=>new Map())
          : new Map()})));
      const query=String(args.query||'').slice(0,500); const results=[]; const errors=[];
      for(const item of settled){
        if(item.status==='rejected'){errors.push({error_type:item.reason?.type||'CONNECT_FAILED'});continue;}
        const {state,catalog,classifications}=item.value;
        if(name==='search_tools') for(const tool of catalog.tools){const score=searchScore(query,[tool.name,tool.description,state.definition.id+' '+state.definition.name]); if(score>0) results.push(compactTool(state,tool,score,classifications?.get(tool.name)||null,Boolean(principal.tenantId)));}
        if(name==='list_resources') for(const r of catalog.resources){const score=searchScore(query,[r.name,r.description,state.definition.id]); if(score>0) results.push({server_id:state.definition.id,...r,score});}
        if(name==='list_prompts') for(const pr of catalog.prompts){const score=searchScore(query,[pr.name,pr.description,state.definition.id]); if(score>0) results.push({server_id:state.definition.id,...pr,score});}
      }
      results.sort((a,b)=>b.score-a.score || String(a.name).localeCompare(String(b.name)));
      return toolResult({ results:results.slice(0,limit), total_matches:results.length, unavailable_servers:errors.length, ...(truncatedServers ? { truncated_servers: truncatedServers } : {}) });
    }
    if (name === 'describe_tool' || name === 'call_tool') {
      const state=getState(principal,args.server_id); const catalog=await ensureCatalog(principal,state,signal);
      const tool=catalog.tools.find(t=>t.name===args.tool_name);
      if(!tool) throw new BridgeError('UNKNOWN_TOOL','Unknown MCP tool.',404);
      if(name==='describe_tool'){
        assertToolListed(principal,state.definition,tool);
        const catalogDigest=catalogDigestForTool(state.definition.id,tool,serverOrigin(state));
        let classification='unknown', stale=false, reviewedBy=null;
        if(principal.tenantId && config.foundation?.approvals){
          const row=await config.foundation.approvals.getClassification(principal.tenantId,state.definition.id,tool.name);
          stale=Boolean(row&&row.catalog_digest!==catalogDigest);
          classification=row&&!stale?row.classification:'unknown';
          reviewedBy=row?.reviewed_by||null;
        }
        return toolResult({server_id:state.definition.id,tool,catalog_digest:catalogDigest,
          classification,classification_stale:stale,reviewed_by:reviewedBy,
          read_only_hint:tool.annotations?.readOnlyHint===true,
          destructive_hint:tool.annotations?.destructiveHint===true});
      }
      const toolArgs=args.arguments===undefined?{}:args.arguments;
      if(!toolArgs||typeof toolArgs!=='object'||Array.isArray(toolArgs)) throw new BridgeError('INVALID_ARGUMENTS','arguments must be an object.');
      return callUpstreamTool(principal,state,tool,args,toolArgs,signal);
    }
    if (name === 'read_resource') {
      const state=getState(principal,args.server_id);
      if(typeof args.uri!=='string'||!args.uri||args.uri.length>4096) throw new BridgeError('INVALID_ARGUMENTS','uri is required.');
      await consumeQuota(principal, { tool_calls: 1, cost_units: 2 }, { serverId: state.definition.id });
      await ensureConnected(principal,state,signal);
      return toolResult(await upstreamRequest(principal,state,'resources/read',{uri:args.uri},signal));
    }
    if (name === 'get_prompt') {
      const state=getState(principal,args.server_id);
      if(typeof args.name!=='string'||!args.name) throw new BridgeError('INVALID_ARGUMENTS','name is required.');
      await consumeQuota(principal, { tool_calls: 1, cost_units: 2 }, { serverId: state.definition.id });
      await ensureConnected(principal,state,signal);
      return toolResult(await upstreamRequest(principal,state,'prompts/get',{name:args.name,arguments:args.arguments||{}},signal));
    }
    throw new BridgeError('UNKNOWN_TOOL','Unknown gateway tool.',404);
  }
  async function startOAuth(principal, serverId, signal) {
    await consumeQuota(principal, { oauth_flows: 1, cost_units: 5 },
      { serverId: typeof serverId === 'string' ? serverId : null });
    if (principal.tenantId) {
      const profile = await tenancy.profileFor(principal.tenantId);
      const [activeTenant, activeUser] = await Promise.all([
        tenancy.countActiveOAuthFlows(principal.tenantId),
        tenancy.countActiveOAuthFlows(principal.tenantId, principal.userId)]);
      if (activeTenant >= profile.quotas.maxActiveOAuthFlowsPerTenant ||
          activeUser >= profile.quotas.maxActiveOAuthFlowsPerUser) {
        const denied = new BridgeError('QUOTA_EXCEEDED',
          'Too many active OAuth flows for this tenant. Try again later.', 429);
        denied.metric = 'oauth_flows'; denied.retryAfterMs = 60_000;
        throw denied;
      }
    }
    if (config.foundation?.mode === 'product' && principal.tenantId && config.foundation.vault) {
      const state = getState(principal, serverId);
      void state;
      return config.foundation.vault.startFlow(principal, serverId, { signal });
    }
    const state=getState(principal,serverId); await discoverOAuth(state,signal);
    const oauth=state.oauth;
    if(!oauth?.authorizationEndpoint||!oauth.clientId||!oauth.redirectUri) throw new BridgeError('AUTH_REQUIRED','OAuth authorization-code flow is not fully configured.',502);
    const verifier=crypto.randomBytes(48).toString('base64url');
    const challenge=crypto.createHash('sha256').update(verifier).digest('base64url');
    const stateValue=crypto.randomBytes(32).toString('base64url');
    const nonce=crypto.randomBytes(32).toString('base64url');
    oauthFlows.set(stateValue,{principalId:principal.id,serverId,verifier,nonce,expiresAt:config.now()+10*60*1000});
    const url=new URL(oauth.authorizationEndpoint);
    url.searchParams.set('response_type','code'); url.searchParams.set('client_id',oauth.clientId);
    url.searchParams.set('redirect_uri',oauth.redirectUri); url.searchParams.set('state',stateValue);
    url.searchParams.set('nonce',nonce);
    url.searchParams.set('code_challenge',challenge); url.searchParams.set('code_challenge_method','S256');
    if(oauth.scopes.length) url.searchParams.set('scope',oauth.scopes.join(' '));
    if(oauth.resource) url.searchParams.set('resource',oauth.resource);
    return { authorization_url:url.toString(), expires_in_seconds:600 };
  }
  async function completeOAuth(principal, body, signal) {
    if (config.foundation?.mode === 'product' && principal.tenantId && config.foundation.vault) {
      const result = await config.foundation.vault.completeFlow({
        state: body.state, code: body.code, iss: body.iss, principal, signal });
      const state = registryFor(principal).get(result.server_id);
      if (state) { state.connected=false; state.upstream.sessionId=null; state.upstream.protocolVersion=null; invalidateCatalog(state); }
      return result;
    }
    const flow=oauthFlows.get(body.state);
    if(!flow||flow.principalId!==principal.id||flow.serverId!==body.server_id||flow.expiresAt<=config.now()) throw new BridgeError('AUTH_REQUIRED','OAuth state is invalid or expired.',401);
    oauthFlows.delete(body.state);
    if(typeof body.code!=='string'||!body.code||body.code.length>4096) throw new BridgeError('INVALID_ARGUMENTS','code is required.');
    const state=getState(principal,body.server_id);
    await oauthTokenRequest(state,{grant_type:'authorization_code',code:body.code,redirect_uri:state.oauth.redirectUri,code_verifier:flow.verifier},signal);
    state.connected=false; state.upstream.sessionId=null; state.upstream.protocolVersion=null; invalidateCatalog(state);
    return { authorized:true, server_id:body.server_id };
  }

  const STANDARD_METHODS = new Set(['initialize','ping','tools/list','tools/call','resources/list','resources/read','prompts/list','prompts/get','notifications/initialized','notifications/cancelled']);
  async function handleStandardMcp(body, principal, req, signal) {
    const method=body.method; const params=body.params||{};
    if (method==='initialize') {
      const requested=params.protocolVersion;
      const protocolVersion=SUPPORTED_PROTOCOL_VERSIONS.includes(requested)?requested:config.protocolVersion;
      let id;
      if (config.foundation?.identity && principal.tenantId) {
        const profile = await tenancy.profileFor(principal.tenantId);
        const [sessionsTenant, sessionsUser] = await Promise.all([
          tenancy.countGatewaySessions(principal.tenantId),
          tenancy.countGatewaySessions(principal.tenantId, principal.userId)]);
        if (sessionsTenant >= profile.quotas.maxGatewaySessionsPerTenant ||
            sessionsUser >= profile.quotas.maxGatewaySessionsPerUser) {
          const denied = new BridgeError('QUOTA_EXCEEDED',
            'Too many gateway sessions for this tenant.', 429);
          denied.metric = 'requests'; denied.retryAfterMs = 60_000;
          throw denied;
        }
        id=(await config.foundation.identity.createGatewaySession(principal,{protocolVersion,ttlMs:config.sessionTtlMs})).session_id;
      } else {
        id=crypto.randomBytes(32).toString('base64url'); const now=config.now();
        const record={id,ownerId:principal.id,protocolVersion,initialized:false,createdAt:now,expiresAt:now+config.sessionTtlMs,clientInfo:capStoredJson(params.clientInfo)};
        clientSessions.set(id,record);
        if (store) {
          // No credentials in this record; the key is hashed in the store.
          // A coordination outage fails session creation closed (503)
          // rather than minting a session other replicas cannot validate.
          try { await store.set('clientsession', id, record, config.sessionTtlMs); }
          catch {
            clientSessions.delete(id);
            metrics.set('redis_up', {}, 0);
            throw new BridgeError('SCALING_UNAVAILABLE',
              'Coordination store is temporarily unavailable.', 503);
          }
        }
      }
      return { result:{protocolVersion,capabilities:{tools:{listChanged:false},resources:{},prompts:{}},serverInfo:{name:'mcp-bridge',version:VERSION},instructions:'Use list_servers and search_tools first; describe_tool before call_tool. Write, destructive and unclassified tools require human approval in product mode; confirm_write never approves anything.'}, headers:{'mcp-session-id':id} };
    }
    const sessionId=req.headers['mcp-session-id'];
    let session=null;
    if (config.foundation?.identity && principal.tenantId) {
      // Product mode is stateful: a durable, revocable gateway session is mandatory.
      if (!sessionId) throw new BridgeError('UNKNOWN_SESSION','Unknown or expired MCP session.',404);
      try { session=await config.foundation.identity.validateGatewaySession(principal,sessionId,{ttlMs:config.sessionTtlMs}); }
      catch (error) { throw new BridgeError(error.type||'UNKNOWN_SESSION', error.message, error.status||404); }
      principal.gatewaySessionId=session.id;
      const version=req.headers['mcp-protocol-version'];
      if(version&&session.protocol_version&&version!==session.protocol_version) throw new BridgeError('INVALID_ARGUMENTS','MCP protocol version does not match the session.',400);
    } else if (sessionId) {
      session=clientSessions.get(sessionId);
      if (!session && store && typeof sessionId === 'string' && sessionId.length <= 128) {
        try {
          const record = await store.get('clientsession', sessionId);
          if (record && record.id === sessionId) {
            session = record;
            clientSessions.set(sessionId, session);
          }
        } catch { noteDegrade('session'); /* fail closed below */ }
      }
      if(!session||session.ownerId!==principal.id||session.expiresAt<=config.now()) throw new BridgeError('UNKNOWN_SESSION','Unknown or expired MCP session.',404);
      const version=req.headers['mcp-protocol-version'];
      if(version&&version!==session.protocolVersion) throw new BridgeError('INVALID_ARGUMENTS','MCP protocol version does not match the session.',400);
      session.expiresAt=config.now()+config.sessionTtlMs;
      if (store) {
        store.set('clientsession', sessionId, session, config.sessionTtlMs)
          .catch(() => noteDegrade('session'));
      }
    }
    if (method==='notifications/initialized') {
      if(session) {
        session.initialized=true;
        if (store && session.ownerId && session.id) {
          store.set('clientsession', session.id, session, config.sessionTtlMs)
            .catch(() => noteDegrade('session'));
        }
      }
      return {notification:true};
    }
    if (method==='notifications/cancelled') return {notification:true};
    if (method==='ping') return {result:{}};
    if (method==='tools/list') return {result:{tools:META_TOOLS}};
    if (method==='tools/call') {
      if(typeof params.name!=='string'||!params.name||params.name.length>256) throw new BridgeError('INVALID_ARGUMENTS','tool name is required.');
      if(params.arguments!==undefined&&(!params.arguments||typeof params.arguments!=='object'||Array.isArray(params.arguments))) throw new BridgeError('INVALID_ARGUMENTS','arguments must be an object when provided.');
      try { return {result:await executeMetaTool(principal,params.name,params.arguments||{},signal)}; }
      catch(error) {
        if(error?.type==='CLIENT_ABORTED') throw error;
        return {result:{content:[{type:'text',text:redactSecrets(error.message||'Tool call failed',[config.token,...config.users.map(u=>u.token)]).slice(0,500)}],structuredContent:{error_type:error.type||'INTERNAL_ERROR',...(error.metric?{metric:error.metric}:{}),...(error.retryAfterMs?{retry_after_ms:error.retryAfterMs}:{}),...(error.executionUnknown?{execution_unknown:true,execution_id:error.executionId}:{})},isError:true}};
      }
    }
    if (method==='resources/list') {
      const listed=await executeMetaTool(principal,'list_resources',{limit:100},signal);
      return {result:{resources:listed.structuredContent.results.map(({score,server_id,...r})=>({...r,uri:r.uri,name:`${server_id}:${r.name||r.uri}`}))}};
    }
    if (method==='resources/read') throw new BridgeError('INVALID_ARGUMENTS','Use read_resource meta-tool with server_id and uri to avoid ambiguous resource URIs.');
    if (method==='prompts/list') {
      const listed=await executeMetaTool(principal,'list_prompts',{limit:100},signal);
      return {result:{prompts:listed.structuredContent.results.map(({score,server_id,...r})=>({...r,name:`${server_id}:${r.name}`}))}};
    }
    if (method==='prompts/get') throw new BridgeError('INVALID_ARGUMENTS','Use get_prompt meta-tool with server_id and name to avoid ambiguous prompt names.');
    throw new BridgeError('METHOD_NOT_FOUND','Unknown method.',404);
  }

  async function handleMethod(method, params, principal, req, signal) {
    if (method==='connect_mcp' && principal.tenantId) requireScope(principal, ['admin:servers']);
    if (method==='connect_mcp' && (principal.tenantId || config.users.length || config.servers.length) && !effectivePolicy(principal).allowDynamicServers) throw new BridgeError('POLICY_DENIED','Dynamic MCP servers are disabled by policy.',403);
    if (method==='call_mcp_tool' && principal.tenantId) throw new BridgeError('POLICY_DENIED','Legacy call_mcp_tool is disabled in product mode because it has no operator classification or approval binding; use call_tool.',403);
    if (method==='call_mcp_tool' && !legacyWriteAllowed(principal, null)) throw new BridgeError('POLICY_DENIED','Legacy tool calls are restricted: tool classification is unavailable on this path and confirm_write does not approve writes. Migrate to product mode approvals, or explicitly set writePolicy:"allow" for permissive legacy mode. Legacy reads (connect/discover/status) remain available.',403);
    switch (method) {
      case 'connect_mcp':
        return connect(params, principal, signal);
      case 'discover_mcp_tools': {
        const session = await getSession(params.connection_id, principal, req);
        const remoteParams = {};
        if (params.cursor !== undefined) {
          if (typeof params.cursor !== 'string' || params.cursor.length > 4096) {
            throw new BridgeError('INVALID_ARGUMENTS', 'cursor must be a string when provided.');
          }
          remoteParams.cursor = params.cursor;
        }
        const response = await remoteRequest(session, {
          jsonrpc: '2.0',
          id: crypto.randomUUID(),
          method: 'tools/list',
          params: remoteParams,
        }, signal);
        session.sessionId = response.sessionId;
        return unwrapRemote(response.data);
      }
      case 'call_mcp_tool': {
        const session = await getSession(params.connection_id, principal, req);
        if (typeof params.tool_name !== 'string' || params.tool_name.length === 0 || params.tool_name.length > 256) {
          throw new BridgeError('INVALID_ARGUMENTS', 'tool_name is required.');
        }
        const args = params.arguments === undefined ? {} : params.arguments;
        if (!args || typeof args !== 'object' || Array.isArray(args)) {
          throw new BridgeError('INVALID_ARGUMENTS', 'arguments must be an object when provided.');
        }
        await consumeQuota(principal, { tool_calls: 1, cost_units: 5 });
        const response = await remoteRequest(session, {
          jsonrpc: '2.0',
          id: crypto.randomUUID(),
          method: 'tools/call',
          params: { name: params.tool_name, arguments: args },
        }, signal);
        session.sessionId = response.sessionId;
        return unwrapRemote(response.data);
      }
      case 'mcp_status': {
        cleanup();
        if (params.connection_id !== undefined) {
          return { connection: publicSession(await getSession(params.connection_id, principal, req)) };
        }
        const owned = [...sessions.values()].filter((session) => session.ownerId === principal.id);
        return {
          // Without gateway authentication, listing must not hand out usable
          // connection IDs to whoever can reach the port.
          connections: owned.map((session) =>
            publicSession(session, { includeId: principal.authenticated })
          ),
        };
      }
      case 'disconnect_mcp': {
        const session = await getSession(params.connection_id, principal, req);
        sessions.delete(session.id);
        if (store) {
          await store.del('dynsession', session.id).catch(() => noteDegrade('session'));
          publishInvalidation('session', session.id);
        }
        return { disconnected: true, connection_id: session.id };
      }
      default:
        throw new BridgeError('METHOD_NOT_FOUND', 'Unknown method.', 404);
    }
  }

  function sendJson(res, status, body, extraHeaders = {}) {
    if (res.destroyed || res.writableEnded) return;
    const payload = Buffer.from(JSON.stringify(body));
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': payload.length,
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...extraHeaders,
    });
    // Slow-consumer backpressure: large results are written in bounded
    // chunks and we wait for 'drain' instead of buffering the whole
    // payload in the socket; a disconnect stops the writer immediately.
    if (payload.length <= 65536) { res.end(payload); return; }
    let offset = 0;
    const writeNext = () => {
      while (offset < payload.length) {
        if (res.destroyed || res.writableEnded) return;
        const chunk = payload.subarray(offset, offset + 65536);
        offset += chunk.length;
        if (!res.write(chunk)) {
          res.once('drain', writeNext);
          return;
        }
      }
      res.end();
    };
    writeNext();
  }
  function routeClass(pathname) {
    if (pathname === '/mcp') return 'mcp';
    if (pathname.startsWith('/health')) return 'health';
    if (pathname === '/metrics') return 'metrics';
    if (pathname.startsWith('/api/')) return 'admin_api';
    if (pathname.startsWith('/approvals')) return 'approvals';
    if (pathname.startsWith('/oauth/') || pathname.startsWith('/.well-known/') ||
        ['/auth', '/token', '/jwks', '/me', '/reg'].includes(pathname) ||
        pathname.startsWith('/interaction/') || pathname.startsWith('/token/')) return 'oauth';
    return 'other';
  }
  function isLoopback(req) {
    const address = req.socket.remoteAddress || '';
    return address === '127.0.0.1' || address === '::1' || address === '::ffff:127.0.0.1';
  }

  function sendRpcError(res, id, error) {
    const status = Number.isInteger(error?.status) ? error.status : 500;
    const type = error?.type || error?.code || 'INTERNAL_ERROR';
    const rawMessage = status >= 500 && !(error instanceof BridgeError) && !error?.type
      ? 'Internal server error.' : (error?.message || 'Internal server error.');
    const message = redactSecrets(rawMessage, [config.token]).slice(0, 500);
    const headers = status === 401 ? { 'www-authenticate': wwwAuthenticate() }
      : status === 429 && error?.retryAfterMs
        ? { 'retry-after': String(Math.max(1, Math.ceil(error.retryAfterMs / 1000))) } : {};
    sendJson(res, status, {
      jsonrpc: '2.0',
      id: id === undefined ? null : id,
      error: {
        code: type==='METHOD_NOT_FOUND' ? -32601 : type==='INVALID_JSON' ? -32700 : type==='INVALID_ARGUMENTS' ? -32602 : -32000,
        message,
        data: { type, ...(error?.metric ? { metric: error.metric } : {}),
          ...(error?.retryAfterMs ? { retry_after_ms: error.retryAfterMs } : {}) },
      },
    }, headers);
  }

  async function readBody(req, signal) {
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > config.maxBodyBytes) {
      const error = new BridgeError('REQUEST_TOO_LARGE', 'Request body exceeded the configured size limit.', 413);
      error.destroyRequest = true;
      throw error;
    }
    const chunks = [];
    let total = 0;
    const deadline = Date.now() + config.bodyTimeoutMs;
    const iterator = req[Symbol.asyncIterator]();
    // One deadline timer and at most one abort listener for the whole
    // body (same anti-accumulation pattern as readRemoteBody), both
    // cleaned up in finally on success, error, abort and timeout.
    let timer;
    let onAbort;
    const interrupted = new Promise((_, reject) => {
      timer = setTimeout(() => {
        const error = new BridgeError('REQUEST_TIMEOUT', 'Request body was not received in time.', 408);
        error.destroyRequest = true;
        reject(error);
      }, Math.max(0, deadline - Date.now()));
      if (signal) {
        onAbort = () => {
          const error = new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
          error.destroyRequest = true;
          reject(error);
        };
        if (signal.aborted) onAbort();
        else signal.addEventListener('abort', onAbort, { once: true });
      }
    });
    interrupted.catch(() => {});
    try {
      while (true) {
        const step = await Promise.race([iterator.next(), interrupted]);
        if (step.done) break;
        total += step.value.length;
        if (total > config.maxBodyBytes) {
          const error = new BridgeError('REQUEST_TOO_LARGE', 'Request body exceeded the configured size limit.', 413);
          error.destroyRequest = true;
          throw error;
        }
        chunks.push(step.value);
      }
    } catch (error) {
      try { iterator.return?.()?.catch?.(() => {}); } catch { /* ignore */ }
      if (error instanceof BridgeError) throw error;
      // A socket error mid-body is almost always the client going away.
      if (signal?.aborted || req.destroyed) {
        const aborted = new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
        aborted.destroyRequest = true;
        throw aborted;
      }
      throw new BridgeError('INVALID_ARGUMENTS', 'Request body could not be read.');
    } finally {
      clearTimeout(timer);
      if (onAbort) signal.removeEventListener('abort', onAbort);
    }
    const text = Buffer.concat(chunks).toString('utf8');
    if (!text) return {};
    let parsed;
    try {
      parsed = parseJsonStrict(text);
    } catch (error) {
      throw new BridgeError('INVALID_JSON',
        error.message.includes('Duplicate')
          ? 'Request body must not contain duplicate JSON keys.'
          : 'Request body must be valid JSON.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new BridgeError('INVALID_ARGUMENTS', 'Request body must be a JSON object.');
    }
    assertJsonShape(parsed, config, 'Request body');
    return parsed;
  }

  async function handleHttpRequest(req, res) {
    let url;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      return sendRpcError(res, null, new BridgeError('NOT_FOUND', 'Use POST /mcp or GET /health.', 404));
    }
    if (req.method === 'GET' && url.pathname === '/metrics') {
      if (!scaling.metricsEnabled) {
        return sendRpcError(res, null, new BridgeError('NOT_FOUND', 'Metrics are disabled.', 404));
      }
      // Metrics reveal operational shape, so they are loopback-only by
      // default; behind a proxy set MCP_BRIDGE_METRICS_TOKEN and scrape
      // with it (loopback then no longer suffices on its own).
      const presented = /^Bearer[ \t]+([^\s]+)$/i.exec(req.headers.authorization || '')?.[1] || '';
      const tokenOk = scaling.metricsToken &&
        timingSafeEqual(presented, scaling.metricsToken);
      if (scaling.metricsToken ? !tokenOk : !isLoopback(req)) {
        return sendRpcError(res, null, new BridgeError('UNAUTHORIZED', 'Metrics access is restricted.', 401));
      }
      try {
        await checkRateLimit(`metrics|${clientKey(req)}`, Math.max(config.rateLimitMax, 600));
      } catch (error) { return sendRpcError(res, null, error); }
      metrics.set('http_inflight_requests', {}, inflightHttp);
      metrics.set('draining', {}, draining ? 1 : 0);
      const body = metrics.render();
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4; charset=utf-8',
        'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
      return res.end(body);
    }
    if (req.method === 'GET' && ['/health', '/health/live', '/health/ready'].includes(url.pathname)) {
      try {
        await checkRateLimit(`health|${clientKey(req)}`, Math.max(config.rateLimitMax, 600));
      } catch (error) {
        return sendRpcError(res, null, error);
      }
      if (url.pathname === '/health/ready') {
        const readiness = config.foundation
          ? await config.foundation.readiness()
          : { ok: true, mode: 'legacy', database: 'not_configured' };
        let redisState = 'not_configured';
        if (store) redisState = (await store.ping()) ? 'ok' : 'degraded';
        const ok = readiness.ok && !draining &&
          !(scaling.redisRequired && redisState === 'degraded');
        return sendJson(res, ok ? 200 : 503, {
          ok, service: 'mcp-bridge', version: VERSION, ...readiness,
          scaling_mode: scaling.mode, redis: redisState, draining,
        });
      }
      return sendJson(res, 200, {
        ok: true,
        service: 'mcp-bridge',
        version: VERSION,
        mode: config.foundation?.mode || 'legacy',
        scaling_mode: scaling.mode,
        draining,
        auth_required: Boolean(config.foundation?.mode === 'product' || config.token || config.users.length),
      });
    }
    if (draining) {
      const error = new BridgeError('DRAINING', 'Server is shutting down; retry on another replica.', 503);
      error.retryAfterMs = 1000;
      return sendRpcError(res, null, error);
    }
    if (req.method === 'GET' && url.pathname === '/mcp') {
      return sendJson(res,405,{jsonrpc:'2.0',id:null,error:{code:-32000,message:'Server-initiated SSE streams are not offered; use POST /mcp.',data:{type:'METHOD_NOT_ALLOWED'}}},{allow:'POST, DELETE'});
    }
    // ---- Stage 4 gateway OAuth routes -----------------------------------
    const secureCookie = Boolean(req.socket.encrypted || req.headers['x-forwarded-proto'] === 'https');
    async function readFormBody(request) {
      const contentType = request.headers['content-type'] || '';
      if (!/^application\/x-www-form-urlencoded(?:\s*;.*)?$/i.test(contentType)) {
        throw new BridgeError('INVALID_ARGUMENTS',
          'Content-Type must be application/x-www-form-urlencoded.', 415);
      }
      const chunks = []; let total = 0;
      const deadline = Date.now() + config.bodyTimeoutMs;
      const iterator = request[Symbol.asyncIterator]();
      let timer;
      const interrupted = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new BridgeError(
          'REQUEST_TIMEOUT', 'Form body was not received in time.', 408)),
        Math.max(0, deadline - Date.now()));
      });
      interrupted.catch(() => {});
      try {
        for (;;) {
          const step = await Promise.race([iterator.next(), interrupted]);
          if (step.done) break;
          total += step.value.length;
          if (total > 65536) throw new BridgeError('REQUEST_TOO_LARGE', 'Form body too large.', 413);
          chunks.push(step.value);
        }
      } finally {
        clearTimeout(timer);
        try { iterator.return?.()?.catch?.(() => {}); } catch { /* ignore */ }
      }
      const params = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
      const form = {};
      for (const [key, value] of params.entries()) {
        // Duplicate form fields are ambiguous (first-wins vs last-wins
        // parsers disagree); OAuth interaction fields are single-valued.
        if (Object.hasOwn(form, key)) {
          throw new BridgeError('INVALID_ARGUMENTS', 'Duplicate form fields are not allowed.');
        }
        form[key] = value;
      }
      return form;
    }
    if (req.method === 'GET' && config.oauth.mode !== 'off' &&
        ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'].includes(url.pathname)) {
      const servers = [];
      if (config.oauth.embedded) servers.push(config.oauth.publicUrl);
      if (config.oauth.external) servers.push(config.oauth.external.issuer);
      return sendJson(res, 200, {
        resource: config.oauth.resource,
        authorization_servers: servers,
        scopes_supported: GATEWAY_SCOPES,
        bearer_methods_supported: ['header'],
        resource_name: 'mcp-bridge',
      });
    }
    if (req.method === 'GET' && config.oauth.embedded &&
        url.pathname === '/.well-known/oauth-authorization-server') {
      const issuer = config.oauth.publicUrl;
      return sendJson(res, 200, {
        issuer,
        authorization_endpoint: `${issuer}/auth`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
        userinfo_endpoint: `${issuer}/me`,
        revocation_endpoint: `${issuer}/token/revocation`,
        introspection_endpoint: `${issuer}/token/introspection`,
        ...(config.oauth.embedded.dynamicRegistration
          ? { registration_endpoint: `${issuer}/reg` } : {}),
        scopes_supported: ['openid', 'profile', 'email', 'offline_access', ...GATEWAY_SCOPES],
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
        id_token_signing_alg_values_supported: ['RS256'],
        subject_types_supported: ['public'],
        authorization_response_iss_parameter_supported: true,
      });
    }
    const interactionMatch = /^\/interaction\/([^/]+)$/.exec(url.pathname);
    if (interactionMatch && embeddedAuthServer) {
      try {
        await checkRateLimit(`oauth-interaction|${clientKey(req)}`, Math.min(config.rateLimitMax, 60));
        return await embeddedAuthServer.handleInteraction(req, res,
          decodeURIComponent(interactionMatch[1]), { readFormBody, secure: secureCookie });
      } catch (error) {
        const status = error?.status || 500;
        return sendJson(res, status, { error: { type: error?.type || 'INTERNAL_ERROR',
          message: status >= 500 ? 'Internal server error.' : error.message } });
      }
    }
    if (embeddedAuthServer &&
        (['/.well-known/openid-configuration', '/auth', '/token', '/jwks', '/me', '/reg',
          '/token/introspection', '/token/revocation', '/session/end'].includes(url.pathname) ||
         url.pathname.startsWith('/auth/'))) {
      try {
        if (url.pathname === '/reg') {
          await checkRateLimit(`oauth-registration|${clientKey(req)}`, Math.min(config.rateLimitMax, 10));
        }
        await checkRateLimit(`oauth-provider|${clientKey(req)}`, Math.max(config.rateLimitMax, 300));
        await oauthReady();
        return embeddedAuthServer.callback(req, res);
      } catch (error) {
        const status = error?.status || 500;
        return sendJson(res, status, { error: status >= 500 ? 'server_error' : (error?.type || 'invalid_request'),
          error_description: status >= 500 ? 'Internal server error.' : error.message });
      }
    }
    if (url.pathname === '/oauth/upstream/start' || url.pathname === '/oauth/upstream/callback') {
      const vault = config.foundation?.vault;
      if (config.foundation?.mode !== 'product' || !vault) {
        return sendRpcError(res, null, new BridgeError('NOT_FOUND', 'Upstream OAuth browser flow is available in product mode only.', 404));
      }
      try {
        await checkRateLimit(`oauth-upstream|${clientKey(req)}`, Math.min(config.rateLimitMax, 60));
        if (req.method === 'GET' && url.pathname === '/oauth/upstream/start') {
          const serverId = url.searchParams.get('server_id') || '';
          const csrf = crypto.randomBytes(32).toString('base64url');
          res.writeHead(200, { ...OAUTH_PAGE_HEADERS,
            'set-cookie': `mcp_bridge_upstream_csrf=${csrf}; HttpOnly; SameSite=Strict; Path=/oauth/upstream; Max-Age=600${secureCookie ? '; Secure' : ''}` });
          return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>mcp-bridge upstream authorization</title></head><body>
<h1>Authorize upstream server</h1>
<p>Sign in with your gateway API token to authorize your own upstream
account for server <code>${escapeHtml(serverId)}</code>. Your upstream tokens
are stored encrypted and are never shared with other users.</p>
<form method="post" action="/oauth/upstream/start">
<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
<label>Server <input name="server_id" value="${escapeHtml(serverId)}" required></label><br>
<label>API token <input name="token" type="password" autocomplete="off" required></label><br>
<button type="submit">Continue to upstream authorization</button>
</form></body></html>`);
        }
        if (req.method === 'POST' && url.pathname === '/oauth/upstream/start') {
          const form = await readFormBody(req);
          const cookies = parseCookies(req);
          const expected = cookies.mcp_bridge_upstream_csrf || '';
          const presented = String(form.csrf || '');
          const csrfOk = expected.length >= 32 && presented.length === expected.length &&
            crypto.timingSafeEqual(
              Buffer.from(crypto.createHash('sha256').update(presented).digest('hex'), 'hex'),
              Buffer.from(crypto.createHash('sha256').update(expected).digest('hex'), 'hex'));
          const origin = req.headers.origin;
          const originOk = !origin || !config.oauth.publicUrl ||
            origin === new URL(config.oauth.publicUrl).origin;
          if (!csrfOk || !originOk) throw new BridgeError('FORBIDDEN', 'CSRF check failed.', 403);
          let principal;
          try { principal = await config.foundation.identity.authenticate(String(form.token || '')); }
          catch { throw new BridgeError('UNAUTHORIZED', 'A valid API token is required.', 401); }
          if (principal.mustRotate) throw new BridgeError('TOKEN_ROTATION_REQUIRED', 'Rotate this token first.', 403);
          if (!(principal.scopes || []).includes('mcp:call')) {
            throw new BridgeError('FORBIDDEN', 'mcp:call scope is required.', 403);
          }
          await consumeQuota(principal, { oauth_flows: 1, cost_units: 5 },
            { serverId: String(form.server_id || '') || null });
          const browserBinding = crypto.randomBytes(32).toString('base64url');
          const started = await vault.startFlow(principal, String(form.server_id || ''),
            { browserBinding });
          res.writeHead(303, { location: started.authorization_url, 'cache-control': 'no-store',
            'referrer-policy': 'no-referrer',
            'set-cookie': `mcp_bridge_upstream_flow=${browserBinding}; HttpOnly; SameSite=Lax; Path=/oauth/upstream; Max-Age=600${secureCookie ? '; Secure' : ''}` });
          return res.end();
        }
        if (req.method === 'GET' && url.pathname === '/oauth/upstream/callback') {
          const cookies = parseCookies(req);
          const result = await vault.completeFlow({
            state: url.searchParams.get('state'), code: url.searchParams.get('code'),
            iss: url.searchParams.get('iss'),
            browserBinding: cookies.mcp_bridge_upstream_flow || null });
          // Tenant/user-scoped registry only: never search other
          // tenants' registries for a colliding server ID.
          const registry = registries.get(
            `tenant:${result.tenant_id}:user:${result.user_id}`);
          const state = registry?.get(result.server_id);
          if (state) { state.connected = false; state.upstream.sessionId = null; invalidateCatalog(state); }
          res.writeHead(200, { ...OAUTH_PAGE_HEADERS,
            'set-cookie': `mcp_bridge_upstream_flow=; HttpOnly; SameSite=Lax; Path=/oauth/upstream; Max-Age=0${secureCookie ? '; Secure' : ''}` });
          return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>mcp-bridge upstream authorized</title></head><body>
<h1>Upstream account authorized</h1>
<p>Server <code>${escapeHtml(result.server_id)}</code> is now authorized for your
account. You can close this tab.</p></body></html>`);
        }
        return sendRpcError(res, null, new BridgeError('NOT_FOUND', 'Unknown upstream OAuth route.', 404));
      } catch (error) {
        const status = error?.status || 500;
        res.writeHead(status, OAUTH_PAGE_HEADERS);
        return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>mcp-bridge upstream authorization failed</title></head><body>
<h1>Authorization failed</h1><p>${escapeHtml(error?.type ? error.message : 'Internal server error.')}</p>
</body></html>`);
      }
    }
    if (url.pathname === '/approvals' || url.pathname.startsWith('/approvals/')) {
      const approvals = config.foundation?.approvals;
      const identity = config.foundation?.identity;
      if (!approvals || !identity) {
        return sendRpcError(res, null, new BridgeError('NOT_FOUND', 'Approval web channel is available in product mode only.', 404));
      }
      try {
        await checkRateLimit(`approvals|${clientKey(req)}`);
        if (req.method === 'GET' && url.pathname === '/approvals') {
          res.writeHead(200, approvalHttp.PAGE_HEADERS);
          return res.end(approvalHttp.APPROVAL_PAGE);
        }
        const contentType = req.headers['content-type'] || '';
        if (req.method === 'POST' && !/^application\/json(?:\s*;.*)?$/i.test(contentType)) {
          throw new BridgeError('INVALID_ARGUMENTS', 'Content-Type must be application/json.', 415);
        }
        const body = req.method === 'POST' ? await readBody(req, null) : {};
        if (req.method === 'POST' && url.pathname === '/approvals/session') {
          await checkRateLimit(`approval-login|${clientKey(req)}`, Math.min(config.rateLimitMax, 20));
          approvalHttp.assertSameOrigin(req);
          if (typeof body.token !== 'string' || !body.token || body.token.length > 4096) {
            throw new BridgeError('UNAUTHORIZED', 'A valid approver token is required.', 401);
          }
          let actor;
          try { actor = await identity.authenticate(body.token); }
          catch { throw new BridgeError('UNAUTHORIZED', 'A valid approver token is required.', 401); }
          if (actor.mustRotate) throw new BridgeError('TOKEN_ROTATION_REQUIRED', 'Rotate this token before using the approval channel.', 403);
          const session = await approvals.createWebSession(actor);
          const secure = Boolean(req.socket.encrypted || req.headers['x-forwarded-proto'] === 'https');
          return sendJson(res, 201, { csrf_token: session.csrf_token, expires_at: session.expires_at,
            user_id: actor.userId, role: actor.role },
            { 'set-cookie': approvalHttp.sessionCookie(session.session_id, { secure }) });
        }
        const cookie = approvalHttp.parseCookies(req)[approvalHttp.COOKIE_NAME];
        if (req.method === 'GET' && url.pathname === '/approvals/api/approvals') {
          const actor = await approvals.validateWebSession(cookie);
          return sendJson(res, 200, { approvals: await approvals.listApprovals(actor,
            { status: url.searchParams.get('status') || undefined }) });
        }
        const decideMatch = /^\/approvals\/api\/approvals\/([^/]+)\/(decide|cancel)$/.exec(url.pathname);
        if (req.method === 'POST' && decideMatch) {
          approvalHttp.assertSameOrigin(req);
          const actor = await approvals.validateWebSession(cookie, req.headers['x-csrf-token'] || '');
          await consumeQuota(actor, { requests: 1, cost_units: 1 });
          const approvalId = decodeURIComponent(decideMatch[1]);
          const result = decideMatch[2] === 'decide'
            ? await approvals.decideApproval(actor, approvalId,
                { decision: body.decision, reason: body.reason, channel: 'web' })
            : await approvals.cancelApproval(actor, approvalId);
          return sendJson(res, 200, result);
        }
        if (req.method === 'POST' && url.pathname === '/approvals/logout') {
          approvalHttp.assertSameOrigin(req);
          await approvals.validateWebSession(cookie, req.headers['x-csrf-token'] || '');
          await approvals.revokeWebSession(cookie);
          return sendJson(res, 200, { revoked: true },
            { 'set-cookie': approvalHttp.sessionCookie('', { maxAgeSeconds: 0 }) });
        }
        return sendRpcError(res, null, new BridgeError('NOT_FOUND', 'Unknown approval route.', 404));
      } catch (error) {
        const status = error?.status || 500;
        return sendJson(res, status, { error: { type: error?.type || error?.code || 'INTERNAL_ERROR',
          message: status >= 500 ? 'Internal server error.' : redactSecrets(error.message || 'Request failed.', [config.token]).slice(0, 500) } });
      }
    }
    const isAdminApi = url.pathname.startsWith('/api/');
    if (!((req.method === 'POST' && ['/mcp','/oauth/start','/oauth/callback'].includes(url.pathname)) ||
          (req.method === 'DELETE' && url.pathname === '/mcp') ||
          (isAdminApi && ['GET','POST','PUT','PATCH','DELETE'].includes(req.method)))) {
      return sendRpcError(res, null, new BridgeError('NOT_FOUND', 'Use POST /mcp or GET /health.', 404));
    }

    let rpcId = null;
    let releaseConcurrency = null;
    const abortController = new AbortController();
    inflightAborters.add(abortController);
    res.on('close', () => {
      inflightAborters.delete(abortController);
      if (!res.writableEnded) abortController.abort();
    });
    try {
      await checkRateLimit(`ip|${clientKey(req)}`);
      const principal = await principalFor(req);
      await checkRateLimit(`principal|${clientKey(req)}|${principal.id}`);
      await consumeQuota(principal, { requests: 1, cost_units: 1 });
      releaseConcurrency = acquireConcurrency(req, principal);
      if (principal.tenantId) {
        const profile = await tenancy.profileFor(principal.tenantId);
        let releaseTenant;
        try {
          releaseTenant = await tenancy.acquireBulkhead(
            `http-tenant:${principal.tenantId}`, profile.quotas.concurrency.tenant,
            'concurrency', abortController.signal);
        } catch (error) {
          if (error?.type === 'CLIENT_ABORTED') throw error;
          metrics.inc('bulkhead_rejections_total', { scope: 'http_tenant' });
          const denied = new BridgeError('QUOTA_EXCEEDED', error.message, 429);
          denied.metric = 'concurrency'; denied.retryAfterMs = error.retryAfterMs;
          throw denied;
        }
        const releaseClient = releaseConcurrency;
        releaseConcurrency = () => { releaseTenant(); releaseClient(); };
      }
      const hasBody = ['POST','PUT','PATCH'].includes(req.method) || (isAdminApi && req.method==='DELETE' && Number(req.headers['content-length']||0)>0);
      const contentType = req.headers['content-type'] || (hasBody ? '' : 'application/json');
      if (!/^application\/json(?:\s*;.*)?$/i.test(contentType)) {
        throw new BridgeError('INVALID_ARGUMENTS', 'Content-Type must be application/json.', 415);
      }
      const body = hasBody ? await readBody(req, abortController.signal) : {};
      if (principal.mustRotate && !isAdminApi) {
        throw new BridgeError('TOKEN_ROTATION_REQUIRED', 'This imported token must be rotated via the admin API before further use.', 403);
      }
      if (isAdminApi) {
        try {
          const admin = await handleAdminApi(config.foundation?.identity, config.foundation?.approvals, principal, req.method, url.pathname, body, url.searchParams, { store: config.foundation?.oauthStore, vault: config.foundation?.vault,
            tenancy, audit: config.foundation?.audit, lifecycle: config.foundation?.lifecycle,
            servers: config.rawServers?.length ? config.rawServers : config.servers,
            gatewayVersion: VERSION,
            schemaVersion: config.foundation?.mode === 'product' ? 6 : null,
            allowPrivate: Boolean(config.allowPrivateEndpoints) }, req.headers);
          return sendJson(res, admin.status, admin.body, admin.headers || {});
        } catch (error) {
          const status = error?.status || 500;
          return sendJson(res, status, { error: { type: error?.type || error?.code || 'INTERNAL_ERROR',
            message: status >= 500 ? 'Internal server error.' : redactSecrets(error.message || 'Request failed.', [config.token]).slice(0,500) } },
            status === 401 ? { 'www-authenticate': wwwAuthenticate() } : {});
        }
      }
      // JSON-RPC ids are strings, numbers or null. Object/array/boolean
      // ids are ambiguous across parsers and are never reflected back.
      if (body.id !== undefined && body.id !== null &&
          typeof body.id !== 'string' &&
          !(typeof body.id === 'number' && Number.isFinite(body.id))) {
        throw new BridgeError('INVALID_ARGUMENTS', 'id must be a string, number or null.');
      }
      if (typeof body.id === 'string' && body.id.length > 512) {
        throw new BridgeError('INVALID_ARGUMENTS', 'id is too long.');
      }
      rpcId = body.id === undefined ? null : body.id;
      if (body.jsonrpc !== undefined && body.jsonrpc !== '2.0') {
        throw new BridgeError('INVALID_ARGUMENTS', 'jsonrpc must be "2.0" when provided.');
      }
      if (req.method!=='DELETE' && url.pathname==='/mcp' && (typeof body.method !== 'string' || body.method.length > 128)) {
        throw new BridgeError('INVALID_ARGUMENTS', 'method is required.');
      }
      const params = url.pathname.startsWith('/oauth/') ? body : (body.params === undefined ? {} : body.params);
      if (!params || typeof params !== 'object' || Array.isArray(params)) {
        throw new BridgeError('INVALID_ARGUMENTS', 'params must be an object when provided.');
      }
      if (req.method === 'DELETE') {
        const sessionId=req.headers['mcp-session-id'];
        if (config.foundation?.identity && principal.tenantId) {
          try { await config.foundation.identity.revokeGatewaySession(principal, sessionId); }
          catch (error) { throw new BridgeError(error.type||'UNKNOWN_SESSION', error.message, error.status||404); }
        } else {
          let session=sessionId&&clientSessions.get(sessionId);
          if (!session && store && typeof sessionId === 'string' && sessionId.length <= 128) {
            try {
              const record = await store.get('clientsession', sessionId);
              if (record && record.id === sessionId) session = record;
            } catch { noteDegrade('session'); }
          }
          if(!session||session.ownerId!==principal.id) throw new BridgeError('UNKNOWN_SESSION','Unknown or expired MCP session.',404);
          clientSessions.delete(sessionId);
          if (store) {
            await store.del('clientsession', sessionId).catch(() => noteDegrade('session'));
            publishInvalidation('session', sessionId);
          }
        }
        res.writeHead(204,{'cache-control':'no-store'}); return res.end();
      }
      if (url.pathname === '/oauth/start') { requireScope(principal, ['mcp:call']); return sendJson(res,200,await startOAuth(principal,params.server_id,abortController.signal)); }
      if (url.pathname === '/oauth/callback') { requireScope(principal, ['mcp:call']); return sendJson(res,200,await completeOAuth(principal,params,abortController.signal)); }
      if (STANDARD_METHODS.has(body.method)) {
        const standard=await handleStandardMcp(body,principal,req,abortController.signal);
        if(standard.notification){res.writeHead(202,{'cache-control':'no-store'});return res.end();}
        return sendJson(res,200,{jsonrpc:'2.0',id:rpcId,result:standard.result},standard.headers||{});
      }
      if (body.id === undefined && String(body.method).startsWith('notifications/')) {res.writeHead(202,{'cache-control':'no-store'});return res.end();}
      const result = await handleMethod(body.method, params, principal, req, abortController.signal);
      return sendJson(res, 200, { jsonrpc: '2.0', id: rpcId, result });
    } catch (error) {
      if (error?.type === 'CLIENT_ABORTED') {
        if (!res.destroyed) res.destroy();
        return;
      }
      const sent = sendRpcError(res, rpcId, error);
      if (error?.destroyRequest) {
        res.on('finish', () => req.socket.destroy());
      }
      return sent;
    } finally {
      releaseConcurrency?.();
    }
  }

  const server = http.createServer((req, res) => {
    inflightHttp += 1;
    metrics.set('http_inflight_requests', {}, inflightHttp);
    const started = Date.now();
    let pathname = '/';
    try { pathname = new URL(req.url || '/', 'http://localhost').pathname; } catch { /* route other */ }
    const route = routeClass(pathname);
    const parent = parseTraceparent(req.headers.traceparent);
    const span = tracer.startSpan('http.request', {
      parent, attributes: { 'http.route': route } });
    let settled = false;
    const settle = (outcome) => {
      if (settled) return;
      settled = true;
      inflightHttp = Math.max(0, inflightHttp - 1);
      metrics.set('http_inflight_requests', {}, inflightHttp);
      metrics.inc('http_requests_total', { route, outcome });
      metrics.observe('http_request_duration_seconds', { route },
        (Date.now() - started) / 1000);
      span.end({ outcome, 'http.response.status_code': res.statusCode || 0 });
      if (scaling.logRequests) {
        logger.info('http_request', { route, outcome, status: res.statusCode || 0,
          duration_ms: Date.now() - started, trace_id: span.context.traceId });
      }
    };
    res.on('finish', () => settle(res.statusCode >= 500 ? 'error' : 'ok'));
    res.on('close', () => settle('aborted'));
    requestContext.run({ span }, () => handleHttpRequest(req, res)).catch(() => {
      // handleHttpRequest renders its own errors; this is a last resort.
      try { sendRpcError(res, null, new BridgeError('INTERNAL_ERROR', 'Internal server error.', 500)); }
      catch { try { res.destroy(); } catch { /* gone */ } }
    });
  });
  server.on('connection', (socket) => {
    httpSockets.add(socket);
    socket.on('close', () => httpSockets.delete(socket));
  });

  // Graceful drain: readiness flips to 503 first (load balancers stop
  // sending work), new non-health requests are refused, in-flight HTTP
  // (including upstream calls and writes) gets a bounded window to
  // finish, then remaining sockets/upstreams are aborted. Background
  // jobs, the tracer queue and the coordination store are closed after
  // HTTP drains; the caller closes PostgreSQL last (index.js).
  let closePromise = null;
  function closeGateway({ timeoutMs = scaling.drainTimeoutMs } = {}) {
    if (closePromise) return closePromise;
    closePromise = (async () => {
      draining = true;
      metrics.set('draining', {}, 1);
      logger.info('drain_started', { inflight: inflightHttp, timeout_ms: timeoutMs });
      // Let readiness=503 propagate to the load balancer before the
      // listening socket closes; health/metrics stay up meanwhile.
      const propagation = Math.min(scaling.drainPropagationMs, timeoutMs);
      if (propagation > 0) await new Promise((r) => setTimeout(r, propagation));
      const serverClosed = new Promise((resolve) => {
        if (!server.listening) return resolve();
        server.close(() => resolve());
      });
      const deadline = Date.now() + timeoutMs;
      while (inflightHttp > 0 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 10));
      }
      const forced = inflightHttp > 0;
      if (forced) {
        for (const controller of inflightAborters) controller.abort();
        for (const socket of httpSockets) socket.destroy();
      }
      server.closeIdleConnections?.();
      await Promise.race([serverClosed,
        new Promise((r) => { const t = setTimeout(r, 2000); t.unref?.(); })]);
      const jobs = await tenancy.drainJobs(Math.max(0, deadline - Date.now()))
        .catch(() => ({ drained: false }));
      await tracer.close().catch(() => {});
      if (store) await store.close().catch(() => {});
      clearInterval(cleanupTimer);
      logger.info('drain_complete', { forced, jobs_drained: jobs.drained });
      return { forced, jobsDrained: jobs.drained };
    })();
    return closePromise;
  }

  server.maxConnections = config.maxConnections;
  server.headersTimeout = Math.min(10_000, config.bodyTimeoutMs);
  server.requestTimeout = config.bodyTimeoutMs + config.requestTimeoutMs + 5_000;
  server.keepAliveTimeout = 5_000;
  server.maxRequestsPerSocket = 100;
  server.on('close', () => {
    clearInterval(cleanupTimer);
    // Direct server.close() (tests/embedders) still releases coordination
    // and tracing resources; closeGateway() is the graceful path.
    if (store) store.close().catch(() => {});
    tracer.close().catch(() => {});
  });

  return {
    server,
    config,
    sessions,
    rateBuckets,
    cleanup,
    ready: async () => { await storeReady(); return oauthReady(); },
    close: closeGateway,
    drain: closeGateway,
    metrics,
    tracer,
    store,
    scaling,
    replicaId,
    logger,
    oauth: { externalVerifier, embeddedAuthServer },
    tenancy,
    // Exposed for resource-lifecycle tests (listener/timer accounting).
    internals: { readRemoteBody, readBody, readRemoteSse, breakers, get draining() { return draining; }, get inflightHttp() { return inflightHttp; } },
  };
}

module.exports = {
  BridgeError,
  VERSION,
  configFromEnv,
  createGateway,
  isBlockedIp,
  isPrivateIp,
  parseSse,
  redactSecrets,
  resolveEndpoint,
  sanitizeForwardedHeaders,
  validateEndpoint,
  normalizeUsers,
  normalizeServers,
  normalizePolicy,
  normalizeQuotas,
  normalizeEgressProfile,
  assertEgressAllowed,
  SUPPORTED_PROTOCOL_VERSIONS,
};
