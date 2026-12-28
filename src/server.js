'use strict';

const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');

const VERSION = '1.0.0';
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

function configFromEnv(env = process.env) {
  const production = env.NODE_ENV === 'production';
  const token = env.MCP_BRIDGE_TOKEN || '';
  const allowUnauthenticated = parseBoolean(env.MCP_BRIDGE_ALLOW_UNAUTHENTICATED, false);

  if (production && !token && !allowUnauthenticated) {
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

  return {
    host: env.HOST || '127.0.0.1',
    port: parsePositiveInt(env.PORT, 10000, 65535),
    token,
    production,
    allowUnauthenticated,
    allowPrivateEndpoints: parseBoolean(env.MCP_BRIDGE_ALLOW_PRIVATE_ENDPOINTS, false),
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
  };
}

// ---------------------------------------------------------------------------
// IP classification
// ---------------------------------------------------------------------------

function ipv4ToInt(address) {
  return address.split('.').reduce((value, octet) => ((value << 8) | Number(octet)) >>> 0, 0);
}

function ipv4InCidr(value, base, prefix) {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (value & mask) === (ipv4ToInt(base) & mask);
}

// Every IPv4 range that is not ordinary global unicast for this gateway:
// "this host", RFC1918, CGNAT, loopback, link-local, IETF protocol
// assignments, documentation, benchmarking, multicast and reserved space.
const BLOCKED_IPV4_CIDRS = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

function isBlockedIpv4(address) {
  const value = ipv4ToInt(address);
  return BLOCKED_IPV4_CIDRS.some(([base, prefix]) => ipv4InCidr(value, base, prefix));
}

function ipv6ToBigInt(address) {
  let value = address.toLowerCase().split('%')[0];
  // Expand an embedded dotted-quad tail, e.g. ::ffff:192.0.2.1.
  const lastColon = value.lastIndexOf(':');
  const tail = value.slice(lastColon + 1);
  if (net.isIPv4(tail)) {
    const v4 = ipv4ToInt(tail);
    value = `${value.slice(0, lastColon + 1)}${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const [leftRaw, rightRaw] = value.split('::');
  const left = leftRaw ? leftRaw.split(':').filter(Boolean) : [];
  const right = rightRaw ? rightRaw.split(':').filter(Boolean) : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0 || (value.includes('::') && missing < 1) || (!value.includes('::') && missing !== 0)) {
    return null;
  }
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8 || groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  return groups.reduce((result, group) => (result << 16n) | BigInt(Number.parseInt(group, 16)), 0n);
}

function ipv6InCidr(value, base, prefix) {
  const shift = BigInt(128 - prefix);
  return (value >> shift) === (ipv6ToBigInt(base) >> shift);
}

// Special-purpose ranges inside global unicast 2000::/3. Everything outside
// 2000::/3 is blocked outright, which covers ::, ::1, IPv4-mapped and
// IPv4-translated forms, NAT64 (64:ff9b::/96 and 64:ff9b:1::/48), discard
// 100::/64, unique-local fc00::/7, link-local fe80::/10, site-local
// fec0::/10 and multicast ff00::/8 without fragile string prefixes.
const BLOCKED_IPV6_CIDRS = [
  ['2001::', 23], // IETF special-purpose block (Teredo, benchmarking, ORCHID, ...)
  ['2001:db8::', 32], // documentation (already inside the /23, kept explicit)
  ['2002::', 16], // 6to4, embeds an IPv4 address
  ['3fff::', 20], // documentation
  ['5f00::', 16], // SRv6 SIDs
];

function isBlockedIp(address) {
  if (typeof address !== 'string') return true;
  const clean = address.replace(/^\[|\]$/g, '').split('%')[0];
  if (net.isIPv4(clean)) return isBlockedIpv4(clean);
  if (net.isIPv6(clean)) {
    const value = ipv6ToBigInt(clean);
    if (value === null) return true;
    if (!ipv6InCidr(value, '2000::', 3)) return true;
    return BLOCKED_IPV6_CIDRS.some(([base, prefix]) => ipv6InCidr(value, base, prefix));
  }
  return true;
}

// Backwards-compatible name from the first hardening pass.
const isPrivateIp = isBlockedIp;

// ---------------------------------------------------------------------------
// Endpoint validation and DNS pinning
// ---------------------------------------------------------------------------

function normalizeHostname(hostname) {
  return hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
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
  // percent-encoded hosts to dotted-quad, so literal checks see the real IP.
  const hostname = normalizeHostname(url.hostname);
  if (!hostname || hostname.includes('%') || hostname.includes('_')) {
    throw new BridgeError('INVALID_ENDPOINT', 'The MCP endpoint hostname is invalid.');
  }
  url.hostname = net.isIPv6(hostname) ? `[${hostname}]` : hostname;

  if (!options.allowPrivateEndpoints) {
    if (
      hostname === 'localhost' ||
      hostname.endsWith('.localhost') ||
      hostname.endsWith('.local') ||
      hostname.endsWith('.internal') ||
      hostname.endsWith('.home.arpa')
    ) {
      throw new BridgeError('INVALID_ENDPOINT', 'Private or local MCP destinations are not allowed.');
    }
  }

  const signal = options.signal;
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
          timer.unref?.();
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

  return { url, hostname, addresses: checked };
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

function parseSse(text, expectedId, maxEvents = 1000) {
  const blocks = text.split(/\r?\n\r?\n/);
  if (blocks.length > maxEvents + 1) {
    throw new BridgeError('REMOTE_TOOL_ERROR', 'Remote MCP returned too many SSE events.', 502);
  }
  const messages = [];
  for (const block of blocks) {
    const data = block
      .split(/\r?\n/)
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trimStart())
      .join('\n');
    if (!data || data === '[DONE]') continue;
    try {
      messages.push(JSON.parse(data));
    } catch {
      // Ignore keep-alive or non-JSON events; a matching message is required.
    }
  }
  if (expectedId !== undefined) {
    return messages.find((message) => message && message.id === expectedId) || null;
  }
  return [...messages].reverse().find(
    (message) => message && (message.result !== undefined || message.error !== undefined)
  ) || null;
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
    dnsLookup: dns.lookup,
    transportImpl: null,
    tlsCa: undefined,
    now: () => Date.now(),
    ...userConfig,
  };

  const sessions = new Map();
  const rateBuckets = new Map();
  const concurrentByClient = new Map();
  let concurrentRequests = 0;
  let pendingConnects = 0;
  const pendingByPrincipal = new Map();

  function cleanup() {
    const now = config.now();
    for (const [id, session] of sessions) {
      if (session.expiresAt <= now) sessions.delete(id);
    }
    for (const [key, bucket] of rateBuckets) {
      if (bucket.resetAt <= now) rateBuckets.delete(key);
    }
    for (const [key, count] of concurrentByClient) {
      if (count <= 0) concurrentByClient.delete(key);
    }
  }

  const cleanupTimer = setInterval(cleanup, config.cleanupIntervalMs);
  cleanupTimer.unref?.();

  function principalFor(req) {
    if (!config.token) return { id: 'unauthenticated', authenticated: false };
    const header = req.headers.authorization || '';
    const match = /^Bearer[ \t]+([^\s]+)$/i.exec(header);
    if (!match || match[1].length > 4096 || !timingSafeEqual(match[1], config.token)) {
      throw new BridgeError('UNAUTHORIZED', 'A valid Bearer token is required.', 401);
    }
    return { id: sha256(config.token).toString('hex'), authenticated: true };
  }

  function clientKey(req) {
    return req.socket.remoteAddress || 'unknown';
  }

  function checkRateLimit(key, max = config.rateLimitMax) {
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
      throw new BridgeError('RATE_LIMITED', 'Too many requests. Try again later.', 429);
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

  // One pinned HTTP(S) request: DNS was resolved and validated once, and the
  // socket connects to that exact address. TLS SNI and certificate identity
  // still use the original hostname, and the Host header is preserved.
  function pinnedRequest({ resolved, address, headers, body, signal, deadline }) {
    if (config.transportImpl) {
      return config.transportImpl({ resolved, address, headers, body, signal, deadline });
    }
    const { url, hostname } = resolved;
    const isHttps = url.protocol === 'https:';
    const transport = isHttps ? https : http;
    const hostHeader = url.port
      ? `${net.isIPv6(hostname) ? `[${hostname}]` : hostname}:${url.port}`
      : (net.isIPv6(hostname) ? `[${hostname}]` : hostname);

    return new Promise((resolve, reject) => {
      let settled = false;
      const fail = (error) => {
        if (!settled) {
          settled = true;
          reject(error);
        }
      };
      const request = transport.request(
        {
          protocol: url.protocol,
          host: address.address,
          family: address.family,
          port: url.port ? Number(url.port) : (isHttps ? 443 : 80),
          path: `${url.pathname}${url.search}`,
          method: 'POST',
          agent: false,
          headers: { ...headers, host: hostHeader, 'content-length': Buffer.byteLength(body) },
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
        (response) => {
          if (!settled) {
            settled = true;
            resolve(response);
          }
        }
      );
      const remaining = Math.max(1, deadline - Date.now());
      const timer = setTimeout(() => {
        const error = new Error('Remote request timed out.');
        error.code = 'BRIDGE_TIMEOUT';
        request.destroy(error);
      }, remaining);
      timer.unref?.();
      const onAbort = () => {
        const error = new Error('Client disconnected.');
        error.code = 'BRIDGE_CLIENT_ABORT';
        request.destroy(error);
      };
      if (signal) {
        if (signal.aborted) onAbort();
        else signal.addEventListener('abort', onAbort, { once: true });
      }
      // The timer/listener intentionally live until the request closes,
      // not merely until headers arrive, so client abort and the overall
      // deadline also stop a streaming response body. Cleanup is
      // idempotent and runs on both error and close.
      let cleanedUp = false;
      const cleanupPinned = () => {
        if (cleanedUp) return;
        cleanedUp = true;
        clearTimeout(timer);
        signal?.removeEventListener?.('abort', onAbort);
      };
      request.on('error', (error) => {
        cleanupPinned();
        fail(error);
      });
      request.on('close', cleanupPinned);
      request.end(body);
    });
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
      timer.unref?.();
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

  async function remoteRequest(sessionLike, payload, signal) {
    const deadline = Date.now() + config.requestTimeoutMs;
    // Resolve and validate on every request, then pin the socket to a
    // validated address. A later DNS answer that turns private is rejected
    // before connecting, and the transport never re-resolves the hostname.
    const resolved = await resolveEndpoint(sessionLike.endpoint, { ...config, signal, deadline });
    const headers = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...sessionLike.headers,
    };
    if (sessionLike.sessionId) headers['mcp-session-id'] = sessionLike.sessionId;
    if (sessionLike.protocolVersion) headers['mcp-protocol-version'] = sessionLike.protocolVersion;
    const body = JSON.stringify(payload);

    let lastConnectError = null;
    // Try at most four validated addresses, and only fall through on a
    // connection failure before any response was received.
    for (const address of resolved.addresses.slice(0, 4)) {
      if (signal?.aborted) {
        throw new BridgeError('CLIENT_ABORTED', 'Client disconnected.', 499);
      }
      let response;
      try {
        response = await pinnedRequest({ resolved, address, headers, body, signal, deadline });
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

      const text = await readRemoteBody(response, deadline, signal);
      if (text.trim() === '') return { data: null, sessionId };

      const contentType = String(headerValue('content-type') || '');
      let data;
      if (contentType.includes('text/event-stream')) {
        data = parseSse(text, payload.id, config.maxSseEvents);
      } else {
        try {
          data = JSON.parse(text);
        } catch {
          data = parseSse(text, payload.id, config.maxSseEvents);
        }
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
      if (typeof params.endpoint !== 'string') {
        throw new BridgeError('INVALID_ENDPOINT', 'A valid MCP endpoint URL is required.');
      }
      const endpoint = params.endpoint;
      const headers = sanitizeForwardedHeaders(params.headers);
      const draft = { endpoint, headers, sessionId: null, protocolVersion: null };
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
        endpoint,
        headers,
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

      return publicSession(session);
    } finally {
      pendingConnects = Math.max(0, pendingConnects - 1);
      const current = (pendingByPrincipal.get(principal.id) || 1) - 1;
      if (current <= 0) pendingByPrincipal.delete(principal.id);
      else pendingByPrincipal.set(principal.id, current);
    }
  }

  function getSession(connectionId, principal, req) {
    cleanup();
    const session = typeof connectionId === 'string' ? sessions.get(connectionId) : undefined;
    if (!session || session.ownerId !== principal.id) {
      // Stricter bucket for guessing/enumeration attempts. The error is the
      // same for unknown, expired and other-owner IDs.
      checkRateLimit(`failed-lookup|${clientKey(req)}|${principal.id}`, config.failedLookupLimitMax);
      throw new BridgeError('UNKNOWN_CONNECTION', 'Unknown or expired connection_id.', 404);
    }
    const now = config.now();
    session.lastUsedAt = new Date(now).toISOString();
    session.expiresAt = now + config.sessionTtlMs;
    return session;
  }

  async function handleMethod(method, params, principal, req, signal) {
    switch (method) {
      case 'connect_mcp':
        return connect(params, principal, signal);
      case 'discover_mcp_tools': {
        const session = getSession(params.connection_id, principal, req);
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
        const session = getSession(params.connection_id, principal, req);
        if (typeof params.tool_name !== 'string' || params.tool_name.length === 0 || params.tool_name.length > 256) {
          throw new BridgeError('INVALID_ARGUMENTS', 'tool_name is required.');
        }
        const args = params.arguments === undefined ? {} : params.arguments;
        if (!args || typeof args !== 'object' || Array.isArray(args)) {
          throw new BridgeError('INVALID_ARGUMENTS', 'arguments must be an object when provided.');
        }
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
          return { connection: publicSession(getSession(params.connection_id, principal, req)) };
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
        const session = getSession(params.connection_id, principal, req);
        sessions.delete(session.id);
        return { disconnected: true, connection_id: session.id };
      }
      default:
        throw new BridgeError('METHOD_NOT_FOUND', 'Unknown method.', 404);
    }
  }

  function sendJson(res, status, body, extraHeaders = {}) {
    if (res.destroyed || res.writableEnded) return;
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...extraHeaders,
    });
    res.end(JSON.stringify(body));
  }

  function sendRpcError(res, id, error) {
    const status = error instanceof BridgeError ? error.status : 500;
    const type = error instanceof BridgeError ? error.type : 'INTERNAL_ERROR';
    const rawMessage = error instanceof BridgeError ? error.message : 'Internal server error.';
    const message = redactSecrets(rawMessage, [config.token]).slice(0, 500);
    const headers = status === 401 ? { 'www-authenticate': 'Bearer' } : {};
    sendJson(res, status, {
      jsonrpc: '2.0',
      id: id === undefined ? null : id,
      error: {
        code: status === 404 ? -32601 : -32000,
        message,
        data: { type },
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
      timer.unref?.();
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
      parsed = JSON.parse(text);
    } catch {
      throw new BridgeError('INVALID_JSON', 'Request body must be valid JSON.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new BridgeError('INVALID_ARGUMENTS', 'Request body must be a JSON object.');
    }
    assertJsonShape(parsed, config, 'Request body');
    return parsed;
  }

  const server = http.createServer(async (req, res) => {
    let url;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      return sendRpcError(res, null, new BridgeError('NOT_FOUND', 'Use POST /mcp or GET /health.', 404));
    }
    if (req.method === 'GET' && url.pathname === '/health') {
      try {
        checkRateLimit(`health|${clientKey(req)}`, Math.max(config.rateLimitMax, 600));
      } catch (error) {
        return sendRpcError(res, null, error);
      }
      return sendJson(res, 200, {
        ok: true,
        service: 'mcp-bridge',
        version: VERSION,
        auth_required: Boolean(config.token),
      });
    }
    if (req.method !== 'POST' || url.pathname !== '/mcp') {
      return sendRpcError(res, null, new BridgeError('NOT_FOUND', 'Use POST /mcp or GET /health.', 404));
    }

    let rpcId = null;
    let releaseConcurrency = null;
    const abortController = new AbortController();
    res.on('close', () => {
      if (!res.writableEnded) abortController.abort();
    });
    try {
      checkRateLimit(`ip|${clientKey(req)}`);
      const principal = principalFor(req);
      checkRateLimit(`principal|${clientKey(req)}|${principal.id}`);
      releaseConcurrency = acquireConcurrency(req, principal);
      const contentType = req.headers['content-type'] || '';
      if (!/^application\/json(?:\s*;.*)?$/i.test(contentType)) {
        throw new BridgeError('INVALID_ARGUMENTS', 'Content-Type must be application/json.', 415);
      }
      const body = await readBody(req, abortController.signal);
      rpcId = body.id === undefined ? null : body.id;
      if (body.jsonrpc !== undefined && body.jsonrpc !== '2.0') {
        throw new BridgeError('INVALID_ARGUMENTS', 'jsonrpc must be "2.0" when provided.');
      }
      if (typeof body.method !== 'string' || body.method.length > 128) {
        throw new BridgeError('INVALID_ARGUMENTS', 'method is required.');
      }
      const params = body.params === undefined ? {} : body.params;
      if (!params || typeof params !== 'object' || Array.isArray(params)) {
        throw new BridgeError('INVALID_ARGUMENTS', 'params must be an object when provided.');
      }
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
  });

  server.maxConnections = config.maxConnections;
  server.headersTimeout = Math.min(10_000, config.bodyTimeoutMs);
  server.requestTimeout = config.bodyTimeoutMs + config.requestTimeoutMs + 5_000;
  server.keepAliveTimeout = 5_000;
  server.maxRequestsPerSocket = 100;
  server.on('close', () => clearInterval(cleanupTimer));

  return {
    server,
    config,
    sessions,
    rateBuckets,
    cleanup,
    // Exposed for resource-lifecycle tests (listener/timer accounting).
    internals: { readRemoteBody, readBody },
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
};
