'use strict';

const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const http = require('node:http');
const net = require('node:net');

const VERSION = '1.0.0';
const DEFAULT_PROTOCOL_VERSION = '2025-06-18';
const FORWARDED_HEADERS = new Set(['authorization', 'x-api-key']);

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

function parsePositiveInt(value, fallback) {
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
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
  if (token && token.length < 24) {
    throw new Error('MCP_BRIDGE_TOKEN must be at least 24 characters long.');
  }

  return {
    host: env.HOST || '127.0.0.1',
    port: parsePositiveInt(env.PORT, 10000),
    token,
    production,
    allowUnauthenticated,
    allowPrivateEndpoints: parseBoolean(env.MCP_BRIDGE_ALLOW_PRIVATE_ENDPOINTS, false),
    maxBodyBytes: parsePositiveInt(env.MCP_BRIDGE_MAX_BODY_BYTES, 256 * 1024),
    maxResponseBytes: parsePositiveInt(env.MCP_BRIDGE_MAX_RESPONSE_BYTES, 2 * 1024 * 1024),
    requestTimeoutMs: parsePositiveInt(env.MCP_BRIDGE_TIMEOUT_MS, 30_000),
    sessionTtlMs: parsePositiveInt(env.MCP_BRIDGE_SESSION_TTL_MS, 30 * 60 * 1000),
    maxSessions: parsePositiveInt(env.MCP_BRIDGE_MAX_SESSIONS, 100),
    rateLimitWindowMs: parsePositiveInt(env.MCP_BRIDGE_RATE_LIMIT_WINDOW_MS, 60_000),
    rateLimitMax: parsePositiveInt(env.MCP_BRIDGE_RATE_LIMIT_MAX, 120),
    protocolVersion: env.MCP_BRIDGE_PROTOCOL_VERSION || DEFAULT_PROTOCOL_VERSION,
  };
}

function isPrivateIp(address) {
  if (net.isIPv4(address)) {
    const [a, b] = address.split('.').map(Number);
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224
    );
  }
  if (net.isIPv6(address)) {
    const normalized = address.toLowerCase();
    return (
      normalized === '::' ||
      normalized === '::1' ||
      normalized.startsWith('fc') ||
      normalized.startsWith('fd') ||
      normalized.startsWith('fe8') ||
      normalized.startsWith('fe9') ||
      normalized.startsWith('fea') ||
      normalized.startsWith('feb') ||
      normalized.startsWith('ff') ||
      normalized.startsWith('::ffff:127.') ||
      normalized.startsWith('::ffff:10.') ||
      normalized.startsWith('::ffff:192.168.')
    );
  }
  return true;
}

async function validateEndpoint(rawEndpoint, options) {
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
  if (url.protocol !== 'https:' && !(options.allowPrivateEndpoints && url.protocol === 'http:')) {
    throw new BridgeError('INVALID_ENDPOINT', 'Only HTTPS MCP endpoints are allowed.');
  }

  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!options.allowPrivateEndpoints) {
    if (
      hostname === 'localhost' ||
      hostname.endsWith('.localhost') ||
      hostname.endsWith('.local') ||
      hostname.endsWith('.internal')
    ) {
      throw new BridgeError('INVALID_ENDPOINT', 'Private or local MCP destinations are not allowed.');
    }
    if (net.isIP(hostname)) {
      if (isPrivateIp(hostname)) {
        throw new BridgeError('INVALID_ENDPOINT', 'Private or local MCP destinations are not allowed.');
      }
    } else {
      let addresses;
      try {
        addresses = await options.dnsLookup(hostname, { all: true, verbatim: true });
      } catch {
        throw new BridgeError('CONNECT_FAILED', 'The MCP endpoint hostname could not be resolved.', 502);
      }
      if (!addresses.length || addresses.some(({ address }) => isPrivateIp(address))) {
        throw new BridgeError('INVALID_ENDPOINT', 'Private or local MCP destinations are not allowed.');
      }
    }
  }

  url.hash = '';
  return url.toString();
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
        `Header "${rawName}" cannot be forwarded. Allowed headers: authorization, x-api-key.`
      );
    }
    if (typeof rawValue !== 'string' || rawValue.length === 0 || rawValue.length > 8192 || /[\r\n]/.test(rawValue)) {
      throw new BridgeError('INVALID_ARGUMENTS', `Header "${rawName}" has an invalid value.`);
    }
    headers[name] = rawValue;
  }
  return headers;
}

function parseSse(text, expectedId) {
  const messages = [];
  for (const block of text.split(/\r?\n\r?\n/)) {
    const data = block
      .split(/\r?\n/)
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trimStart())
      .join('\n');
    if (!data || data === '[DONE]') continue;
    try {
      messages.push(JSON.parse(data));
    } catch {
      // Ignore keep-alive or non-JSON events; a valid JSON-RPC message is required below.
    }
  }
  return (
    messages.find((message) => expectedId !== undefined && message.id === expectedId) ||
    [...messages].reverse().find((message) => message.result !== undefined || message.error !== undefined) ||
    null
  );
}

async function readLimitedText(response, maxBytes) {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new BridgeError('REMOTE_RESPONSE_TOO_LARGE', 'The remote MCP response exceeded the configured size limit.', 502);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks).toString('utf8');
}

function timingSafeEqual(a, b) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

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
    sessionTtlMs: 30 * 60 * 1000,
    maxSessions: 100,
    rateLimitWindowMs: 60_000,
    rateLimitMax: 120,
    protocolVersion: DEFAULT_PROTOCOL_VERSION,
    fetchImpl: globalThis.fetch,
    dnsLookup: dns.lookup,
    now: () => Date.now(),
    ...userConfig,
  };

  const sessions = new Map();
  const rateBuckets = new Map();

  function cleanupSessions() {
    const now = config.now();
    for (const [id, session] of sessions) {
      if (session.expiresAt <= now) sessions.delete(id);
    }
  }

  function checkRateLimit(req) {
    const key = req.socket.remoteAddress || 'unknown';
    const now = config.now();
    let bucket = rateBuckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + config.rateLimitWindowMs };
      rateBuckets.set(key, bucket);
    }
    bucket.count += 1;
    if (bucket.count > config.rateLimitMax) {
      throw new BridgeError('RATE_LIMITED', 'Too many requests. Try again later.', 429);
    }
  }

  function requireAuth(req) {
    if (!config.token) return;
    const header = req.headers.authorization || '';
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (!match || !timingSafeEqual(match[1], config.token)) {
      throw new BridgeError('UNAUTHORIZED', 'A valid Bearer token is required.', 401);
    }
  }

  async function remoteRequest(sessionLike, payload) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), config.requestTimeoutMs);
    try {
      const headers = {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        ...sessionLike.headers,
      };
      if (sessionLike.sessionId) headers['mcp-session-id'] = sessionLike.sessionId;
      if (sessionLike.protocolVersion) headers['mcp-protocol-version'] = sessionLike.protocolVersion;

      const response = await config.fetchImpl(sessionLike.endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        redirect: 'manual',
        signal: controller.signal,
      });

      if ([301, 302, 303, 307, 308].includes(response.status)) {
        throw new BridgeError('CONNECT_FAILED', 'Redirects from MCP endpoints are not allowed.', 502);
      }

      const text = await readLimitedText(response, config.maxResponseBytes);
      if (!response.ok) {
        const type = response.status === 401 || response.status === 403 ? 'AUTH_REQUIRED' : 'REMOTE_TOOL_ERROR';
        throw new BridgeError(type, `Remote MCP returned HTTP ${response.status}.`, 502);
      }
      if (response.status === 202 || text.trim() === '') {
        return { data: null, sessionId: response.headers.get('mcp-session-id') || sessionLike.sessionId };
      }

      const contentType = response.headers.get('content-type') || '';
      let data;
      if (contentType.includes('text/event-stream')) {
        data = parseSse(text, payload.id);
      } else {
        try {
          data = JSON.parse(text);
        } catch {
          data = parseSse(text, payload.id);
        }
      }
      if (!data || typeof data !== 'object') {
        throw new BridgeError('REMOTE_TOOL_ERROR', 'Remote MCP returned an invalid JSON-RPC response.', 502);
      }
      return {
        data,
        sessionId: response.headers.get('mcp-session-id') || sessionLike.sessionId,
      };
    } catch (error) {
      if (error instanceof BridgeError) throw error;
      if (error.name === 'AbortError') {
        throw new BridgeError('TIMEOUT', 'The remote MCP request timed out.', 504);
      }
      throw new BridgeError('CONNECT_FAILED', 'Could not reach the remote MCP endpoint.', 502);
    } finally {
      clearTimeout(timer);
    }
  }

  function unwrapRemote(data) {
    if (!data) return null;
    if (data.error) {
      const message = typeof data.error.message === 'string' ? data.error.message : 'Remote MCP returned an error.';
      throw new BridgeError('REMOTE_TOOL_ERROR', message.slice(0, 1000), 502);
    }
    return data.result !== undefined ? data.result : data;
  }

  async function connect(params) {
    cleanupSessions();
    if (sessions.size >= config.maxSessions) {
      throw new BridgeError('SESSION_LIMIT', 'The maximum number of MCP sessions has been reached.', 429);
    }
    const endpoint = await validateEndpoint(params.endpoint, config);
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
    });
    const result = unwrapRemote(initialized.data);
    const negotiatedProtocol = result?.protocolVersion || config.protocolVersion;
    const now = config.now();
    const session = {
      id: crypto.randomBytes(24).toString('base64url'),
      endpoint,
      headers,
      sessionId: initialized.sessionId,
      protocolVersion: negotiatedProtocol,
      serverInfo: result?.serverInfo || null,
      capabilities: result?.capabilities || null,
      connectedAt: new Date(now).toISOString(),
      lastUsedAt: new Date(now).toISOString(),
      expiresAt: now + config.sessionTtlMs,
    };
    sessions.set(session.id, session);

    // Streamable HTTP servers expect this notification after initialize. Some
    // stateless servers reject or ignore it, so failure here is not fatal.
    await remoteRequest(session, {
      jsonrpc: '2.0',
      method: 'notifications/initialized',
      params: {},
    }).catch(() => {});

    return publicSession(session);
  }

  function publicSession(session) {
    return {
      connection_id: session.id,
      endpoint: session.endpoint,
      server_info: session.serverInfo,
      protocol_version: session.protocolVersion,
      connected_at: session.connectedAt,
      last_used_at: session.lastUsedAt,
      expires_at: new Date(session.expiresAt).toISOString(),
    };
  }

  function getSession(connectionId) {
    cleanupSessions();
    if (typeof connectionId !== 'string' || !sessions.has(connectionId)) {
      throw new BridgeError('UNKNOWN_CONNECTION', 'Unknown or expired connection_id.', 404);
    }
    const session = sessions.get(connectionId);
    const now = config.now();
    session.lastUsedAt = new Date(now).toISOString();
    session.expiresAt = now + config.sessionTtlMs;
    return session;
  }

  async function handleMethod(method, params) {
    switch (method) {
      case 'connect_mcp':
        return connect(params);
      case 'discover_mcp_tools': {
        const session = getSession(params.connection_id);
        const remoteParams = {};
        if (params.cursor !== undefined) remoteParams.cursor = params.cursor;
        const response = await remoteRequest(session, {
          jsonrpc: '2.0',
          id: crypto.randomUUID(),
          method: 'tools/list',
          params: remoteParams,
        });
        session.sessionId = response.sessionId;
        return unwrapRemote(response.data);
      }
      case 'call_mcp_tool': {
        const session = getSession(params.connection_id);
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
        });
        session.sessionId = response.sessionId;
        return unwrapRemote(response.data);
      }
      case 'mcp_status': {
        cleanupSessions();
        if (params.connection_id !== undefined) {
          return { connection: publicSession(getSession(params.connection_id)) };
        }
        return { connections: [...sessions.values()].map(publicSession) };
      }
      case 'disconnect_mcp': {
        const session = getSession(params.connection_id);
        sessions.delete(session.id);
        return { disconnected: true, connection_id: session.id };
      }
      default:
        throw new BridgeError('METHOD_NOT_FOUND', `Unknown method: ${String(method)}`, 404);
    }
  }

  function sendJson(res, status, body, extraHeaders = {}) {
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
    const message = error instanceof BridgeError ? error.message : 'Internal server error.';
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

  async function readBody(req) {
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
      total += chunk.length;
      if (total > config.maxBodyBytes) {
        throw new BridgeError('REQUEST_TOO_LARGE', 'Request body exceeded the configured size limit.', 413);
      }
      chunks.push(chunk);
    }
    const text = Buffer.concat(chunks).toString('utf8');
    if (!text) return {};
    try {
      return JSON.parse(text);
    } catch {
      throw new BridgeError('INVALID_JSON', 'Request body must be valid JSON.');
    }
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    if (req.method === 'GET' && url.pathname === '/health') {
      cleanupSessions();
      return sendJson(res, 200, {
        ok: true,
        service: 'mcp-bridge',
        version: VERSION,
        active_sessions: sessions.size,
        auth_required: Boolean(config.token),
      });
    }
    if (req.method !== 'POST' || url.pathname !== '/mcp') {
      return sendRpcError(res, null, new BridgeError('NOT_FOUND', 'Use POST /mcp or GET /health.', 404));
    }

    let rpcId = null;
    try {
      checkRateLimit(req);
      requireAuth(req);
      const contentType = req.headers['content-type'] || '';
      if (!contentType.toLowerCase().includes('application/json')) {
        throw new BridgeError('INVALID_ARGUMENTS', 'Content-Type must be application/json.', 415);
      }
      const body = await readBody(req);
      rpcId = body.id === undefined ? null : body.id;
      if (body.jsonrpc !== undefined && body.jsonrpc !== '2.0') {
        throw new BridgeError('INVALID_ARGUMENTS', 'jsonrpc must be "2.0" when provided.');
      }
      if (typeof body.method !== 'string') {
        throw new BridgeError('INVALID_ARGUMENTS', 'method is required.');
      }
      const params = body.params === undefined ? {} : body.params;
      if (!params || typeof params !== 'object' || Array.isArray(params)) {
        throw new BridgeError('INVALID_ARGUMENTS', 'params must be an object when provided.');
      }
      const result = await handleMethod(body.method, params);
      return sendJson(res, 200, { jsonrpc: '2.0', id: rpcId, result });
    } catch (error) {
      return sendRpcError(res, rpcId, error);
    }
  });

  server.requestTimeout = config.requestTimeoutMs + 5_000;
  server.headersTimeout = 10_000;
  return { server, config, sessions };
}

module.exports = {
  BridgeError,
  VERSION,
  configFromEnv,
  createGateway,
  isPrivateIp,
  parseSse,
  sanitizeForwardedHeaders,
  validateEndpoint,
};
