'use strict';
// Stage 6 scaling/observability configuration from the environment.
// Single-node remains the default: without a Redis URL nothing here
// changes behavior except metrics/tracing (both safe by default) and
// circuit breakers. Scaled mode requires Redis explicitly so an
// operator cannot believe replicas are coordinated when they are not.
function parseBoolean(value, fallback = false) {
  if (value === undefined || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
}
function parseIntIn(value, fallback, min, max, label) {
  if (value === undefined || value === '') return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${label} must be an integer between ${min} and ${max}.`);
  }
  return parsed;
}
function parseRatio(value, fallback, label) {
  if (value === undefined || value === '') return fallback;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 0 || parsed > 1) {
    throw new Error(`${label} must be between 0 and 1.`);
  }
  return parsed;
}

function scalingConfigFromEnv(env = process.env) {
  const redisUrl = env.MCP_BRIDGE_REDIS_URL || env.REDIS_URL || '';
  const rawMode = (env.MCP_BRIDGE_SCALING_MODE || '').toLowerCase();
  if (rawMode && !['single', 'scaled'].includes(rawMode)) {
    throw new Error('MCP_BRIDGE_SCALING_MODE must be single or scaled.');
  }
  const mode = rawMode || (redisUrl ? 'scaled' : 'single');
  if (mode === 'scaled' && !redisUrl) {
    throw new Error('MCP_BRIDGE_SCALING_MODE=scaled requires MCP_BRIDGE_REDIS_URL (or REDIS_URL).');
  }
  if (redisUrl) {
    let parsed;
    try { parsed = new URL(redisUrl); } catch { throw new Error('Redis URL is invalid.'); }
    if (!['redis:', 'rediss:'].includes(parsed.protocol) || !parsed.hostname) {
      throw new Error('Redis URL must use redis:// or rediss://.');
    }
    if ((env.NODE_ENV === 'production') && parsed.protocol === 'redis:' &&
        !parseBoolean(env.MCP_BRIDGE_REDIS_ALLOW_PLAINTEXT, false)) {
      throw new Error('Plaintext redis:// is refused in production; use rediss:// or set MCP_BRIDGE_REDIS_ALLOW_PLAINTEXT=true for a private network.');
    }
  }
  let sessionEncryptionKey = null;
  const rawKey = env.MCP_BRIDGE_SESSION_ENCRYPTION_KEY || '';
  if (rawKey) {
    sessionEncryptionKey = Buffer.from(rawKey, 'base64');
    if (sessionEncryptionKey.length !== 32) {
      throw new Error('MCP_BRIDGE_SESSION_ENCRYPTION_KEY must be base64 for exactly 32 bytes.');
    }
  }
  let traceHeaders = {};
  if (env.MCP_BRIDGE_OTLP_HEADERS_JSON) {
    try { traceHeaders = JSON.parse(env.MCP_BRIDGE_OTLP_HEADERS_JSON); }
    catch { throw new Error('MCP_BRIDGE_OTLP_HEADERS_JSON must contain valid JSON.'); }
    if (!traceHeaders || typeof traceHeaders !== 'object' || Array.isArray(traceHeaders) ||
        Object.entries(traceHeaders).some(([k, v]) => typeof v !== 'string' || k.length > 128 || v.length > 4096)) {
      throw new Error('MCP_BRIDGE_OTLP_HEADERS_JSON must be an object of short strings.');
    }
  }
  const traceEndpoint = env.MCP_BRIDGE_OTLP_TRACES_ENDPOINT || '';
  if (traceEndpoint) {
    let parsed;
    try { parsed = new URL(traceEndpoint); } catch { throw new Error('MCP_BRIDGE_OTLP_TRACES_ENDPOINT is invalid.'); }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      throw new Error('MCP_BRIDGE_OTLP_TRACES_ENDPOINT must use http:// or https://.');
    }
  }
  return {
    mode,
    redisUrl: mode === 'scaled' ? redisUrl : '',
    redisPrefix: env.MCP_BRIDGE_REDIS_PREFIX || 'mcp-bridge',
    redisRequired: parseBoolean(env.MCP_BRIDGE_REDIS_REQUIRED, false),
    redisConnectTimeoutMs: parseIntIn(env.MCP_BRIDGE_REDIS_CONNECT_TIMEOUT_MS, 3000, 100, 30000, 'MCP_BRIDGE_REDIS_CONNECT_TIMEOUT_MS'),
    redisCommandTimeoutMs: parseIntIn(env.MCP_BRIDGE_REDIS_COMMAND_TIMEOUT_MS, 1000, 50, 30000, 'MCP_BRIDGE_REDIS_COMMAND_TIMEOUT_MS'),
    sessionEncryptionKey,
    metricsEnabled: parseBoolean(env.MCP_BRIDGE_METRICS_ENABLED, true),
    metricsToken: env.MCP_BRIDGE_METRICS_TOKEN || '',
    logRequests: parseBoolean(env.MCP_BRIDGE_LOG_REQUESTS, false),
    traceEndpoint,
    traceHeaders,
    traceSampleRatio: parseRatio(env.MCP_BRIDGE_TRACE_SAMPLE_RATIO, 1, 'MCP_BRIDGE_TRACE_SAMPLE_RATIO'),
    breakerFailureThreshold: parseIntIn(env.MCP_BRIDGE_BREAKER_FAILURE_THRESHOLD, 5, 1, 1000, 'MCP_BRIDGE_BREAKER_FAILURE_THRESHOLD'),
    breakerResetMs: parseIntIn(env.MCP_BRIDGE_BREAKER_RESET_MS, 30000, 100, 3600000, 'MCP_BRIDGE_BREAKER_RESET_MS'),
    bulkheadQueueMax: parseIntIn(env.MCP_BRIDGE_BULKHEAD_QUEUE_MAX, 0, 0, 10000, 'MCP_BRIDGE_BULKHEAD_QUEUE_MAX'),
    bulkheadQueueTimeoutMs: parseIntIn(env.MCP_BRIDGE_BULKHEAD_QUEUE_TIMEOUT_MS, 5000, 10, 300000, 'MCP_BRIDGE_BULKHEAD_QUEUE_TIMEOUT_MS'),
    drainTimeoutMs: parseIntIn(env.MCP_BRIDGE_DRAIN_TIMEOUT_MS, 15000, 100, 300000, 'MCP_BRIDGE_DRAIN_TIMEOUT_MS'),
    drainPropagationMs: parseIntIn(env.MCP_BRIDGE_DRAIN_PROPAGATION_MS, 500, 0, 60000, 'MCP_BRIDGE_DRAIN_PROPAGATION_MS'),
    sseIdleTimeoutMs: parseIntIn(env.MCP_BRIDGE_SSE_IDLE_TIMEOUT_MS, 30000, 100, 3600000, 'MCP_BRIDGE_SSE_IDLE_TIMEOUT_MS'),
    maxSseEventBytes: parseIntIn(env.MCP_BRIDGE_MAX_SSE_EVENT_BYTES, 1024 * 1024, 1024, 50 * 1024 * 1024, 'MCP_BRIDGE_MAX_SSE_EVENT_BYTES'),
    replicaId: env.MCP_BRIDGE_REPLICA_ID || '',
  };
}

// Normalize a programmatically supplied scaling config (tests/embedders)
// with the same defaults as the env path.
function normalizeScalingConfig(raw = {}) {
  if (!raw || typeof raw !== 'object') raw = {};
  const mode = raw.mode || (raw.redisUrl || raw.store ? 'scaled' : 'single');
  if (!['single', 'scaled'].includes(mode)) throw new Error('scaling.mode must be single or scaled.');
  if (mode === 'scaled' && !raw.redisUrl && !raw.store) {
    throw new Error('scaling.mode=scaled requires redisUrl or an injected store.');
  }
  let sessionEncryptionKey = raw.sessionEncryptionKey || null;
  if (typeof sessionEncryptionKey === 'string') {
    sessionEncryptionKey = Buffer.from(sessionEncryptionKey, 'base64');
  }
  if (sessionEncryptionKey && (!Buffer.isBuffer(sessionEncryptionKey) || sessionEncryptionKey.length !== 32)) {
    throw new Error('scaling.sessionEncryptionKey must be 32 bytes.');
  }
  const num = (value, fallback, min, max) => {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? Math.min(max, Math.max(min, parsed)) : fallback;
  };
  return {
    mode,
    redisUrl: raw.redisUrl || '',
    redisPrefix: raw.redisPrefix || 'mcp-bridge',
    redisRequired: Boolean(raw.redisRequired),
    redisConnectTimeoutMs: num(raw.redisConnectTimeoutMs, 3000, 100, 30000),
    redisCommandTimeoutMs: num(raw.redisCommandTimeoutMs, 1000, 50, 30000),
    sessionEncryptionKey,
    store: raw.store || null,
    metricsEnabled: raw.metricsEnabled !== false,
    metricsToken: raw.metricsToken || '',
    logRequests: Boolean(raw.logRequests),
    traceEndpoint: raw.traceEndpoint || '',
    traceHeaders: raw.traceHeaders || {},
    traceSampleRatio: num(raw.traceSampleRatio, 1, 0, 1),
    traceOnSpan: raw.traceOnSpan || null,
    breakerFailureThreshold: num(raw.breakerFailureThreshold, 5, 1, 1000),
    breakerResetMs: num(raw.breakerResetMs, 30000, 100, 3600000),
    bulkheadQueueMax: num(raw.bulkheadQueueMax, 0, 0, 10000),
    bulkheadQueueTimeoutMs: num(raw.bulkheadQueueTimeoutMs, 5000, 10, 300000),
    drainTimeoutMs: num(raw.drainTimeoutMs, 15000, 100, 300000),
    drainPropagationMs: num(raw.drainPropagationMs, 500, 0, 60000),
    sseIdleTimeoutMs: num(raw.sseIdleTimeoutMs, 30000, 100, 3600000),
    maxSseEventBytes: num(raw.maxSseEventBytes, 1024 * 1024, 1024, 50 * 1024 * 1024),
    replicaId: raw.replicaId || '',
  };
}
module.exports = { scalingConfigFromEnv, normalizeScalingConfig };
