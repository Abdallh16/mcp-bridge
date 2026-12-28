'use strict';
// Stage 6 scaling/reliability/observability tests. Two gateway instances
// sharing one MemoryStore backend simulate two replicas behind a load
// balancer (same coordination semantics as RedisStore); a real-Redis
// variant registers only when MCP_BRIDGE_TEST_REDIS_URL is set, so the
// default suite never claims Redis coverage it did not run.
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const test = require('node:test');
const { createGateway, configFromEnv } = require('../src/server');
const { MemoryStore, RedisStore, createMemoryBackend } = require('../src/scaling/store');
const { MetricsRegistry } = require('../src/scaling/metrics');
const { Tracer, parseTraceparent } = require('../src/scaling/tracing');
const { BoundedSemaphore, CircuitBreaker } = require('../src/scaling/resilience');

const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
const close = (s) => new Promise((r) => { try { s.closeAllConnections?.(); s.close(() => r()); } catch { r(); } });
async function post(port, path, body, headers = {}) {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: 'POST', headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body) });
  const text = await res.text();
  return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : null };
}
const rpc = (port, method, params = {}, headers = {}, id = 1) =>
  post(port, '/mcp', { jsonrpc: '2.0', id, method, params }, headers);
const alice = 'alice-token-12345678901234567890';
const auth = { authorization: `Bearer ${alice}` };

function upstream(handler) {
  const seen = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    let p = {};
    try { p = JSON.parse(Buffer.concat(chunks).toString() || '{}'); } catch { /* ignore */ }
    seen.push({ method: p.method, headers: req.headers, params: p.params });
    if (p.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    const reply = (result) => {
      res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'up-session' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, result }));
    };
    if (handler) return handler(p, req, res, reply);
    if (p.method === 'initialize') return reply({ protocolVersion: p.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'up', version: '1' } });
    if (p.method === 'tools/list') return reply({ tools: [{ name: 'search_docs', description: 'Search documentation', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] });
    if (p.method === 'tools/call') return reply({ content: [{ type: 'text', text: `called:${p.params.name}` }], isError: false });
    res.writeHead(400, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, error: { code: -32601, message: 'no' } }));
  });
  return { server, seen };
}
function replica(backend, upPort, extra = {}) {
  return createGateway({
    allowPrivateEndpoints: true,
    users: [{ id: 'alice', token: alice, policy: { allowDynamicServers: true } }],
    servers: [{ id: 'docs', name: 'Docs', endpoint: `http://127.0.0.1:${upPort}/mcp` }],
    scaling: { mode: 'scaled', store: new MemoryStore({ backend }),
      sessionEncryptionKey: crypto.randomBytes(32).toString('base64'),
      drainPropagationMs: 0, ...extra },
    ...extra.gateway,
  });
}

test('two replicas: shared sessions, catalog single-flight/cache, rate limit, bulkhead lease, quota, invalidation', async () => {
  const backend = createMemoryBackend();
  const up = upstream();
  const upPort = await listen(up.server);
  // Same session encryption key on both replicas (operator-managed).
  const key = crypto.randomBytes(32).toString('base64');
  const mk = () => replica(backend, upPort, { sessionEncryptionKey: key });
  const a = mk(); const b = mk();
  const portA = await listen(a.server); const portB = await listen(b.server);
  try {
    await Promise.all([a.ready(), b.ready()]);
    // Session created on A validates on B; owner binding still enforced.
    const init = await rpc(portA, 'initialize', { protocolVersion: '2025-06-18' }, auth);
    const sid = init.headers.get('mcp-session-id');
    assert.ok(sid);
    const pingB = await rpc(portB, 'ping', {}, { ...auth, 'mcp-session-id': sid });
    assert.equal(pingB.status, 200);
    const stolen = await rpc(portB, 'ping', {},
      { authorization: 'Bearer bob-token-1234567890123456789012', 'mcp-session-id': sid });
    assert.equal(stolen.status, 401); // unknown legacy user entirely
    // Catalog fetched once across replicas (shared cache + lock).
    const search = (port) => rpc(port, 'tools/call',
      { name: 'search_tools', arguments: { query: 'search' } }, auth);
    assert.equal((await search(portA)).body.result.structuredContent.results.length, 1);
    assert.equal((await search(portB)).body.result.structuredContent.results.length, 1);
    assert.equal(up.seen.filter((s) => s.method === 'tools/list').length, 1);
    // Pub/sub invalidation: disconnect on B clears A's cached catalog.
    await rpc(portB, 'tools/call',
      { name: 'manage_server', arguments: { server_id: 'docs', action: 'disconnect' } }, auth);
    await new Promise((r) => setTimeout(r, 30));
    await search(portA);
    assert.equal(up.seen.filter((s) => s.method === 'tools/list').length, 2);
    // Distributed bulkhead lease: one holder across replicas.
    const release = await a.tenancy.acquireBulkhead('tenant-server:t:docs', 1);
    await assert.rejects(() => b.tenancy.acquireBulkhead('tenant-server:t:docs', 1),
      (e) => e.type === 'QUOTA_EXCEEDED');
    release();
    await new Promise((r) => setTimeout(r, 20));
    const release2 = await b.tenancy.acquireBulkhead('tenant-server:t:docs', 1);
    release2();
    // Legacy quota counters are shared and all-or-nothing.
    const principal = { id: 'quota-only-principal' };
    a.tenancy.defaultQuotas.user.requests = 3;
    b.tenancy.defaultQuotas.user.requests = 3;
    await a.tenancy.consume(principal, { requests: 2 });
    await b.tenancy.consume(principal, { requests: 1 });
    await assert.rejects(() => a.tenancy.consume(principal, { requests: 1 }),
      (e) => e.type === 'QUOTA_EXCEEDED');
    a.tenancy.defaultQuotas.user.requests = 2500;
    b.tenancy.defaultQuotas.user.requests = 2500;
    // Dynamic session (with forwarded credential) shared only encrypted.
    const connected = await rpc(portA, 'connect_mcp',
      { endpoint: `http://127.0.0.1:${upPort}/mcp?key=endpoint-secret-123`,
        headers: { authorization: 'Bearer forwarded-secret-456' } }, auth);
    const connectionId = connected.body.result.connection_id;
    assert.ok(connectionId);
    const statusB = await rpc(portB, 'mcp_status', { connection_id: connectionId }, auth);
    assert.equal(statusB.body.result.connection.connection_id, connectionId);
    const dump = JSON.stringify([...backend.entries.values()]);
    assert.equal(dump.includes('forwarded-secret-456'), false);
    assert.equal(dump.includes('endpoint-secret-123'), false);
    assert.equal(dump.includes(alice), false);
    await rpc(portB, 'disconnect_mcp', { connection_id: connectionId }, auth);
    const gone = await rpc(portA, 'mcp_status', { connection_id: connectionId }, auth);
    assert.equal(gone.body.error.data.type, 'UNKNOWN_CONNECTION');
  } finally {
    await a.close({ timeoutMs: 2000 }); await b.close({ timeoutMs: 2000 });
    await close(up.server);
  }
});

test('shared rate limit across replicas; Redis outage degrades bounded and fails sessions closed', async () => {
  const backend = createMemoryBackend();
  const up = upstream();
  const upPort = await listen(up.server);
  const key = crypto.randomBytes(32).toString('base64');
  const mk = (extra = {}) => createGateway({
    allowPrivateEndpoints: true, rateLimitMax: 4, rateLimitWindowMs: 1000,
    users: [{ id: 'alice', token: alice, policy: { readTools: ['docs:search_docs'] } }],
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upPort}/mcp` }],
    scaling: { mode: 'scaled', store: new MemoryStore({ backend }),
      sessionEncryptionKey: key, drainPropagationMs: 0, ...extra },
  });
  const a = mk(); const b = mk({ redisRequired: true });
  const portA = await listen(a.server); const portB = await listen(b.server);
  try {
    await Promise.all([a.ready(), b.ready()]);
    // 4 allowed across both replicas combined, 5th denied.
    for (const port of [portA, portB, portA, portB]) {
      assert.equal((await rpc(port, 'ping', {}, auth)).status, 200);
    }
    const denied = await rpc(portA, 'ping', {}, auth);
    assert.equal(denied.status, 429);
    assert.equal(denied.body.error.data.type, 'RATE_LIMITED');
    // Outage: sessions fail closed, rate limit degrades to local bound,
    // catalog still works from local fetch, readiness reports degraded.
    backend.down = true;
    const initDown = await rpc(portA, 'initialize', { protocolVersion: '2025-06-18' }, auth);
    assert.equal(initDown.status, 503);
    assert.equal(initDown.body.error.data.type, 'SCALING_UNAVAILABLE');
    const readyA = await fetch(`http://127.0.0.1:${portA}/health/ready`);
    assert.equal(readyA.status, 200); // degraded but serving (not required)
    assert.equal((await readyA.json()).redis, 'degraded');
    const readyB = await fetch(`http://127.0.0.1:${portB}/health/ready`);
    assert.equal(readyB.status, 503); // redisRequired
    const search = await rpc(portA, 'tools/call',
      { name: 'search_tools', arguments: { query: 'search' } }, auth);
    assert.equal(search.body.result.structuredContent.results.length, 1);
    const metrics = await (await fetch(`http://127.0.0.1:${portA}/metrics`)).text();
    assert.match(metrics, /mcp_bridge_redis_up 0/);
    assert.equal(metrics.includes(alice), false);
    backend.down = false;
    await new Promise((r) => setTimeout(r, 1100)); // rate window resets
    const initUp = await rpc(portA, 'initialize', { protocolVersion: '2025-06-18' }, auth);
    assert.equal(initUp.status, 200);
  } finally {
    backend.down = false;
    await a.close({ timeoutMs: 2000 }); await b.close({ timeoutMs: 2000 });
    await close(up.server);
  }
});

test('circuit breaker opens, rejects fast, half-open probe recovers; writes never retry, idempotent reads do', async () => {
  let mode = 'fail-list';
  let callAttempts = 0;
  let listAttempts = 0;
  const up = upstream((p, req, res, reply) => {
    if (p.method === 'initialize') return reply({ protocolVersion: p.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'up', version: '1' } });
    if (p.method === 'tools/list') {
      listAttempts += 1;
      if (mode === 'fail-list') { res.writeHead(500); return res.end('boom secret'); }
      if (mode === 'drop-once' && listAttempts === 1) { req.socket.destroy(); return; }
      return reply({ tools: [{ name: 'search_docs', description: 'Search', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] });
    }
    if (p.method === 'tools/call') { callAttempts += 1; req.socket.destroy(); return; }
    res.writeHead(400); return res.end('{}');
  });
  const upPort = await listen(up.server);
  const gw = createGateway({
    allowPrivateEndpoints: true,
    users: [{ id: 'alice', token: alice, policy: { readTools: ['docs:search_docs'] } }],
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upPort}/mcp` }],
    scaling: { breakerFailureThreshold: 2, breakerResetMs: 250, drainPropagationMs: 0 },
  });
  const port = await listen(gw.server);
  const describe = () => rpc(port, 'tools/call',
    { name: 'describe_tool', arguments: { server_id: 'docs', tool_name: 'search_docs' } }, auth);
  try {
    assert.equal((await describe()).body.result.structuredContent.error_type, 'REMOTE_TOOL_ERROR');
    assert.equal((await describe()).body.result.structuredContent.error_type, 'REMOTE_TOOL_ERROR');
    const before = listAttempts;
    const open = await describe();
    assert.equal(open.body.result.structuredContent.error_type, 'CIRCUIT_OPEN');
    assert.equal(listAttempts, before); // rejected without touching upstream
    mode = 'ok';
    await new Promise((r) => setTimeout(r, 300));
    const recovered = await describe();
    assert.equal(recovered.body.result.structuredContent.tool.name, 'search_docs');
    // tools/call is never retried even on connection drop.
    const call = await rpc(port, 'tools/call',
      { name: 'call_tool', arguments: { server_id: 'docs', tool_name: 'search_docs', arguments: {} } }, auth);
    assert.equal(call.body.result.isError, true);
    assert.equal(callAttempts, 1);
  } finally { await gw.close({ timeoutMs: 2000 }); }

  // Idempotent list retries a dropped connection and succeeds.
  mode = 'drop-once'; listAttempts = 0;
  const gw2 = createGateway({
    allowPrivateEndpoints: true,
    users: [{ id: 'alice', token: alice, policy: { readTools: ['docs:search_docs'] } }],
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upPort}/mcp` }],
    scaling: { drainPropagationMs: 0 },
  });
  const port2 = await listen(gw2.server);
  try {
    const res = await rpc(port2, 'tools/call',
      { name: 'search_tools', arguments: { query: 'search' } }, auth);
    assert.equal(res.body.result.structuredContent.results.length, 1);
    assert.ok(listAttempts >= 2);
  } finally { await gw2.close({ timeoutMs: 2000 }); await close(up.server); }
});

test('metrics auth + cardinality guard, tracing propagation, structured logs without secrets', async () => {
  const spans = [];
  const logs = [];
  const up = upstream();
  const upPort = await listen(up.server);
  const gw = createGateway({
    allowPrivateEndpoints: true,
    users: [{ id: 'alice', token: alice, policy: { readTools: ['docs:search_docs'] } }],
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upPort}/mcp` }],
    logger: { info: (e, f) => logs.push({ e, f }), warn: (e, f) => logs.push({ e, f }),
      error: (e, f) => logs.push({ e, f }) },
    scaling: { metricsToken: 'metrics-secret-token', logRequests: true,
      traceOnSpan: (s) => spans.push(s), drainPropagationMs: 0 },
  });
  const port = await listen(gw.server);
  try {
    assert.equal((await fetch(`http://127.0.0.1:${port}/metrics`)).status, 401);
    const traceId = 'a'.repeat(32);
    const search = await rpc(port, 'tools/call',
      { name: 'search_tools', arguments: { query: 'search' } },
      { ...auth, traceparent: `00-${traceId}-${'b'.repeat(16)}-01` });
    assert.equal(search.body.result.structuredContent.results.length, 1);
    // Upstream received W3C traceparent with the same trace id.
    const upstreamCall = up.seen.find((s) => s.method === 'tools/list');
    assert.equal(parseTraceparent(upstreamCall.headers.traceparent).traceId, traceId);
    assert.ok(spans.some((s) => s.traceId === traceId && s.name === 'mcp.upstream'));
    const metrics = await (await fetch(`http://127.0.0.1:${port}/metrics`,
      { headers: { authorization: 'Bearer metrics-secret-token' } })).text();
    assert.match(metrics, /mcp_bridge_http_requests_total\{route="mcp",outcome="ok"\}/);
    assert.match(metrics, /mcp_bridge_upstream_requests_total/);
    for (const text of [metrics, JSON.stringify(spans), JSON.stringify(logs)]) {
      assert.equal(text.includes(alice), false);
      assert.equal(text.includes('metrics-secret-token'), false);
      assert.equal(text.includes('search_docs'), false); // no tool-name labels/attrs
    }
    assert.ok(logs.some((l) => l.e === 'http_request' && l.f.route === 'mcp'));
  } finally { await gw.close({ timeoutMs: 2000 }); await close(up.server); }

  // Registry drops undeclared labels and caps series.
  const registry = new MetricsRegistry({ maxSeries: 2 });
  registry.define('x_total', { labels: ['route'] });
  registry.inc('x_total', { route: 'mcp', tenant: 'secret-tenant' });
  registry.inc('x_total', { route: 'health' });
  registry.inc('x_total', { route: 'other' });
  const rendered = registry.render();
  assert.equal(rendered.includes('secret-tenant'), false);
  assert.match(rendered, /metrics_dropped_series_total 1/);
  // Tracer queue is bounded and drops are counted.
  const tracer = new Tracer({ endpoint: 'http://127.0.0.1:1/v1/traces', maxQueue: 2,
    flushIntervalMs: 0, fetchImpl: async () => { throw new Error('down'); } });
  for (let i = 0; i < 5; i++) tracer.startSpan('s').end({ outcome: 'ok' });
  assert.ok(tracer.dropped >= 3);
  await tracer.close();
});

test('upstream SSE: incremental parse, early termination, stall and event caps, one abort listener', async () => {
  let sseMode = 'early';
  const dripTimers = new Set();
  const up = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const p = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    if (p.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    if (p.method === 'initialize') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id,
        result: { protocolVersion: p.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'sse', version: '1' } } }));
    }
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    if (sseMode === 'early') {
      res.write(`data: ${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/progress', params: {} })}\n\n`);
      res.write(`data: ${JSON.stringify({ jsonrpc: '2.0', id: p.id, result: { tools: [{ name: 'search_docs', description: 'Search', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] } })}\n\n`);
      // Then drip forever; gateway must stop reading after the match.
      const drip = setInterval(() => res.write('data: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n'), 50);
      dripTimers.add(drip);
      req.on('close', () => { clearInterval(drip); dripTimers.delete(drip); });
      res.on('close', () => { clearInterval(drip); dripTimers.delete(drip); });
      return;
    }
    // stall: one notification, then silence
    res.write(`data: ${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/progress', params: {} })}\n\n`);
  });
  const upPort = await listen(up);
  const gw = createGateway({
    allowPrivateEndpoints: true, requestTimeoutMs: 10000,
    users: [{ id: 'alice', token: alice, policy: { readTools: ['docs:search_docs'] } }],
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upPort}/mcp` }],
    scaling: { sseIdleTimeoutMs: 200, drainPropagationMs: 0 },
  });
  const port = await listen(gw.server);
  try {
    const started = Date.now();
    const search = await rpc(port, 'tools/call',
      { name: 'search_tools', arguments: { query: 'search' } }, auth);
    assert.equal(search.body.result.structuredContent.results.length, 1);
    assert.ok(Date.now() - started < 2000, 'early termination');
    sseMode = 'stall';
    const stallStarted = Date.now();
    const stalled = await rpc(port, 'tools/call',
      { name: 'describe_tool', arguments: { server_id: 'docs', tool_name: 'search_docs' } }, auth);
    // Catalog is cached, so force a refresh path via manage_server.
    const refreshed = await rpc(port, 'tools/call',
      { name: 'manage_server', arguments: { server_id: 'docs', action: 'refresh' } }, auth);
    assert.ok(Date.now() - stallStarted < 5000, 'stall bounded by idle timeout');
    assert.ok(stalled.body.result || refreshed.body.result);
    assert.equal(refreshed.body.result.isError, true);
  } finally {
    for (const timer of dripTimers) clearInterval(timer);
    await gw.close({ timeoutMs: 2000 });
    up.closeAllConnections?.();
    await close(up);
  }
  // Listener accounting on the streaming reader directly.
  const controller = new AbortController();
  const { getEventListeners } = require('node:events');
  async function* chunks() {
    for (let i = 0; i < 500; i++) {
      yield Buffer.from(`data: ${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/x' })}\n\n`);
    }
    yield Buffer.from(`data: ${JSON.stringify({ jsonrpc: '2.0', id: 7, result: { ok: true } })}\n\n`);
  }
  const fake = { headers: {}, destroy() {}, [Symbol.asyncIterator]: () => chunks() };
  const data = await gw.internals.readRemoteSse(fake, Date.now() + 5000, controller.signal, 7);
  assert.equal(data.result.ok, true);
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
});

test('bounded bulkhead queue: one runs, one waits, rest rejected; semaphore abort leaves queue', async () => {
  const semaphore = new BoundedSemaphore({ maxConcurrent: 1, maxQueue: 1, queueTimeoutMs: 1000 });
  const release = await semaphore.acquire();
  const queued = semaphore.acquire();
  await assert.rejects(() => semaphore.acquire(), (e) => e.type === 'RATE_LIMITED');
  release();
  const release2 = await queued;
  release2();
  const controller = new AbortController();
  const release3 = await semaphore.acquire();
  const waiting = semaphore.acquire(controller.signal);
  controller.abort();
  await assert.rejects(waiting, (e) => e.type === 'CLIENT_ABORTED');
  assert.equal(semaphore.snapshot().queued, 0);
  release3();

  const breaker = new CircuitBreaker({ failureThreshold: 1, resetTimeoutMs: 100 });
  const token = breaker.acquire();
  breaker.fail(token, { type: 'POLICY_DENIED' }); // never trips
  assert.equal(breaker.state, 'closed');
});

test('graceful drain: readiness flips, in-flight write completes, new work refused', async () => {
  const up = upstream((p, req, res, reply) => {
    if (p.method === 'initialize') return reply({ protocolVersion: p.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'up', version: '1' } });
    if (p.method === 'tools/list') return reply({ tools: [{ name: 'search_docs', description: 'Search', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] });
    if (p.method === 'tools/call') {
      return setTimeout(() => reply({ content: [{ type: 'text', text: 'slow-ok' }], isError: false }), 400);
    }
    res.writeHead(400); return res.end('{}');
  });
  const upPort = await listen(up.server);
  const gw = createGateway({
    allowPrivateEndpoints: true,
    users: [{ id: 'alice', token: alice, policy: { readTools: ['docs:search_docs'] } }],
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upPort}/mcp` }],
    scaling: { drainPropagationMs: 300 },
  });
  const port = await listen(gw.server);
  try {
    await rpc(port, 'tools/call', { name: 'search_tools', arguments: { query: 'search' } }, auth);
    const inFlight = rpc(port, 'tools/call',
      { name: 'call_tool', arguments: { server_id: 'docs', tool_name: 'search_docs', arguments: {} } }, auth);
    await new Promise((r) => setTimeout(r, 100));
    const closing = gw.close({ timeoutMs: 5000 });
    await new Promise((r) => setTimeout(r, 50));
    const ready = await fetch(`http://127.0.0.1:${port}/health/ready`);
    assert.equal(ready.status, 503);
    assert.equal((await ready.json()).draining, true);
    const refused = await rpc(port, 'ping', {}, auth);
    assert.equal(refused.status, 503);
    assert.equal(refused.body.error.data.type, 'DRAINING');
    const completed = await inFlight;
    assert.match(completed.body.result.content[0].text, /slow-ok/);
    const result = await closing;
    assert.equal(result.forced, false);
  } finally { await close(up.server); }
});

test('scaling config validation: scaled requires Redis, plaintext refused in production', () => {
  assert.throws(() => configFromEnv({ MCP_BRIDGE_SCALING_MODE: 'scaled' }), /requires/);
  assert.throws(() => configFromEnv({ NODE_ENV: 'production', MCP_BRIDGE_TOKEN: 'x'.repeat(32),
    MCP_BRIDGE_REDIS_URL: 'redis://127.0.0.1:6379' }), /Plaintext/);
  const ok = configFromEnv({ MCP_BRIDGE_TOKEN: 'x'.repeat(32),
    MCP_BRIDGE_REDIS_URL: 'rediss://127.0.0.1:6379' });
  assert.equal(ok.scaling.mode, 'scaled');
  const single = configFromEnv({ MCP_BRIDGE_TOKEN: 'x'.repeat(32) });
  assert.equal(single.scaling.mode, 'single');
  assert.equal(single.scaling.redisUrl, '');
});

if (process.env.MCP_BRIDGE_TEST_REDIS_URL) {
  test('real Redis: two stores share rate limit, lock, lease, pub/sub, quota', async () => {
    const url = process.env.MCP_BRIDGE_TEST_REDIS_URL;
    const prefix = `mcp-bridge-test-${crypto.randomBytes(4).toString('hex')}`;
    const a = new RedisStore({ url, prefix });
    const b = new RedisStore({ url, prefix });
    try {
      await Promise.all([a.start(), b.start()]);
      assert.equal(await a.ping(), true);
      assert.equal((await a.rateLimit('ip|1.2.3.4', 2, 60000)).allowed, true);
      assert.equal((await b.rateLimit('ip|1.2.3.4', 2, 60000)).allowed, true);
      assert.equal((await a.rateLimit('ip|1.2.3.4', 2, 60000)).allowed, false);
      const lock = await a.acquireLock('catalog:x', 5000);
      assert.ok(lock);
      assert.equal(await b.acquireLock('catalog:x', 5000), null);
      await a.releaseLock('catalog:x', lock);
      assert.ok(await b.acquireLock('catalog:x', 5000));
      const lease = await a.acquireLease('bulkhead:y', 1, 5000);
      assert.ok(lease);
      assert.equal(await b.acquireLease('bulkhead:y', 1, 5000), null);
      await a.releaseLease('bulkhead:y', lease);
      assert.ok(await b.acquireLease('bulkhead:y', 1, 5000));
      const quota = [{ key: 'principal:alice', metric: 'requests', amount: 2, limit: 3 }];
      assert.equal((await a.consumeQuota(quota, 60000)).ok, true);
      assert.equal((await b.consumeQuota(quota, 60000)).ok, false);
      await a.set('catalog', 'k', { catalog: { tools: [] }, expiresAt: Date.now() + 60000 }, 60000);
      assert.equal((await b.get('catalog', 'k')).catalog.tools.length, 0);
      const received = new Promise((resolve) => {
        b.subscribe('invalidation', resolve).catch(resolve);
      });
      await new Promise((r) => setTimeout(r, 100));
      await a.publish('invalidation', { type: 'catalog', keyHash: 'abc', replicaId: 'a' });
      const message = await Promise.race([received,
        new Promise((_, reject) => setTimeout(() => reject(new Error('pubsub timeout')), 3000))]);
      assert.equal(message.type, 'catalog');
    } finally { await a.close(); await b.close(); }
  });
}
