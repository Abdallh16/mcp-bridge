'use strict';
// Stage 6 local load/soak harness. Repeatable, no external services:
//   npm run load-test
//   MCP_BRIDGE_LOAD_REDIS_URL=redis://127.0.0.1:6379 npm run load-test
// Without the env var, two gateway replicas share an in-process
// coordination backend that simulates Redis semantics (labeled as such
// in the output); with it, the replicas coordinate through real Redis.
// Prints one JSON object with measured numbers; exits non-zero if any
// correctness assertion fails. This is a local harness, not a capacity
// claim for any production deployment.
const http = require('node:http');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { createGateway } = require('../src/server');
const { MemoryStore, RedisStore, createMemoryBackend } = require('../src/scaling/store');

const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
const alice = 'load-token-1234567890123456789012';
const auth = { authorization: `Bearer ${alice}` };
async function rpc(port, method, params = {}, headers = {}) {
  const started = Date.now();
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST', headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const text = await res.text();
  let body = null;
  try { body = JSON.parse(text); } catch { /* counted as error below */ }
  return { status: res.status, body, headers: res.headers, ms: Date.now() - started };
}
const percentile = (values, q) => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * q))] || 0;
};

async function main() {
  const results = { coordination: process.env.MCP_BRIDGE_LOAD_REDIS_URL ? 'redis' : 'memory-simulated' };
  let listCalls = 0;
  let failMode = false;
  let callDelayMs = 0;
  const dripTimers = new Set();
  const upstream = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const p = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    if (p.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    const reply = (result) => {
      res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'up' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: p.id, result }));
    };
    if (p.method === 'initialize') {
      return reply({ protocolVersion: p.params.protocolVersion,
        capabilities: { tools: {} }, serverInfo: { name: 'load', version: '1' } });
    }
    if (p.method === 'tools/list') {
      listCalls += 1;
      if (failMode) { res.writeHead(500); return res.end('boom'); }
      return reply({ tools: [
        { name: 'search_docs', description: 'Search documentation', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
        { name: 'big_result', description: 'Big result', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
      ] });
    }
    if (p.method === 'tools/call') {
      if (p.params.name === 'big_result') {
        return reply({ content: [{ type: 'text', text: 'x'.repeat(512 * 1024) }], isError: false });
      }
      if (callDelayMs) await new Promise((r) => setTimeout(r, callDelayMs));
      return reply({ content: [{ type: 'text', text: 'ok' }], isError: false });
    }
    res.writeHead(400); return res.end('{}');
  });
  const upPort = await listen(upstream);
  const backend = createMemoryBackend();
  const key = crypto.randomBytes(32).toString('base64');
  const makeStore = () => process.env.MCP_BRIDGE_LOAD_REDIS_URL
    ? new RedisStore({ url: process.env.MCP_BRIDGE_LOAD_REDIS_URL,
        prefix: `mcp-bridge-load-${crypto.randomBytes(3).toString('hex')}` })
    : new MemoryStore({ backend });
  // Both replicas must share the Redis prefix to coordinate.
  const sharedPrefix = `mcp-bridge-load-${crypto.randomBytes(3).toString('hex')}`;
  const makeReplica = () => createGateway({
    allowPrivateEndpoints: true,
    rateLimitMax: 100000, maxConcurrentRequests: 500, maxConcurrentPerClient: 500, maxSseEvents: 5000,
    users: [{ id: 'alice', token: alice, policy: { readTools: ['docs:search_docs', 'docs:big_result'] } }],
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upPort}/mcp`, maxConcurrent: 200 }],
    quotas: { concurrency: { tenant: 500, user: 500, tenantServer: 200, globalServer: 400 } },
    scaling: { mode: 'scaled',
      store: process.env.MCP_BRIDGE_LOAD_REDIS_URL
        ? new RedisStore({ url: process.env.MCP_BRIDGE_LOAD_REDIS_URL, prefix: sharedPrefix })
        : makeStore(),
      sessionEncryptionKey: key, drainPropagationMs: 0,
      breakerFailureThreshold: 3, breakerResetMs: 1000 },
    logger: { info() {}, warn() {}, error() {} },
  });
  const a = makeReplica();
  const b = makeReplica();
  const portA = await listen(a.server);
  const portB = await listen(b.server);
  const search = (port) => rpc(port, 'tools/call',
    { name: 'search_tools', arguments: { query: 'search' } }, auth);
  try {
    await Promise.all([a.ready(), b.ready()]);
    // 1) Cold catalog single-flight across replicas.
    const cold = await Promise.all(Array.from({ length: 50 }, (_, i) =>
      search(i % 2 ? portA : portB)));
    assert.ok(cold.every((r) => r.body?.result?.structuredContent?.results?.length === 1));
    results.catalog_single_flight = { parallel_searches: 50, upstream_tools_list_calls: listCalls };
    assert.equal(listCalls, 1);

    // 2) Concurrency: cached searches across both replicas.
    const total = 300;
    const latencies = [];
    let errors = 0;
    const started = Date.now();
    let next = 0;
    await Promise.all(Array.from({ length: 50 }, async (_, worker) => {
      while (next < total) {
        next += 1;
        const r = await search(worker % 2 ? portA : portB);
        latencies.push(r.ms);
        if (r.status !== 200 || r.body?.result?.isError) errors += 1;
      }
    }));
    const elapsed = Date.now() - started;
    results.concurrency = { requests: total, workers: 50, errors,
      elapsed_ms: elapsed, rps: Math.round(total / (elapsed / 1000)),
      p50_ms: percentile(latencies, 0.5), p95_ms: percentile(latencies, 0.95) };
    assert.equal(errors, 0);

    // 3) Session created on A, used on B.
    const init = await rpc(portA, 'initialize', { protocolVersion: '2025-06-18' }, auth);
    const sid = init.headers.get('mcp-session-id');
    const pingB = await rpc(portB, 'ping', {}, { ...auth, 'mcp-session-id': sid });
    results.cross_replica_session = { status: pingB.status };
    assert.equal(pingB.status, 200);

    // 4) Slow consumer: pause reading a large result; gateway stays responsive.
    const bigPromise = fetch(`http://127.0.0.1:${portA}/mcp`, {
      method: 'POST', headers: { 'content-type': 'application/json', ...auth },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
        params: { name: 'call_tool', arguments: { server_id: 'docs', tool_name: 'big_result', arguments: {} } } }) });
    const bigRes = await bigPromise;
    const reader = bigRes.body.getReader();
    const first = await reader.read();
    await new Promise((r) => setTimeout(r, 300)); // slow consumer pause
    const pingDuring = await rpc(portB, 'ping', {}, auth);
    let bytes = first.value?.length || 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.length;
    }
    results.slow_consumer = { response_bytes: bytes, ping_during_pause_status: pingDuring.status,
      ping_during_pause_ms: pingDuring.ms };
    assert.equal(pingDuring.status, 200);
    assert.ok(bytes > 512 * 1024);

    // 5) Upstream failure storm: breaker caps upstream attempts.
    failMode = true;
    await rpc(portA, 'tools/call',
      { name: 'manage_server', arguments: { server_id: 'docs', action: 'disconnect' } }, auth);
    const listBefore = listCalls;
    // Sequential: parallel calls share one single-flight refresh, so the
    // breaker correctly counts one failure per refresh attempt.
    let circuitOpen = 0;
    let stormRequests = 0;
    for (let i = 0; i < 10 && circuitOpen === 0; i++) {
      stormRequests += 1;
      const r = await rpc(portA, 'tools/call',
        { name: 'describe_tool', arguments: { server_id: 'docs', tool_name: 'search_docs' } }, auth);
      if (r.body?.result?.structuredContent?.error_type === 'CIRCUIT_OPEN') circuitOpen += 1;
    }
    results.failure_storm = { requests: stormRequests,
      upstream_tools_list_attempts: listCalls - listBefore,
      circuit_open_rejections: circuitOpen };
    assert.ok(circuitOpen > 0);
    failMode = false;
    await new Promise((r) => setTimeout(r, 1100)); // breaker reset window

    // 6) Soak: 1000 pings, heap + listener accounting.
    const heapBefore = process.memoryUsage().heapUsed;
    for (let i = 0; i < 1000; i++) await rpc(i % 2 ? portA : portB, 'ping', {}, auth);
    const { getEventListeners } = require('node:events');
    const controller = new AbortController();
    async function* sseChunks() {
      for (let i = 0; i < 2000; i++) {
        yield Buffer.from('data: {"jsonrpc":"2.0","method":"notifications/x"}\n\n');
      }
      yield Buffer.from('data: {"jsonrpc":"2.0","id":9,"result":{"ok":true}}\n\n');
    }
    const fake = { headers: {}, destroy() {}, [Symbol.asyncIterator]: () => sseChunks() };
    await a.internals.readRemoteSse(fake, Date.now() + 10000, controller.signal, 9);
    results.soak = { pings: 1000,
      heap_delta_mb: Number(((process.memoryUsage().heapUsed - heapBefore) / 1048576).toFixed(2)),
      sse_chunks: 2001,
      abort_listeners_after_sse: getEventListeners(controller.signal, 'abort').length };
    assert.equal(results.soak.abort_listeners_after_sse, 0);

    // 7) Shutdown during an in-flight call: drain completes it.
    await search(portB); // rewarm catalog on B after storm
    callDelayMs = 400;
    const inFlight = rpc(portB, 'tools/call',
      { name: 'call_tool', arguments: { server_id: 'docs', tool_name: 'search_docs', arguments: {} } }, auth);
    await new Promise((r) => setTimeout(r, 100));
    const drainStarted = Date.now();
    const closing = b.close({ timeoutMs: 5000 });
    const completed = await inFlight;
    const drain = await closing;
    results.shutdown_during_call = { completed_status: completed.status,
      result_ok: !completed.body?.result?.isError,
      drain_ms: Date.now() - drainStarted, forced: drain.forced };
    assert.equal(completed.status, 200);
    assert.equal(results.shutdown_during_call.result_ok, true, JSON.stringify(completed.body));
    assert.equal(drain.forced, false);
    callDelayMs = 0;
  } finally {
    for (const timer of dripTimers) clearInterval(timer);
    await a.close({ timeoutMs: 3000 }).catch(() => {});
    await b.close({ timeoutMs: 3000 }).catch(() => {});
    upstream.closeAllConnections?.();
    await new Promise((r) => upstream.close(() => r()));
  }
  console.log(JSON.stringify(results, null, 2));
}

if (require.main === module) {
  main().catch((error) => { console.error(error); process.exit(1); });
}
module.exports = { main };
