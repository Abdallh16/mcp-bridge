'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { getEventListeners } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createGateway } = require('../src/server');

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}
function close(server) {
  return new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(() => resolve());
  });
}
async function rpc(port, method, params = {}) {
  const response = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const text = await response.text();
  let body;
  try { body = JSON.parse(text); } catch { body = { raw: text }; }
  return { status: response.status, body, text };
}
async function withGateway(config, fn) {
  const gateway = createGateway({ allowPrivateEndpoints: true, policy: { writePolicy: 'allow' }, ...config });
  const port = await listen(gateway.server);
  try {
    return await fn(port, gateway);
  } finally {
    await close(gateway.server);
  }
}
function waitFor(predicate, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const tick = () => {
      if (predicate()) return resolve();
      if (Date.now() - started > timeoutMs) return reject(new Error('condition not met in time'));
      setTimeout(tick, 10);
    };
    tick();
  });
}
// Sends one gateway RPC and destroys the client socket once `ready`
// resolves, simulating a client that vanishes mid-request.
function rpcAndDisconnect(port, method, params, ready) {
  return new Promise((resolve) => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
    const req = http.request({
      host: '127.0.0.1', port, path: '/mcp', method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
    }, (res) => { res.resume(); });
    req.on('error', () => {});
    req.end(body);
    Promise.resolve(ready).then(() => {
      req.destroy();
      resolve();
    });
  });
}

test('readRemoteBody: thousands of SSE chunks add exactly one abort listener, removed afterwards', async () => {
  const gateway = createGateway({ maxResponseBytes: 10 * 1024 * 1024 });
  const { readRemoteBody } = gateway.internals;
  const controller = new AbortController();
  const warnings = [];
  const onWarning = (warning) => warnings.push(warning);
  process.on('warning', onWarning);

  const totalChunks = 3000;
  let produced = 0;
  let releasePause;
  const pauseGate = new Promise((resolve) => { releasePause = resolve; });
  let paused = false;
  const response = {
    headers: { 'content-type': 'text/event-stream' },
    destroy() {},
    [Symbol.asyncIterator]() {
      return {
        async next() {
          if (produced >= totalChunks) return { done: true, value: undefined };
          produced += 1;
          if (produced === 1500) {
            paused = true;
            await pauseGate;
          }
          return { done: false, value: Buffer.from(`data: {"n":${produced}}\n\n`) };
        },
        async return() { return { done: true, value: undefined }; },
      };
    },
  };

  try {
    assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
    const reading = readRemoteBody(response, Date.now() + 10_000, controller.signal);
    await waitFor(() => paused);
    // Mid-stream, after 1500 chunks: still exactly one listener. The old
    // per-chunk implementation would have ~1500 here and trip
    // MaxListenersExceededWarning long before finishing.
    assert.equal(getEventListeners(controller.signal, 'abort').length, 1);
    releasePause();
    const text = await reading;
    assert.ok(text.includes('"n":3000'));
    assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
    assert.deepEqual(
      warnings.filter((w) => w.name === 'MaxListenersExceededWarning'),
      []
    );
  } finally {
    process.removeListener('warning', onWarning);
    await close(gateway.server);
  }
});

test('readRemoteBody: abort, timeout and size limit all destroy upstream and remove the listener', async () => {
  const gateway = createGateway({ maxResponseBytes: 1024 });
  const { readRemoteBody } = gateway.internals;
  try {
    // Client abort mid-stream.
    {
      const controller = new AbortController();
      let destroyed = false;
      let returned = false;
      const response = {
        headers: {},
        destroy() { destroyed = true; },
        [Symbol.asyncIterator]() {
          let first = true;
          return {
            next() {
              if (first) {
                first = false;
                return Promise.resolve({ done: false, value: Buffer.from('data: {}\n\n') });
              }
              return new Promise(() => {}); // upstream stalls
            },
            async return() { returned = true; return { done: true, value: undefined }; },
          };
        },
      };
      const reading = readRemoteBody(response, Date.now() + 10_000, controller.signal);
      const rejection = assert.rejects(reading, (e) => e.type === 'CLIENT_ABORTED');
      await new Promise((resolve) => setTimeout(resolve, 30));
      assert.equal(getEventListeners(controller.signal, 'abort').length, 1);
      controller.abort();
      await rejection;
      assert.equal(destroyed, true);
      assert.equal(returned, true);
      assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
    }
    // Deadline while upstream stalls.
    {
      const controller = new AbortController();
      let destroyed = false;
      const response = {
        headers: {},
        destroy() { destroyed = true; },
        [Symbol.asyncIterator]() {
          return {
            next: () => new Promise(() => {}),
            async return() { return { done: true, value: undefined }; },
          };
        },
      };
      await assert.rejects(
        readRemoteBody(response, Date.now() + 60, controller.signal),
        (e) => e.type === 'TIMEOUT'
      );
      assert.equal(destroyed, true);
      assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
    }
    // Size limit across many chunks.
    {
      const controller = new AbortController();
      let destroyed = false;
      const response = {
        headers: {},
        destroy() { destroyed = true; },
        async *[Symbol.asyncIterator]() {
          for (let i = 0; i < 100; i += 1) yield Buffer.alloc(64, 120);
        },
      };
      await assert.rejects(
        readRemoteBody(response, Date.now() + 10_000, controller.signal),
        (e) => e.type === 'REMOTE_RESPONSE_TOO_LARGE'
      );
      assert.equal(destroyed, true);
      assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
    }
  } finally {
    await close(gateway.server);
  }
});

// A controllable upstream MCP-ish server for disconnect tests. It records
// when its socket is closed by the gateway.
function controllableUpstream(behavior) {
  const state = { seen: [], closed: [], started: {} };
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const payload = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    state.seen.push(payload.method);
    req.socket.on('close', () => state.closed.push(payload.method));
    if (payload.method === 'initialize') {
      res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 's1' });
      return res.end(JSON.stringify({
        jsonrpc: '2.0', id: payload.id,
        result: { protocolVersion: payload.params.protocolVersion, capabilities: {}, serverInfo: { name: 'ctl', version: '1' } },
      }));
    }
    if (payload.method === 'notifications/initialized') {
      if (behavior === 'hang-notification') {
        state.started.notification = true;
        return; // never answer; gateway must abandon + drop the session
      }
      res.writeHead(202);
      return res.end();
    }
    // tools/call
    state.started.call = true;
    if (behavior === 'slow-headers') {
      return; // headers never sent
    }
    if (behavior === 'stream-sse') {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      const timer = setInterval(() => res.write(': keep-alive\n\n'), 20);
      res.on('close', () => clearInterval(timer));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: payload.id, result: { content: [] } }));
  });
  return { server, state };
}

test('client disconnect during streaming SSE and slow headers closes the upstream socket', async () => {
  for (const behavior of ['stream-sse', 'slow-headers']) {
    const upstream = controllableUpstream(behavior);
    const upstreamPort = await listen(upstream.server);
    try {
      await withGateway({ requestTimeoutMs: 10_000 }, async (port) => {
        const connected = await rpc(port, 'connect_mcp', {
          endpoint: `http://127.0.0.1:${upstreamPort}/mcp`,
        });
        assert.equal(connected.status, 200, connected.text);
        const connectionId = connected.body.result.connection_id;
        await rpcAndDisconnect(
          port, 'call_mcp_tool',
          { connection_id: connectionId, tool_name: 'echo', arguments: {} },
          waitFor(() => upstream.state.started.call)
        );
        await waitFor(() => upstream.state.closed.includes('tools/call'));
        // Gateway is still healthy and the session survives a call abort.
        const status = await rpc(port, 'mcp_status', { connection_id: connectionId });
        assert.equal(status.status, 200);
      });
    } finally {
      await close(upstream.server);
    }
  }
});

test('client disconnect during DNS lookup never reaches the transport or creates a session', async () => {
  let transportCalls = 0;
  let lookupStarted = false;
  await withGateway({
    allowPrivateEndpoints: false,
    requestTimeoutMs: 10_000,
    dnsLookup: () => {
      lookupStarted = true;
      return new Promise(() => {}); // resolver hangs
    },
    transportImpl: async () => { transportCalls += 1; throw new Error('must not be called'); },
  }, async (port, gateway) => {
    await rpcAndDisconnect(
      port, 'connect_mcp',
      { endpoint: 'https://hanging.example/mcp' },
      waitFor(() => lookupStarted)
    );
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(transportCalls, 0);
    assert.equal(gateway.sessions.size, 0);
    const status = await rpc(port, 'mcp_status');
    assert.equal(status.status, 200);
  });
});

test('client disconnect during notifications/initialized leaves no orphaned session', async () => {
  const upstream = controllableUpstream('hang-notification');
  const upstreamPort = await listen(upstream.server);
  try {
    await withGateway({ requestTimeoutMs: 10_000 }, async (port, gateway) => {
      await rpcAndDisconnect(
        port, 'connect_mcp',
        { endpoint: `http://127.0.0.1:${upstreamPort}/mcp` },
        waitFor(() => upstream.state.started.notification)
      );
      await waitFor(() => gateway.sessions.size === 0);
      assert.equal(gateway.sessions.size, 0);
    });
  } finally {
    await close(upstream.server);
  }
});

// Integration against an independently implemented, stateful MCP server
// over real TLS: it enforces session-id and protocol-version headers,
// answers tools/list and tools/call over SSE (with an interleaved
// notification event), and checks SNI/Host. It is a local test server,
// not a live third-party MCP service.
test('integration: stateful MCP server over TLS with SSE tool responses', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-bridge-it-'));
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath, '-days', '1',
    '-subj', '/CN=mcp.example.test',
    '-addext', 'subjectAltName=DNS:mcp.example.test',
  ], { stdio: 'ignore' });
  const cert = fs.readFileSync(certPath);

  const seen = { host: null, servername: null, methods: [], sessionIds: [], protocolVersions: [] };
  let issuedSession = null;
  const upstream = https.createServer(
    { key: fs.readFileSync(keyPath), cert },
    async (req, res) => {
      seen.host = req.headers.host;
      seen.sessionIds.push(req.headers['mcp-session-id'] || null);
      seen.protocolVersions.push(req.headers['mcp-protocol-version'] || null);
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const payload = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      seen.methods.push(payload.method);
      assert.equal(payload.jsonrpc, '2.0');

      if (payload.method === 'initialize') {
        issuedSession = 'it-session-42';
        res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': issuedSession });
        return res.end(JSON.stringify({
          jsonrpc: '2.0', id: payload.id,
          result: {
            protocolVersion: payload.params.protocolVersion,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: 'independent-it-mcp', version: '2.0.0' },
          },
        }));
      }
      // Everything after initialize must carry the issued session id.
      if (req.headers['mcp-session-id'] !== issuedSession) {
        res.writeHead(400, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          jsonrpc: '2.0', id: payload.id ?? null,
          error: { code: -32000, message: 'missing session' },
        }));
      }
      if (payload.method === 'notifications/initialized') {
        res.writeHead(202);
        return res.end();
      }
      let result;
      if (payload.method === 'tools/list') {
        result = {
          tools: [{
            name: 'add',
            description: 'Add two numbers',
            inputSchema: {
              type: 'object',
              properties: { a: { type: 'number' }, b: { type: 'number' } },
              required: ['a', 'b'],
            },
          }],
        };
      } else if (payload.method === 'tools/call' && payload.params.name === 'add') {
        const sum = payload.params.arguments.a + payload.params.arguments.b;
        result = { content: [{ type: 'text', text: String(sum) }], isError: false };
      } else {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          jsonrpc: '2.0', id: payload.id,
          error: { code: -32601, message: 'method not found' },
        }));
      }
      // SSE with an interleaved notification before the real response,
      // delivered in several small chunks.
      res.writeHead(200, { 'content-type': 'text/event-stream', 'mcp-session-id': issuedSession });
      res.write('event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":0.5}}\n\n');
      const message = JSON.stringify({ jsonrpc: '2.0', id: payload.id, result });
      const third = Math.ceil(message.length / 3);
      res.write(`event: message\ndata: ${message.slice(0, third)}`);
      res.write(message.slice(third, third * 2));
      res.end(`${message.slice(third * 2)}\n\n`);
    }
  );
  upstream.on('secureConnection', (socket) => { seen.servername = socket.servername; });
  const upstreamPort = await listen(upstream);
  try {
    await withGateway({
      tlsCa: cert,
      dnsLookup: async () => [{ address: '127.0.0.1', family: 4 }],
    }, async (port) => {
      const connected = await rpc(port, 'connect_mcp', {
        endpoint: `https://mcp.example.test:${upstreamPort}/mcp`,
      });
      assert.equal(connected.status, 200, connected.text);
      assert.equal(connected.body.result.server_info.name, 'independent-it-mcp');
      const connectionId = connected.body.result.connection_id;

      const discovered = await rpc(port, 'discover_mcp_tools', { connection_id: connectionId });
      assert.equal(discovered.status, 200, discovered.text);
      assert.equal(discovered.body.result.tools[0].name, 'add');

      const called = await rpc(port, 'call_mcp_tool', {
        connection_id: connectionId,
        tool_name: 'add',
        arguments: { a: 19, b: 23 },
      });
      assert.equal(called.status, 200, called.text);
      assert.equal(called.body.result.content[0].text, '42');

      const disconnected = await rpc(port, 'disconnect_mcp', { connection_id: connectionId });
      assert.equal(disconnected.body.result.disconnected, true);
    });
    assert.deepEqual(seen.methods, [
      'initialize', 'notifications/initialized', 'tools/list', 'tools/call',
    ]);
    assert.equal(seen.host, `mcp.example.test:${upstreamPort}`);
    assert.equal(seen.servername, 'mcp.example.test');
    // Session id and negotiated protocol version were presented after init.
    assert.ok(seen.sessionIds.slice(1).every((id) => id === 'it-session-42'));
    assert.ok(seen.protocolVersions.slice(1).every((v) => /^\d{4}-\d{2}-\d{2}$/.test(v || '')));
  } finally {
    await close(upstream);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
