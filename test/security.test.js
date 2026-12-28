'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createGateway, isBlockedIp, redactSecrets, validateEndpoint } = require('../src/server');

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}
function close(server) {
  return new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(() => resolve());
  });
}
async function rpc(port, method, params = {}, options = {}) {
  const response = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(options.headers || {}) },
    body: options.rawBody ?? JSON.stringify({ jsonrpc: '2.0', id: options.id ?? 1, method, params }),
  });
  const text = await response.text();
  let body;
  try { body = JSON.parse(text); } catch { body = { raw: text }; }
  return { status: response.status, body, text };
}
async function withGateway(config, fn) {
  const gateway = createGateway(config);
  const port = await listen(gateway.server);
  try {
    return await fn(port, gateway);
  } finally {
    await close(gateway.server);
  }
}

function mockTransportResponse(payload, { status = 200, headers = {}, delayMs = 0, rawText = null } = {}) {
  let result;
  if (payload.method === 'initialize') {
    result = {
      protocolVersion: payload.params.protocolVersion,
      capabilities: { tools: {} },
      serverInfo: { name: 'mock-mcp', version: '1.0.0' },
    };
  } else if (payload.method === 'tools/list') {
    result = { tools: [{ name: 'echo', inputSchema: { type: 'object' } }] };
  } else if (payload.method === 'tools/call') {
    result = { content: [{ type: 'text', text: payload.params.arguments.text }], isError: false };
  }
  const text = rawText ?? (payload.method === 'notifications/initialized'
    ? ''
    : JSON.stringify({ jsonrpc: '2.0', id: payload.id, result }));
  return {
    statusCode: payload.method === 'notifications/initialized' ? 202 : status,
    headers: { 'content-type': 'application/json', 'mcp-session-id': 'remote-session', ...headers },
    destroy() {},
    async *[Symbol.asyncIterator]() {
      if (delayMs) await new Promise((resolve) => setTimeout(resolve, delayMs));
      if (text) yield Buffer.from(text);
    },
  };
}

test('blocks every special IPv4 and IPv6 range, literal and via DNS', async () => {
  const blockedV4 = [
    '0.0.0.0', '0.1.2.3', '10.1.2.3', '100.64.0.1', '100.127.255.254',
    '127.0.0.1', '127.255.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.254',
    '192.0.0.1', '192.0.2.1', '192.88.99.1', '192.168.1.1', '198.18.0.1',
    '198.19.255.254', '198.51.100.1', '203.0.113.1', '224.0.0.1', '239.1.1.1',
    '240.0.0.1', '255.255.255.255',
  ];
  const blockedV6 = [
    '::', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:8.8.8.8',
    '64:ff9b::a9fe:a9fe', '64:ff9b::808:808', '64:ff9b:1::1', '100::1',
    '2001::1', '2001:2::1', '2001:db8::1', '2001:20::1', '2002:7f00:1::1',
    '3fff::1', '5f00::1', 'fc00::1', 'fd00::1', 'fe80::1', 'fe9f::1',
    'fea0::1', 'febf::1', 'fec0::1', 'ff02::1',
  ];
  for (const address of [...blockedV4, ...blockedV6]) {
    assert.equal(isBlockedIp(address), true, address);
  }
  for (const address of ['8.8.8.8', '1.1.1.1', '100.63.255.255', '100.128.0.1', '172.32.0.1', '192.0.1.1', '198.20.0.1', '223.255.255.255', '2606:4700:4700::1111', '2001:4860:4860::8888']) {
    assert.equal(isBlockedIp(address), false, address);
  }

  const options = {
    allowPrivateEndpoints: false,
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
  };
  const blockedUrls = [
    'https://2130706433/mcp', // decimal 127.0.0.1
    'https://0177.0.0.1/mcp', // octal
    'https://0x7f000001/mcp', // hex
    'https://127.1/mcp',
    'https://%31%32%37.0.0.1/mcp',
    'https://3232235521/mcp', // decimal 192.168.0.1
    'https://localhost./mcp',
    'https://foo.localhost./mcp',
    'https://[::ffff:7f00:1]/mcp',
    'https://[64:ff9b::a9fe:a9fe]/mcp',
    'https://[fe80::1]/mcp',
  ];
  for (const url of blockedUrls) {
    await assert.rejects(() => validateEndpoint(url, options), /Private or local/, url);
  }
  // Mixed public+private DNS answers are rejected as a whole.
  await assert.rejects(
    () => validateEndpoint('https://mixed.example/mcp', {
      allowPrivateEndpoints: false,
      dnsLookup: async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '169.254.169.254', family: 4 },
      ],
    }),
    /Private or local/
  );
  await assert.rejects(
    () => validateEndpoint('https://mixed6.example/mcp', {
      allowPrivateEndpoints: false,
      dnsLookup: async () => [
        { address: '2606:4700:4700::1111', family: 6 },
        { address: 'fd00::1', family: 6 },
      ],
    }),
    /Private or local/
  );
  assert.equal(await validateEndpoint('https://example.com./mcp', options), 'https://example.com/mcp');
});

test('DNS rebinding: socket is pinned to the validated address and later private answers are rejected', async () => {
  const answers = [
    [{ address: '93.184.216.34', family: 4 }],
    [{ address: '93.184.216.34', family: 4 }],
    [{ address: '127.0.0.1', family: 4 }],
  ];
  let lookupCalls = 0;
  const pinned = [];
  await withGateway({
    dnsLookup: async () => answers[Math.min(lookupCalls++, answers.length - 1)],
    transportImpl: async ({ resolved, address, body }) => {
      pinned.push({ hostname: resolved.hostname, address: address.address });
      return mockTransportResponse(JSON.parse(body));
    },
  }, async (port) => {
    const connected = await rpc(port, 'connect_mcp', { endpoint: 'https://rebind.example/mcp' });
    assert.equal(connected.status, 200);
    assert.deepEqual(pinned, [
      { hostname: 'rebind.example', address: '93.184.216.34' },
      { hostname: 'rebind.example', address: '93.184.216.34' },
    ]);
    const discovered = await rpc(port, 'discover_mcp_tools', {
      connection_id: connected.body.result.connection_id,
    });
    assert.equal(discovered.status, 400);
    assert.equal(discovered.body.error.data.type, 'INVALID_ENDPOINT');
    assert.equal(pinned.length, 2, 'private rebinding answer must never reach the transport');
  });
});

test('pinned TLS keeps SNI, Host and certificate identity on the original hostname', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-bridge-tls-'));
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath, '-days', '1',
    '-subj', '/CN=example.test',
    '-addext', 'subjectAltName=DNS:example.test',
  ], { stdio: 'ignore' });
  const cert = fs.readFileSync(certPath);
  const seen = { host: null, servername: null };
  const upstream = https.createServer(
    { key: fs.readFileSync(keyPath), cert },
    async (req, res) => {
      seen.host = req.headers.host;
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const payload = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      if (payload.method === 'notifications/initialized') {
        res.writeHead(202);
        return res.end();
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: payload.id,
        result: {
          protocolVersion: payload.params.protocolVersion,
          capabilities: {},
          serverInfo: { name: 'tls-mock', version: '1' },
        },
      }));
    }
  );
  upstream.on('secureConnection', (socket) => { seen.servername = socket.servername; });
  const upstreamPort = await listen(upstream);
  try {
    await withGateway({
      allowPrivateEndpoints: true,
      tlsCa: cert,
      dnsLookup: async () => [{ address: '127.0.0.1', family: 4 }],
    }, async (port) => {
      const connected = await rpc(port, 'connect_mcp', {
        endpoint: `https://example.test:${upstreamPort}/mcp`,
      });
      assert.equal(connected.status, 200, connected.text);
      assert.equal(seen.host, `example.test:${upstreamPort}`);
      assert.equal(seen.servername, 'example.test');
    });
  } finally {
    await close(upstream);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('upstream errors, endpoint secrets and reflected input never leak credentials', async () => {
  const secret = 'super-secret-api-key-value';
  let mode = 'http-error';
  await withGateway({
    token: 'gateway-token-that-is-long-enough',
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    transportImpl: async ({ body }) => {
      const payload = JSON.parse(body);
      if (mode === 'http-error') {
        return mockTransportResponse(payload, {
          status: 401,
          rawText: `bad key ${secret} Bearer ${secret}`,
        });
      }
      return mockTransportResponse(payload, {
        rawText: JSON.stringify({
          jsonrpc: '2.0',
          id: payload.id,
          error: { code: -32000, message: `leaked ${secret}`, data: { secret } },
        }),
      });
    },
  }, async (port) => {
    const auth = { authorization: 'Bearer gateway-token-that-is-long-enough' };
    const failed = await rpc(port, 'connect_mcp', {
      endpoint: `https://example.com/mcp?api_key=${secret}`,
      headers: { 'x-api-key': secret },
    }, { headers: auth });
    assert.equal(failed.status, 502);
    assert.equal(failed.text.includes(secret), false);
    assert.equal(failed.text.includes('gateway-token'), false);

    mode = 'rpc-error';
    const rpcFailed = await rpc(port, 'connect_mcp', {
      endpoint: 'https://example.com/mcp',
      headers: { authorization: `Bearer ${secret}` },
    }, { headers: auth });
    assert.equal(rpcFailed.status, 502);
    assert.equal(rpcFailed.text.includes(secret), false);

    const unknown = await rpc(port, `evil-${secret}`, {}, { headers: auth });
    assert.equal(unknown.text.includes(secret), false);
    const badHeader = await rpc(port, 'connect_mcp', {
      endpoint: 'https://example.com/mcp',
      headers: { [`x-${secret}`]: 'value' },
    }, { headers: auth });
    assert.equal(badHeader.text.includes(secret), false);
  });
  assert.equal(redactSecrets(`Bearer ${secret} api_key=${secret}`).includes(secret), false);
});

test('status listing hides connection IDs without gateway auth; guessing is rate-limited', async () => {
  await withGateway({
    allowPrivateEndpoints: true,
    failedLookupLimitMax: 3,
    dnsLookup: async () => [{ address: '127.0.0.1', family: 4 }],
    transportImpl: async ({ body }) => mockTransportResponse(JSON.parse(body)),
  }, async (port) => {
    const connected = await rpc(port, 'connect_mcp', { endpoint: 'https://example.com/mcp?token=hidden' });
    assert.equal(connected.status, 200);
    assert.equal(connected.body.result.endpoint_origin, 'https://example.com');
    assert.equal(JSON.stringify(connected.body).includes('hidden'), false);

    const listed = await rpc(port, 'mcp_status');
    assert.equal(listed.body.result.connections.length, 1);
    assert.equal('connection_id' in listed.body.result.connections[0], false);

    for (let i = 0; i < 3; i += 1) {
      const guessed = await rpc(port, 'disconnect_mcp', { connection_id: `guess-${i}` });
      assert.equal(guessed.status, 404);
    }
    const limited = await rpc(port, 'disconnect_mcp', { connection_id: 'guess-again' });
    assert.equal(limited.status, 429);
    assert.equal(limited.body.error.data.type, 'RATE_LIMITED');
  });
});

test('parallel connects cannot race past the session limit; expired sessions are rejected', async () => {
  let now = 1_000_000;
  await withGateway({
    maxSessions: 1,
    maxSessionsPerPrincipal: 1,
    sessionTtlMs: 1000,
    now: () => now,
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    transportImpl: async ({ body }) => mockTransportResponse(JSON.parse(body), { delayMs: 40 }),
  }, async (port) => {
    const [first, second] = await Promise.all([
      rpc(port, 'connect_mcp', { endpoint: 'https://example.com/mcp' }),
      rpc(port, 'connect_mcp', { endpoint: 'https://example.com/mcp' }),
    ]);
    assert.deepEqual([first.status, second.status].sort(), [200, 429]);
    const winner = first.status === 200 ? first : second;
    now += 2000;
    const expired = await rpc(port, 'mcp_status', {
      connection_id: winner.body.result.connection_id,
    });
    assert.equal(expired.status, 404);
  });
});

test('resource limits: oversized/deep/slow bodies, oversized and slow upstream, SSE flood, concurrency', async () => {
  // Oversized and deeply nested request bodies.
  await withGateway({ maxBodyBytes: 4096, maxJsonDepth: 4 }, async (port) => {
    const big = await rpc(port, 'mcp_status', { padding: 'x'.repeat(5000) });
    assert.equal(big.status, 413);
    let nested = {};
    let cursor = nested;
    for (let i = 0; i < 12; i += 1) { cursor.next = {}; cursor = cursor.next; }
    const deep = await rpc(port, 'mcp_status', nested);
    assert.equal(deep.status, 400);
  });

  // Slowloris-style partial body.
  await withGateway({ bodyTimeoutMs: 60 }, async (port) => {
    const status = await new Promise((resolve, reject) => {
      const req = http.request({
        host: '127.0.0.1', port, path: '/mcp', method: 'POST',
        headers: { 'content-type': 'application/json', 'content-length': 100 },
      }, (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      });
      req.on('error', () => resolve(0));
      req.write('{"jsonrpc":"2.0"');
      setTimeout(() => { try { req.destroy(); } catch {} }, 500);
      setTimeout(() => reject(new Error('slow body was not cut off')), 2000);
    });
    assert.ok(status === 408 || status === 0, `expected cutoff, got ${status}`);
  });

  // Oversized upstream response and SSE event flood.
  let mode = 'big';
  await withGateway({
    maxResponseBytes: 256,
    maxSseEvents: 3,
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    transportImpl: async ({ body }) => {
      const payload = JSON.parse(body);
      if (mode === 'big') return mockTransportResponse(payload, { rawText: 'x'.repeat(1000) });
      const events = Array.from({ length: 10 }, (_, i) =>
        `data: ${JSON.stringify({ jsonrpc: '2.0', id: i, result: {} })}\n\n`).join('');
      return mockTransportResponse(payload, {
        rawText: events,
        headers: { 'content-type': 'text/event-stream' },
      });
    },
  }, async (port) => {
    const big = await rpc(port, 'connect_mcp', { endpoint: 'https://example.com/mcp' });
    assert.equal(big.status, 502);
    assert.equal(big.body.error.data.type, 'REMOTE_RESPONSE_TOO_LARGE');
    mode = 'sse';
    const flood = await rpc(port, 'connect_mcp', { endpoint: 'https://example.com/mcp' });
    assert.equal(flood.status, 502);
  });

  // Slow upstream hits the overall deadline; concurrency cap rejects extras.
  await withGateway({
    requestTimeoutMs: 80,
    maxConcurrentRequests: 1,
    maxConcurrentPerClient: 1,
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    transportImpl: async ({ body }) => mockTransportResponse(JSON.parse(body), { delayMs: 300 }),
  }, async (port) => {
    const [first, second] = await Promise.all([
      rpc(port, 'connect_mcp', { endpoint: 'https://example.com/mcp' }),
      rpc(port, 'mcp_status'),
    ]);
    const statuses = [first.status, second.status].sort();
    assert.ok(statuses.includes(429), `expected a concurrency rejection, got ${statuses}`);
    assert.ok(statuses.includes(504), `expected an upstream timeout, got ${statuses}`);
  });
});

test('redirects are rejected and mismatched JSON-RPC ids are not accepted', async () => {
  let mode = 'redirect';
  await withGateway({
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    transportImpl: async ({ body }) => {
      const payload = JSON.parse(body);
      if (mode === 'redirect') {
        return mockTransportResponse(payload, {
          status: 302,
          headers: { location: 'https://127.0.0.1/admin' },
          rawText: '',
        });
      }
      return mockTransportResponse(payload, {
        rawText: JSON.stringify({ jsonrpc: '2.0', id: 'someone-else', result: { ok: true } }),
      });
    },
  }, async (port) => {
    const redirected = await rpc(port, 'connect_mcp', { endpoint: 'https://example.com/mcp' });
    assert.equal(redirected.status, 502);
    mode = 'mismatch';
    const mismatched = await rpc(port, 'connect_mcp', { endpoint: 'https://example.com/mcp' });
    assert.equal(mismatched.status, 502);
  });
});

test('rate bucket and session cleanup reclaim memory', async () => {
  let now = 5_000_000;
  await withGateway({
    rateLimitWindowMs: 1000,
    sessionTtlMs: 1000,
    now: () => now,
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    transportImpl: async ({ body }) => mockTransportResponse(JSON.parse(body)),
  }, async (port, gateway) => {
    await rpc(port, 'connect_mcp', { endpoint: 'https://example.com/mcp' });
    assert.equal(gateway.sessions.size, 1);
    assert.ok(gateway.rateBuckets.size > 0);
    now += 5000;
    gateway.cleanup();
    assert.equal(gateway.sessions.size, 0);
    assert.equal(gateway.rateBuckets.size, 0);
  });
});
