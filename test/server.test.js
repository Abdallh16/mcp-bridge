'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const test = require('node:test');
const { configFromEnv, createGateway, validateEndpoint } = require('../src/server');

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

async function rpc(port, method, params = {}, options = {}) {
  const headers = { 'content-type': 'application/json', ...(options.headers || {}) };
  const response = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id: options.id ?? 1, method, params }),
  });
  return { status: response.status, body: await response.json() };
}

function createMockMcp({ sse = false, requireApiKey = false } = {}) {
  const seen = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const payload = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    seen.push({ payload, headers: req.headers });

    if (requireApiKey && req.headers['x-api-key'] !== 'remote-secret') {
      res.writeHead(401, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: 'unauthorized' }));
    }
    if (payload.method === 'notifications/initialized') {
      res.writeHead(202);
      return res.end();
    }

    let result;
    if (payload.method === 'initialize') {
      result = {
        protocolVersion: payload.params.protocolVersion,
        capabilities: { tools: {} },
        serverInfo: { name: 'mock-mcp', version: '1.0.0' },
      };
    } else if (payload.method === 'tools/list') {
      result = {
        tools: [{
          name: 'echo',
          description: 'Echo text',
          inputSchema: { type: 'object', properties: { text: { type: 'string' } } },
        }],
      };
    } else if (payload.method === 'tools/call') {
      result = {
        content: [{ type: 'text', text: payload.params.arguments.text }],
        isError: false,
      };
    } else {
      res.writeHead(400, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ jsonrpc: '2.0', id: payload.id, error: { code: -32601, message: 'nope' } }));
    }

    const message = { jsonrpc: '2.0', id: payload.id, result };
    if (sse) {
      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'mcp-session-id': 'remote-session-1',
      });
      res.end(`event: message\ndata: ${JSON.stringify(message)}\n\n`);
    } else {
      res.writeHead(200, {
        'content-type': 'application/json',
        'mcp-session-id': 'remote-session-1',
      });
      res.end(JSON.stringify(message));
    }
  });
  return { server, seen };
}

async function withGateway(config, fn) {
  const { server } = createGateway({ allowPrivateEndpoints: true, policy: { writePolicy: 'allow' }, ...config });
  const port = await listen(server);
  try {
    return await fn(port);
  } finally {
    await close(server);
  }
}

test('connect, discover, call, status, and disconnect over JSON responses', async () => {
  const mock = createMockMcp();
  const mockPort = await listen(mock.server);
  try {
    await withGateway({}, async (port) => {
      const connected = await rpc(port, 'connect_mcp', {
        endpoint: `http://127.0.0.1:${mockPort}/mcp`,
      });
      assert.equal(connected.status, 200);
      assert.equal(connected.body.result.server_info.name, 'mock-mcp');
      assert.ok(connected.body.result.connection_id.length >= 32);
      const connectionId = connected.body.result.connection_id;

      const discovered = await rpc(port, 'discover_mcp_tools', { connection_id: connectionId });
      assert.equal(discovered.body.result.tools[0].name, 'echo');

      const called = await rpc(port, 'call_mcp_tool', {
        connection_id: connectionId,
        tool_name: 'echo',
        arguments: { text: 'hello' },
      });
      assert.equal(called.body.result.content[0].text, 'hello');

      const status = await rpc(port, 'mcp_status');
      assert.equal(status.body.result.connections.length, 1);
      // Unauthenticated listing must not hand out usable connection IDs.
      assert.equal('connection_id' in status.body.result.connections[0], false);

      const one = await rpc(port, 'mcp_status', { connection_id: connectionId });
      assert.equal(one.body.result.connection.connection_id, connectionId);

      const disconnected = await rpc(port, 'disconnect_mcp', { connection_id: connectionId });
      assert.equal(disconnected.body.result.disconnected, true);

      const after = await rpc(port, 'mcp_status');
      assert.equal(after.body.result.connections.length, 0);
    });
  } finally {
    await close(mock.server);
  }
});

test('supports SSE responses and forwards only allowlisted remote headers', async () => {
  const mock = createMockMcp({ sse: true, requireApiKey: true });
  const mockPort = await listen(mock.server);
  try {
    await withGateway({}, async (port) => {
      const connected = await rpc(port, 'connect_mcp', {
        endpoint: `http://127.0.0.1:${mockPort}/mcp`,
        headers: { 'x-api-key': 'remote-secret' },
      });
      assert.equal(connected.status, 200);
      assert.equal(JSON.stringify(connected.body).includes('remote-secret'), false);

      const called = await rpc(port, 'call_mcp_tool', {
        connection_id: connected.body.result.connection_id,
        tool_name: 'echo',
        arguments: { text: 'via sse' },
      });
      assert.equal(called.body.result.content[0].text, 'via sse');
      assert.ok(mock.seen.every(({ headers }) => headers['x-api-key'] === 'remote-secret'));

      const rejected = await rpc(port, 'connect_mcp', {
        endpoint: `http://127.0.0.1:${mockPort}/mcp`,
        headers: { cookie: 'secret' },
      });
      assert.equal(rejected.status, 400);
      assert.equal(rejected.body.error.data.type, 'INVALID_ARGUMENTS');
    });
  } finally {
    await close(mock.server);
  }
});

test('requires the configured Bearer token for /mcp but keeps health public', async () => {
  await withGateway({ token: 'a-long-test-token-that-is-not-real' }, async (port) => {
    const health = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).auth_required, true);

    const denied = await rpc(port, 'mcp_status');
    assert.equal(denied.status, 401);
    assert.equal(denied.body.error.data.type, 'UNAUTHORIZED');

    const allowed = await rpc(port, 'mcp_status', {}, {
      headers: { authorization: 'Bearer a-long-test-token-that-is-not-real' },
    });
    assert.equal(allowed.status, 200);
  });
});

test('blocks SSRF destinations by default', async () => {
  const options = {
    allowPrivateEndpoints: false,
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
  };
  await assert.rejects(() => validateEndpoint('http://example.com/mcp', options), /Only HTTPS/);
  await assert.rejects(() => validateEndpoint('https://127.0.0.1/mcp', options), /Private or local/);
  await assert.rejects(() => validateEndpoint('https://[::1]/mcp', options), /Private or local/);
  await assert.rejects(() => validateEndpoint('https://localhost/mcp', options), /Private or local/);
  await assert.rejects(
    () => validateEndpoint('https://rebind.example/mcp', {
      allowPrivateEndpoints: false,
      dnsLookup: async () => [{ address: '10.0.0.5', family: 4 }],
    }),
    /Private or local/
  );
  await assert.rejects(() => validateEndpoint('https://user:pass@example.com/mcp', options), /Credentials/);
  assert.equal(await validateEndpoint('https://example.com/mcp', options), 'https://example.com/mcp');
});

test('rate limits repeated requests', async () => {
  await withGateway({ rateLimitMax: 2, rateLimitWindowMs: 60_000 }, async (port) => {
    assert.equal((await rpc(port, 'mcp_status')).status, 200);
    assert.equal((await rpc(port, 'mcp_status')).status, 200);
    const limited = await rpc(port, 'mcp_status');
    assert.equal(limited.status, 429);
    assert.equal(limited.body.error.data.type, 'RATE_LIMITED');
  });
});

test('production config refuses unauthenticated startup by default', () => {
  assert.throws(() => configFromEnv({ NODE_ENV: 'production' }), /MCP_BRIDGE_TOKEN is required/);
  assert.equal(
    configFromEnv({ NODE_ENV: 'production', MCP_BRIDGE_TOKEN: 'x'.repeat(32) }).production,
    true
  );
});
