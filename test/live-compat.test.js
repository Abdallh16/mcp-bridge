'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { execFileSync } = require('node:child_process');
const { createGateway } = require('../src/server');

const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
const close = (server) => new Promise((resolve) => server.close(resolve));
const token = 'live-compat-token-123456789012345';
async function callMeta(port, name, args = {}) {
  const response = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
  return (await response.json()).result;
}
function mcpHandler(seen) {
  return async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const payload = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    seen.push({ method: payload.method, headers: req.headers });
    if (payload.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    let result;
    if (payload.method === 'initialize') result = { protocolVersion: payload.params.protocolVersion, capabilities: { tools: {}, resources: {}, prompts: {} }, serverInfo: { name: 'compat', version: '1' } };
    else if (payload.method === 'tools/list') result = { tools: [{ name: 'read_docs', description: 'Read docs', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] };
    else if (payload.method === 'resources/list') result = { resources: [] };
    else if (payload.method === 'prompts/list') result = { prompts: [] };
    else if (payload.method === 'tools/call') result = { content: [{ type: 'text', text: 'ok' }], isError: false };
    else result = {};
    // Exercise the proxy HTTP parser's chunked SSE path as live servers do.
    res.writeHead(200, { 'content-type': 'text/event-stream', 'mcp-session-id': 'compat-session' });
    res.end(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: payload.id, result })}\n\n`);
  };
}

test('catalog respects maxConcurrent=1 and reconnect clears protocol state', async () => {
  const seen = [];
  const upstream = http.createServer(mcpHandler(seen));
  const upstreamPort = await listen(upstream);
  const gateway = createGateway({
    allowPrivateEndpoints: true,
    users: [{ id: 'owner', token }],
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upstreamPort}/mcp`, maxConcurrent: 1 }],
  });
  const port = await listen(gateway.server);
  try {
    const search = await callMeta(port, 'search_tools', { server_id: 'docs', query: 'read docs' });
    assert.equal(search.structuredContent.results[0].name, 'read_docs');
    const reconnect = await callMeta(port, 'manage_server', { server_id: 'docs', action: 'reconnect' });
    assert.equal(reconnect.isError, false);
    const initializes = seen.filter((entry) => entry.method === 'initialize');
    assert.equal(initializes.length, 2);
    assert.equal(initializes[1].headers['mcp-protocol-version'], undefined);
    assert.equal(initializes[1].headers['mcp-session-id'], undefined);
  } finally { await close(gateway.server); await close(upstream); }
});

test('idempotent upstream requests retry transient closes; tools/call does not', async () => {
  const counts = {};
  const gateway = createGateway({
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    users: [{ id: 'owner', token, policy: { readTools: ['docs:read_docs'] } }],
    servers: [{ id: 'docs', endpoint: 'https://example.com/mcp' }],
    transportImpl: async ({ body }) => {
      const payload = JSON.parse(body);
      counts[payload.method] = (counts[payload.method] || 0) + 1;
      if (payload.method === 'initialize' && counts[payload.method] < 3) throw new Error('closed early');
      if (payload.method === 'tools/call') throw new Error('closed early');
      if (payload.method === 'notifications/initialized') return { statusCode: 202, headers: {}, body: '' };
      let result = {};
      if (payload.method === 'initialize') result = { protocolVersion: payload.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'retry', version: '1' } };
      if (payload.method === 'tools/list') result = { tools: [{ name: 'read_docs', description: 'Read docs', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] };
      return { statusCode: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: payload.id, result }) };
    },
  });
  const port = await listen(gateway.server);
  try {
    const search = await callMeta(port, 'search_tools', { server_id: 'docs', query: 'read' });
    assert.equal(search.structuredContent.results[0].name, 'read_docs');
    assert.equal(counts.initialize, 3);
    const called = await callMeta(port, 'call_tool', { server_id: 'docs', tool_name: 'read_docs', arguments: {} });
    assert.equal(called.isError, true);
    assert.equal(called.structuredContent.error_type, 'CONNECT_FAILED');
    assert.equal(counts['tools/call'], 1);
  } finally { await close(gateway.server); }
});

test('explicit HTTPS CONNECT egress proxy preserves TLS identity and blocks local targets', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-bridge-proxy-'));
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyPath, '-out', certPath, '-days', '1', '-subj', '/CN=example.test', '-addext', 'subjectAltName=DNS:example.test'], { stdio: 'ignore' });
  const cert = fs.readFileSync(certPath);
  const seen = [];
  const upstream = https.createServer({ key: fs.readFileSync(keyPath), cert }, mcpHandler(seen));
  let servername = null;
  upstream.on('secureConnection', (socket) => { servername = socket.servername; });
  const upstreamPort = await listen(upstream);
  const connects = [];
  const proxy = http.createServer();
  proxy.on('connect', (req, clientSocket, head) => {
    connects.push({ authority: req.url, authorization: req.headers['proxy-authorization'] });
    const upstreamSocket = net.connect(upstreamPort, '127.0.0.1', () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstreamSocket.write(head);
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });
    upstreamSocket.on('error', () => clientSocket.destroy());
  });
  const proxyPort = await listen(proxy);
  const gateway = createGateway({
    tlsCa: cert,
    httpsProxy: `http://proxy-user:proxy-pass@127.0.0.1:${proxyPort}`,
    dnsLookup: async () => { throw new Error('local DNS must not be used in proxy mode'); },
    users: [{ id: 'owner', token, policy: { allowDynamicServers: true, readTools: ['read_docs'] } }],
    servers: [{ id: 'docs', endpoint: 'https://example.test/mcp' }],
  });
  const port = await listen(gateway.server);
  try {
    const search = await callMeta(port, 'search_tools', { server_id: 'docs', query: 'read docs' });
    assert.equal(search.structuredContent.results[0].name, 'read_docs');
    assert.ok(connects.length >= 2);
    assert.ok(connects.every((entry) => entry.authority === 'example.test:443'));
    assert.ok(connects.every((entry) => entry.authorization?.startsWith('Basic ')));
    assert.equal(servername, 'example.test');
    assert.ok(seen.every((entry) => entry.headers.host === 'example.test'));
    assert.ok(seen.every((entry) => !entry.headers['proxy-authorization']));
    const before = connects.length;
    const blocked = await callMeta(port, 'add_dynamic_server', { id: 'local', endpoint: 'https://127.0.0.1/mcp' });
    assert.equal(blocked.isError, true);
    assert.equal(blocked.structuredContent.error_type, 'INVALID_ENDPOINT');
    assert.equal(connects.length, before);
  } finally {
    await close(gateway.server); await close(proxy); await close(upstream);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
