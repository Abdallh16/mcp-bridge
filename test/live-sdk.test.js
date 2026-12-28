'use strict';
// Stage 7 compatibility regression with the official MCP TypeScript SDK
// (@modelcontextprotocol/sdk, devDependency only — never shipped in the
// production image). The local test always runs: SDK client -> gateway ->
// mock upstream. The live test is gated behind MCP_BRIDGE_LIVE_COMPAT=1
// because it needs public network egress; it uses only public MCP servers
// that require no account or secret, through the gateway's normal egress
// policy. Claude Code / Cursor / ChatGPT themselves are NOT covered here
// (no local install/account); see docs/COMPATIBILITY.md.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createGateway } = require('../src/server');

const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
const close = (server) => new Promise((resolve) => server.close(resolve));
const TOKEN = 'sdk-compat-token-123456789012345678';

async function sdkClient(port) {
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  const { StreamableHTTPClientTransport } =
    await import('@modelcontextprotocol/sdk/client/streamableHttp.js');
  const client = new Client({ name: 'mcp-bridge-compat-test', version: '1.0.0' });
  const transport = new StreamableHTTPClientTransport(
    new URL(`http://127.0.0.1:${port}/mcp`),
    { requestInit: { headers: { authorization: `Bearer ${TOKEN}` } } });
  await client.connect(transport);
  return client;
}

test('official MCP SDK client: initialize, tools/list, search/describe/call', async () => {
  const upstream = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const payload = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    if (payload.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    let result = {};
    if (payload.method === 'initialize') {
      result = { protocolVersion: payload.params.protocolVersion,
        capabilities: { tools: {} }, serverInfo: { name: 'sdk-upstream', version: '1' } };
    } else if (payload.method === 'tools/list') {
      result = { tools: [{ name: 'search_docs', description: 'Search documentation',
        inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
        annotations: { readOnlyHint: true } }] };
    } else if (payload.method === 'tools/call') {
      result = { content: [{ type: 'text', text: `found:${payload.params.arguments.q}` }], isError: false };
    }
    res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'sdk-session' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: payload.id, result }));
  });
  const upstreamPort = await listen(upstream);
  const gateway = createGateway({
    allowPrivateEndpoints: true,
    users: [{ id: 'owner', token: TOKEN, policy: { writePolicy: 'allow' } }],
    servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${upstreamPort}/mcp` }],
  });
  const port = await listen(gateway.server);
  let client;
  try {
    client = await sdkClient(port);
    const tools = await client.listTools();
    const names = tools.tools.map((tool) => tool.name);
    for (const meta of ['list_servers', 'search_tools', 'describe_tool', 'call_tool']) {
      assert.ok(names.includes(meta), `meta-tool ${meta} missing from SDK tools/list`);
    }
    const search = await client.callTool({ name: 'search_tools',
      arguments: { server_id: 'docs', query: 'search documentation' } });
    assert.equal(search.structuredContent.results[0].name, 'search_docs');
    const described = await client.callTool({ name: 'describe_tool',
      arguments: { server_id: 'docs', tool_name: 'search_docs' } });
    assert.match(described.structuredContent.catalog_digest, /^[0-9a-f]{64}$/);
    const called = await client.callTool({ name: 'call_tool',
      arguments: { server_id: 'docs', tool_name: 'search_docs', arguments: { q: 'sdk' } } });
    assert.equal(called.isError, false);
    assert.match(JSON.stringify(called), /found:sdk/);
    await client.ping();
  } finally {
    if (client) await client.close().catch(() => {});
    await close(gateway.server);
    await close(upstream);
  }
});

const LIVE_SERVERS = [
  { id: 'microsoft-learn', endpoint: 'https://learn.microsoft.com/api/mcp', query: 'search documentation' },
  { id: 'deepwiki', endpoint: 'https://mcp.deepwiki.com/mcp', query: 'ask question about a repository' },
  { id: 'context7', endpoint: 'https://mcp.context7.com/mcp', query: 'library documentation' },
];
test('live public MCP servers through the gateway (gated)', {
  skip: process.env.MCP_BRIDGE_LIVE_COMPAT === '1'
    ? false : 'set MCP_BRIDGE_LIVE_COMPAT=1 to run against live public servers',
}, async () => {
  const gateway = createGateway({
    users: [{ id: 'owner', token: TOKEN, policy: { writePolicy: 'allow' } }],
    servers: LIVE_SERVERS.map(({ id, endpoint }) => ({ id, endpoint, timeoutMs: 60000 })),
    requestTimeoutMs: 60000,
    // Sandboxed/fake-IP DNS environments need the gateway's explicit
    // egress-proxy mode (Stage 5); a normal deployment resolves directly.
    httpsProxy: process.env.MCP_BRIDGE_HTTPS_PROXY || process.env.HTTPS_PROXY || '',
  });
  const port = await listen(gateway.server);
  let client;
  try {
    client = await sdkClient(port);
    for (const server of LIVE_SERVERS) {
      // Live public upstreams intermittently fail their first catalog
      // fetch (observed since Stage 2: DeepWiki/Context7 first search
      // unavailable, retry succeeds). Bounded retry distinguishes that
      // flakiness from a real gateway regression; a server that never
      // returns tools still fails.
      let search;
      for (let attempt = 1; attempt <= 3; attempt += 1) {
        search = await client.callTool({ name: 'search_tools',
          arguments: { server_id: server.id, query: server.query, limit: 5 } });
        if (search.structuredContent?.results?.length > 0) break;
        console.log(`live compat ${server.id}: attempt ${attempt} returned ` +
          `${search.structuredContent?.results?.length ?? 0} tools ` +
          `(unavailable_servers=${search.structuredContent?.unavailable_servers ?? '?'})`);
        await new Promise((resolve) => setTimeout(resolve, 1000 * attempt));
      }
      assert.equal(search.isError, false,
        `${server.id} search failed: ${JSON.stringify(search).slice(0, 300)}`);
      assert.ok(search.structuredContent.results.length > 0,
        `${server.id} returned no tools`);
      console.log(`live compat ${server.id}: ${search.structuredContent.results
        .map((tool) => tool.name).join(', ')}`);
    }
  } finally {
    if (client) await client.close().catch(() => {});
    await close(gateway.server);
  }
});
