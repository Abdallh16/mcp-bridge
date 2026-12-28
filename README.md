# MCP Bridge

MCP Bridge is a small, self-hosted Node.js gateway that lets a ChatGPT plugin or another agent connect to remote [Model Context Protocol](https://modelcontextprotocol.io/) servers that use Streamable HTTP.

The bridge exposes five JSON-RPC methods over one endpoint:

| Method | Purpose |
| --- | --- |
| `connect_mcp` | Initialize a session with a remote MCP server |
| `discover_mcp_tools` | List the remote server's tools |
| `call_mcp_tool` | Call one remote tool with object arguments |
| `mcp_status` | List active sessions, or inspect one with `connection_id` |
| `disconnect_mcp` | Remove a session from the bridge |

`GET /health` returns service health and whether Bearer authentication is enabled.

## Requirements

- Node.js 20 or newer
- A remote MCP server reachable over HTTPS using Streamable HTTP
- For a public deployment, a long random Bearer token and a TLS-terminating reverse proxy or hosting platform

## Quick start

```bash
npm test
npm start
```

By default the server listens on `127.0.0.1:10000`. Local mode without a token is intended only for development on your own machine.

Check health:

```bash
curl http://127.0.0.1:10000/health
```

Connect to a remote MCP server:

```bash
curl -X POST http://127.0.0.1:10000/mcp \
  -H 'content-type: application/json' \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "connect_mcp",
    "params": { "endpoint": "https://example.com/mcp" }
  }'
```

The response contains a `connection_id`. Use it to discover and call tools:

```bash
curl -X POST http://127.0.0.1:10000/mcp \
  -H 'content-type: application/json' \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "discover_mcp_tools",
    "params": { "connection_id": "CONNECTION_ID" }
  }'
```

```bash
curl -X POST http://127.0.0.1:10000/mcp \
  -H 'content-type: application/json' \
  -d '{
    "jsonrpc": "2.0",
    "id": 3,
    "method": "call_mcp_tool",
    "params": {
      "connection_id": "CONNECTION_ID",
      "tool_name": "example_tool",
      "arguments": { "query": "hello" }
    }
  }'
```

List sessions without a `connection_id`:

```bash
curl -X POST http://127.0.0.1:10000/mcp \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":4,"method":"mcp_status","params":{}}'
```

## Remote authentication headers

If the remote MCP server accepts a static credential, pass one of the allowlisted headers during `connect_mcp`:

```json
{
  "endpoint": "https://example.com/mcp",
  "headers": {
    "authorization": "Bearer REMOTE_TOKEN"
  }
}
```

Only `authorization` and `x-api-key` can be forwarded. They are kept in process memory for the session, are never returned by `mcp_status`, and are not logged. Full OAuth authorization-code flows for remote MCP servers are not implemented; use a server that accepts a static header, or place an OAuth-capable proxy in front of it.

## Production configuration

Production mode refuses to start without `MCP_BRIDGE_TOKEN` unless unauthenticated operation is explicitly enabled for a private deployment.

```bash
NODE_ENV=production \
HOST=127.0.0.1 \
PORT=10000 \
MCP_BRIDGE_TOKEN="$(openssl rand -hex 32)" \
npm start
```

Clients must then send:

```http
Authorization: Bearer YOUR_BRIDGE_TOKEN
```

See [`.env.example`](.env.example) for all supported settings.

| Variable | Default | Purpose |
| --- | ---: | --- |
| `HOST` | `127.0.0.1` | Interface to bind |
| `PORT` | `10000` | HTTP port |
| `MCP_BRIDGE_TOKEN` | empty | Bearer token required by `/mcp`; required in production |
| `MCP_BRIDGE_ALLOW_UNAUTHENTICATED` | `false` | Explicit private-deployment escape hatch |
| `MCP_BRIDGE_ALLOW_PRIVATE_ENDPOINTS` | `false` | Allow HTTP/private MCP endpoints for trusted local development |
| `MCP_BRIDGE_TIMEOUT_MS` | `30000` | Remote request timeout |
| `MCP_BRIDGE_MAX_BODY_BYTES` | `262144` | Maximum incoming JSON body |
| `MCP_BRIDGE_MAX_RESPONSE_BYTES` | `2097152` | Maximum remote response body |
| `MCP_BRIDGE_SESSION_TTL_MS` | `1800000` | Idle session lifetime |
| `MCP_BRIDGE_MAX_SESSIONS` | `100` | Maximum active sessions |
| `MCP_BRIDGE_RATE_LIMIT_WINDOW_MS` | `60000` | Rate-limit window |
| `MCP_BRIDGE_RATE_LIMIT_MAX` | `120` | Requests per IP per window |

## Security model

- HTTPS remote endpoints only by default.
- Localhost, `.local`, `.internal`, private, loopback, link-local, multicast, and reserved IP destinations are blocked, including hostnames that resolve to them.
- Redirects from remote MCP endpoints are rejected.
- Credentials embedded in endpoint URLs are rejected.
- Session IDs are generated with `crypto.randomBytes(24)` and expire after inactivity.
- Incoming and remote bodies are size-limited; remote calls time out.
- Requests are rate-limited per client IP.
- Errors use a structured JSON-RPC shape with a machine-readable `error.data.type`.

DNS is checked before connecting, but Node's `fetch` resolves the hostname again when it connects. A hostile DNS operator could theoretically exploit that gap with DNS rebinding. For high-risk public deployments, add egress firewall rules that block private address ranges as a second layer.

Sessions are intentionally in memory. Restarting the bridge disconnects all sessions, and running multiple replicas requires sticky routing or an external session store.

## Responses

Remote Streamable HTTP servers may answer with either JSON or `text/event-stream`; MCP Bridge parses both and returns the matching JSON-RPC result to the caller.

## Development

```bash
npm run check
```

The test suite starts a mock MCP server and covers connect/discover/call/status/disconnect, JSON and SSE responses, forwarded-header restrictions, Bearer authentication, SSRF blocking, rate limiting, and production startup rules.

## License

MIT. See [`LICENSE`](LICENSE).
