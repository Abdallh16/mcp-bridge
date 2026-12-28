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
| `MCP_BRIDGE_RATE_LIMIT_MAX` | `120` | Requests per IP/principal per window |
| `MCP_BRIDGE_BODY_TIMEOUT_MS` | `10000` | Deadline for receiving a request body |
| `MCP_BRIDGE_MAX_SESSIONS_PER_PRINCIPAL` | `100` | Maximum active sessions per authenticated principal |
| `MCP_BRIDGE_FAILED_LOOKUP_LIMIT_MAX` | `20` | Failed connection-ID lookups per window before rate limiting |
| `MCP_BRIDGE_MAX_CONCURRENT_REQUESTS` | `50` | Maximum concurrent gateway requests |
| `MCP_BRIDGE_MAX_CONCURRENT_PER_CLIENT` | `10` | Maximum concurrent requests per client/principal |
| `MCP_BRIDGE_MAX_CONNECTIONS` | `200` | Maximum open HTTP connections |
| `MCP_BRIDGE_MAX_JSON_DEPTH` | `32` | Maximum JSON nesting depth |
| `MCP_BRIDGE_MAX_JSON_NODES` | `20000` | Maximum JSON nodes per request/response |
| `MCP_BRIDGE_MAX_SSE_EVENTS` | `1000` | Maximum SSE events per remote response |

## Security model

- HTTPS remote endpoints only by default.
- Every non-global IPv4 range is blocked (including CGNAT, documentation, benchmarking, multicast and reserved space), and IPv6 destinations must be global unicast outside the special-purpose ranges. IPv4-mapped/translated forms, NAT64, 6to4, unique-local, link-local and multicast IPv6 are blocked. Ambiguous decimal/octal/hex IPv4 URL forms are normalized by the URL parser before classification, and `localhost.`-style trailing-dot names are rejected.
- DNS answers are validated as a whole: a mixed public+private answer is rejected. The gateway then connects to the exact validated address instead of letting the transport re-resolve the hostname, while TLS SNI, certificate identity and the `Host` header still use the original hostname. DNS is re-resolved and re-validated on every remote request, so an answer that later turns private is rejected before connecting.
- Redirects from remote MCP endpoints are rejected, and credentials or fragments in endpoint URLs are rejected.
- Session IDs are generated with `crypto.randomBytes(32)`, expire after inactivity, and are bound to the authenticated principal. Failed connection-ID lookups have a stricter rate limit, unknown/expired/other-owner IDs return the same error, and unauthenticated `mcp_status` listings do not include usable connection IDs. `mcp_status` returns only the endpoint origin, never its path or query.
- Upstream error bodies and JSON-RPC error text/data are never reflected to the caller, because they can contain echoed credentials. Forwarded `authorization`/`x-api-key` values stay in session memory and are not returned or logged.
- Incoming bodies, remote responses, JSON depth/node counts and SSE event counts are size-limited. Request-body and remote deadlines, per-IP/principal rate limits, global/per-client concurrency caps, a connection cap and periodic cleanup bound slowloris, flooding and map growth. Parallel `connect_mcp` calls reserve session slots before connecting, so they cannot race past the session limits.
- Cancellation is end-to-end: if the gateway client disconnects during DNS lookup, connection, slow upstream headers or a streaming JSON/SSE body, the upstream socket and response iterator are destroyed and no session is left orphaned. Body readers use exactly one abort listener and one deadline timer for the whole stream (removed/cleared on every exit path), so long SSE responses cannot accumulate listeners.
- Bearer token comparison hashes both sides before a constant-time compare.
- Errors use a structured JSON-RPC shape with a machine-readable `error.data.type`.

Remaining limits: the gateway has a single shared Bearer token, so everyone holding it is the same principal; put per-user authentication in front of it for multi-tenant use. Sessions are intentionally in memory, so restarting disconnects them and multiple replicas need sticky routing or an external session store. An authenticated caller can still ask the gateway to contact public HTTPS services on non-standard ports; that is inherent to a generic MCP gateway, so keep the token secret and add egress rules if your deployment needs a stricter allowlist.

## Responses

Remote Streamable HTTP servers may answer with either JSON or `text/event-stream`; MCP Bridge parses both and returns the matching JSON-RPC result to the caller.

## Development

```bash
npm run check
```

The test suite starts mock MCP servers and covers connect/discover/call/status/disconnect, JSON and SSE responses, forwarded-header restrictions, Bearer authentication, the full blocked IPv4/IPv6 range matrix, DNS-rebinding pinning, pinned TLS SNI/Host/certificate identity, secret non-reflection, session guessing/expiry/limit races, slow/oversized/deep bodies, oversized/slow upstream responses, SSE floods, concurrency caps, cleanup, rate limiting, and production startup rules. Cancellation tests verify that a 3,000-chunk SSE body keeps exactly one abort listener (no `MaxListenersExceededWarning`), that client disconnect during DNS, slow headers or streaming closes the upstream socket without orphaning sessions, and an integration test runs the full initialize/tools flow against an independently implemented stateful MCP server over local TLS with SSE tool responses. No live third-party MCP server is tested.

## License

MIT. See [`LICENSE`](LICENSE).
