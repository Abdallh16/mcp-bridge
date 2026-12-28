# MCP Bridge

MCP Bridge is a secure, self-hosted **multi-server MCP gateway**. Standard MCP clients connect to one Streamable HTTP endpoint; the gateway connects lazily to many remote MCP servers and exposes only compact meta-tools, so upstream tool schemas do not flood the model context.

## What it does

- Standard MCP over `POST /mcp`: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, plus resource/prompt discovery. Session IDs are random, principal-bound and expirable; `DELETE /mcp` terminates a session. Server-initiated SSE streams are not offered (`GET /mcp` returns 405); upstream JSON and SSE responses are both parsed.
- Lazy discovery meta-tools: `list_servers`, `search_tools`, `describe_tool`, `call_tool`, `list_resources`, `read_resource`, `list_prompts`, `get_prompt`, `manage_server`, and opt-in `add_dynamic_server`.
- Multiple configured remote servers with per-server timeout/concurrency, connection state, reconnect/catalog refresh, and a bounded TTL catalog cache.
- Per-user Bearer principals with isolated sessions, dynamic servers, catalogs, policies and audit identity. The legacy single-token mode and legacy `connect_mcp`/`discover_mcp_tools`/`call_mcp_tool`/`mcp_status`/`disconnect_mcp` methods remain for migration; dynamic legacy connects are disabled in configured product mode unless policy allows them.
- Policies: server/tool allowlists and denylists (globs, `server:tool` supported) and read-only mode. In product mode, operator tool classification (`read`/`write`/`destructive`/`unknown`, bound to the catalog digest) plus grant write policy decide execution: write/destructive/unknown tools require a human approval bound to tenant/user/session/server/tool/arguments digest/catalog digest/policy version/expiry/nonce, consumed atomically once, with two distinct approvers for destructive tools by default. `confirm_write` is a deprecated no-op and upstream `readOnlyHint` is only a hint. In legacy mode writes are restricted by default (annotated reads keep working; only explicit `writePolicy: "allow"` is permissive). See [`docs/APPROVALS.md`](docs/APPROVALS.md).
- OAuth for upstream servers: authorization-code + PKCE (S256), protected-resource/authorization-server metadata discovery, refresh-token grant, client-credentials grant, static Bearer/API-key headers. Tokens are held in memory only and never returned or audited; restart loses OAuth tokens and sessions.
- Structured audit events (principal, server, tool, outcome, duration, response size, error type) to a callback, stdout, or append-only file. Arguments, headers and secrets are not logged.
- Optional explicit egress proxy: set `MCP_BRIDGE_HTTPS_PROXY` to an operator-trusted HTTP(S) CONNECT proxy for corporate/fake-IP DNS environments. The proxy resolves public hostnames; literal/local/intranet targets remain blocked and TLS SNI/certificate identity still use the original MCP hostname. The proxy must enforce its own egress policy, especially if dynamic servers are enabled.
- Transient upstream closes are retried up to three attempts for idempotent initialize/list/read/get requests only; `tools/call` and OAuth writes are never automatically retried.
- Hardened transport: HTTPS-only by default, every non-global IPv4/IPv6 range blocked, mixed DNS answers rejected, DNS pinning with TLS SNI/certificate identity on the original hostname, redirect rejection, secret non-reflection, body/response/JSON/SSE limits, rate/concurrency caps, and end-to-end cancellation without abort-listener accumulation.

## Quick start

Requires Node.js 20+.

```bash
npm run setup
# Edit mcp-bridge.config.json: add servers. Keep it out of git.
npm start
curl http://127.0.0.1:10000/health
```

`npm run setup` creates `mcp-bridge.config.json` and `.env.local` with mode `0600`, generates an owner token, and refuses to overwrite existing files. See [`mcp-bridge.config.example.json`](mcp-bridge.config.example.json) and [`.env.example`](.env.example). Put upstream secrets in environment variables and reference them with `headersEnv` / `clientSecretEnv`; do not put them in the example config.

For public use, terminate TLS at a reverse proxy/hosting platform and expose only the HTTPS URL. ChatGPT custom MCP servers require a public HTTPS endpoint and OAuth or no auth at the ChatGPT layer; this gateway's per-user Bearer tokens fit clients that can send an Authorization header. Do not expose an unauthenticated gateway.

## Client examples

Claude Code:

```bash
claude mcp add --transport http mcp-bridge https://gateway.example.com/mcp \
  --header "Authorization: Bearer YOUR_USER_TOKEN"
```

Cursor (`~/.cursor/mcp.json`):

```json
{"mcpServers":{"mcp-bridge":{"url":"https://gateway.example.com/mcp","headers":{"Authorization":"Bearer YOUR_USER_TOKEN"}}}}
```

ChatGPT: add a custom MCP server/plugin with URL `https://gateway.example.com/mcp` where your workspace/plan allows it. If ChatGPT requires OAuth for the gateway itself, put an OAuth-capable identity layer in front; upstream OAuth support in this project is for gateway-to-server authorization, not a full authorization server for clients. These client flows are protocol-shaped and locally tested with a standard MCP client sequence, but were not live-tested against ChatGPT, Claude Code or Cursor in this release.

Typical agent flow: `list_servers` → `search_tools` → `describe_tool` → `call_tool`.

## OAuth flow

For a configured server with `oauth.authorizationEndpoint` (or discoverable `issuer`), `clientId` and `redirectUri`:

1. Authenticated `POST /oauth/start` with `{"server_id":"..."}` returns an authorization URL. State and PKCE verifier stay server-side for 10 minutes.
2. After consent, authenticated `POST /oauth/callback` with `{"server_id":"...","code":"...","state":"..."}` exchanges the code. Your redirect URI must deliver the code/state to your own handler that calls this endpoint with the user's gateway token; there is no browser callback page bundled.
3. Refresh and client-credentials grants run automatically when configured.

Dynamic client registration, persistent encrypted token storage, and a gateway-facing OAuth authorization server are not implemented.

## Configuration

Environment: `MCP_BRIDGE_CONFIG` or `MCP_BRIDGE_CONFIG_JSON`, `MCP_BRIDGE_USERS_JSON`, legacy `MCP_BRIDGE_TOKEN`, optional `MCP_BRIDGE_HTTPS_PROXY`, catalog/audit/limit variables in `.env.example`. Production refuses unauthenticated startup unless explicitly allowed for a private deployment.

Config shape: `{policy, users:[{id,token,policy}], servers:[{id,name,description,endpoint,headersEnv,oauth,timeoutMs,maxConcurrent,policy}]}`.

## Product mode: foundation + identity + approvals

Product mode adds a durable PostgreSQL foundation (tenant-scoped envelope-encrypted secrets, append-only hash-chained audit, migrations, structured redacted logging, `/health/live` + `/health/ready`) and durable identity: organizations, memberships with owner/admin/member/readonly roles, hashed API tokens with scopes/server restrictions/expiry/rotation/revocation, revocable gateway sessions, per-server grants, a versioned admin API (`/api/v1`) and an operator CLI (`scripts/admin.js`) with one-time bootstrap and a legacy JSON-user importer that forces token rotation. In product mode only database API tokens authenticate; static JSON/env gateway tokens are rejected, MCP sessions are durable and mandatory, and configured servers are deny-by-default until granted. Legacy JSON/env mode remains the default compatibility path when `DATABASE_URL` is absent. Stage 3 adds operator tool classification, a real approval workflow (built-in web UI at `/approvals`, admin API, operator CLI), atomic one-time approval consumption, execution records with `execution_unknown` on ambiguous upstream outcomes, and legacy write restrictions. Gateway OAuth/OIDC, quotas and scaling are later stages; this is not a production-ready multi-tenant claim. See [`docs/FOUNDATION.md`](docs/FOUNDATION.md), [`docs/IDENTITY.md`](docs/IDENTITY.md) and [`docs/APPROVALS.md`](docs/APPROVALS.md).

## Limits

- Remote Streamable HTTP MCP servers only; no stdio subprocess servers.
- In legacy mode sessions/catalogs/dynamic servers/upstream OAuth tokens are in memory. In product mode identity, API tokens, gateway sessions, grants, encrypted secrets and audit persist in PostgreSQL, but catalogs, dynamic servers, upstream OAuth tokens and configured server definitions are still process/config state; replicas need sticky routing or later externalized state.
- An authenticated user allowed dynamic servers can reach public HTTPS services on non-standard ports; keep dynamic servers off and use allowlists/egress rules for strict deployments.
- `dns.lookup` cannot be cancelled; on abort/deadline its result is abandoned and never connected to.
- Local tests cover mock/integration MCP and OAuth servers, TLS/SSE, CONNECT proxying, catalog concurrency and retry policy. Live compatibility was also checked with the official TypeScript MCP SDK against Microsoft Learn, Context7 and DeepWiki through an explicit egress proxy; ChatGPT, Claude Code and Cursor themselves were not live-tested.

## Development

```bash
npm run check
```

## License

MIT. See [`LICENSE`](LICENSE). Note: with a public MIT repository, a paid skill cannot rely on exclusive access to this code; its value must be packaging, setup, support and updates. Decide the license/positioning before commercial release.
