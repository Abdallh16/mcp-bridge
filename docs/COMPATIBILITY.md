# Compatibility matrix (Stage 7)

Honest status as of `2.8.0-security.1`. "Verified" means an automated test in
this repo exercised it; anything else is labelled as not tested rather
than implied.

## MCP protocol

| Surface | Status | Evidence |
|---|---|---|
| Streamable HTTP `initialize` / `notifications/initialized` / `ping` / `tools/list` / `tools/call`, resources/prompts discovery | Verified | `test/server.test.js`, `test/product.test.js` |
| Protocol versions `2025-06-18`, `2025-03-26`, `2024-11-05` | Verified | session/protocol tests |
| Server-initiated SSE (`GET /mcp`) | Not offered (405) | documented limit |
| Upstream JSON and SSE responses, session headers, catalog pagination | Verified | `test/live-compat.test.js` (mock), live suite below |
| Official MCP TypeScript SDK client (`@modelcontextprotocol/sdk` 1.32.3, dev-only) | Verified locally | `test/live-sdk.test.js`: SDK -> gateway -> mock upstream (initialize/list/search/describe/call/ping) |
| Live public MCP servers via gateway + SDK: Microsoft Learn, DeepWiki, Context7 (no account/secret) | Verified when gated suite is run | `MCP_BRIDGE_LIVE_COMPAT=1 node --test test/live-sdk.test.js`; see REPORT for the Stage 7 run result |
| Legacy meta-methods (`connect_mcp` etc.) | Deprecated, still working | `docs/RELEASE.md` |

## Clients

| Client | Status |
|---|---|
| Claude Code | **Not live-tested** in Stage 7 (not installed locally; testing needs the operator's own account). Protocol-shaped example in `examples/claude-code/`. |
| Cursor | **Not live-tested** in Stage 7 (same reason). Example in `examples/cursor/`. |
| ChatGPT custom MCP connector | **Not live-tested** (needs the operator's workspace). The OAuth flow shape it expects (protected-resource metadata, code+PKCE, exact redirects, refresh rotation) is verified locally in `test/oauth.test.js`. Example in `examples/chatgpt/`. |
| Generic Streamable HTTP MCP clients with Bearer header | Verified via SDK + raw JSON-RPC tests |
| OAuth-only clients (no static header) | Embedded/external gateway OAuth verified locally; no third-party client live-tested |

## Deployment

| Mode | Status |
|---|---|
| Legacy JSON/env, single node | Verified |
| Product mode on PostgreSQL | Verified against PGlite in tests; managed-Postgres behavior (failover, PgBouncer) **not** proven |
| Redis scaled mode | Verified locally with real Redis in Stage 6; Cluster/Sentinel not managed |
| Docker image / Compose | Files provided and structurally tested; **image build not run** in Stage 7 (no Docker locally). Build it in CI before relying on it. |
| Node.js | `^20.19 || ^22.12 || >=23` (engines); developed/tested on Node 24 |
