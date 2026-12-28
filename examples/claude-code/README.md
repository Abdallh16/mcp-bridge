# Claude Code

Protocol-shaped example only: Claude Code was **not** live-tested against
this gateway in Stage 7 (no local install/account available without using
the operator's own account). The gateway speaks standard Streamable HTTP
MCP, which is the transport Claude Code's `--transport http` expects.

```bash
claude mcp add --transport http mcp-bridge https://gateway.example.com/mcp \
  --header "Authorization: Bearer <redacted>"
```

Equivalent `.mcp.json` (project scope) — see `mcp.json` in this folder.
Replace the URL and token; never commit a real token. In product mode the
token is a database API token with `mcp:read,mcp:call,mcp:write:request`
scopes; writes additionally need a human approval in the approval channel.
