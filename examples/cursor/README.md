# Cursor

Protocol-shaped example only: Cursor was **not** live-tested against this
gateway in Stage 7 (no local install/account available without using the
operator's own account). Copy `mcp.json` to `~/.cursor/mcp.json` (global)
or `.cursor/mcp.json` (project), replace the URL and token, and restart
Cursor. Never commit a real token.

In product mode the token is a database API token with
`mcp:read,mcp:call,mcp:write:request` scopes; writes additionally need a
human approval in the approval channel.
