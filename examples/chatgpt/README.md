# ChatGPT (custom MCP connector)

Protocol-shaped example only: ChatGPT was **not** live-tested against this
gateway in Stage 7 (that needs the operator's own ChatGPT workspace).
What was verified locally is the OAuth flow shape ChatGPT-shaped clients
expect: protected-resource metadata, authorization code + PKCE S256,
exact redirect URIs, refresh rotation with reuse detection.

Setup sketch (product mode):

1. Expose the gateway on a public HTTPS URL (TLS-terminating reverse proxy).
2. Set `MCP_BRIDGE_PUBLIC_URL=https://gateway.example.com` and
   `MCP_BRIDGE_OAUTH_MODE=embedded` (or `external` with your IdP).
3. Register the client redirect URI exactly as ChatGPT presents it:
   `mcp-bridge oauth-client create --org acme --name ChatGPT --redirect-uris <exact-uri>`
4. In ChatGPT, add a custom MCP server/connector with URL
   `https://gateway.example.com/mcp` and complete the OAuth login/consent.

The meta-tool flow the model sees is in `protocol-flow.json`: standard
`initialize`, `tools/list`, then `search_tools` -> `describe_tool` ->
`call_tool`. Write/destructive/unclassified tools return
`APPROVAL_REQUIRED`; a human approves out-of-band and the client retries
with `approval_id` + `approval_nonce`.
