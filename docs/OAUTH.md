# Gateway OAuth/OIDC and upstream credential isolation (Stage 4)

Product mode only (`DATABASE_URL` + master keyring). API tokens keep working
in every mode. No OAuth protocol code is home-grown:

| Concern | Library | License |
| --- | --- | --- |
| Embedded authorization server | `oidc-provider` 9.16.4 (certified OAuth 2.1/OIDC) | MIT |
| Upstream OAuth client | `openid-client` 6.9.1 (+ `oauth4webapi` 3.8.9) | MIT |
| External JWT/JWKS validation | `jose` 6.3.1 | MIT |
| Transitive | `koa` 3.3.1, `debug` 4.4.3 (via oidc-provider) | MIT |

All are pinned exactly in `package.json`/`package-lock.json`. They are ESM
packages loaded via Node's `require(esm)`, hence
`engines: ^20.19.0 || ^22.12.0 || >=23.0.0`.

## Modes

```bash
MCP_BRIDGE_MODE=product
MCP_BRIDGE_PUBLIC_URL=https://gateway.example.com   # origin only; issuer = origin, resource = origin + /mcp
MCP_BRIDGE_OAUTH_MODE=off|external|embedded|both    # default off
```

`MCP_BRIDGE_PUBLIC_URL` must be https (http only on loopback for local
development). Terminate TLS in front of the gateway; the public URL is what
clients and browsers use.

Discovery, in every enabled mode:

- `GET /.well-known/oauth-protected-resource` (and `.../mcp`) — RFC 9728
  metadata: `resource`, `authorization_servers`, `scopes_supported`.
- `401` responses carry
  `WWW-Authenticate: Bearer resource_metadata="...", scope="mcp:read mcp:call"`.
- Embedded mode also serves `/.well-known/openid-configuration` and
  `/.well-known/oauth-authorization-server`.

Gateway scopes are the existing API-token scopes (`mcp:read`, `mcp:call`,
`mcp:write:request`, `admin:*`, `approvals:decide`). OAuth principals are
bound to a tenant/user, capped by role exactly like API tokens, and get a
synthetic per-grant credential row (random plaintext, hashed, never
disclosed) so gateway sessions and approvals keep a stable, revocable
credential id. The requesting OAuth credential can never approve its own
write; approvals still need a distinct human credential.

## Embedded authorization server (`embedded` / `both`)

For self-hosted deployments without an external IdP.

- Endpoints: `/auth`, `/token`, `/jwks`, `/me`, `/token/introspection`,
  `/token/revocation`, optional `/reg` (dynamic registration, off by
  default: `MCP_BRIDGE_OAUTH_DYNAMIC_REGISTRATION=true`).
- Authorization code + refresh token only. PKCE S256 is required for every
  client. Redirect URIs are exact-match only (https, or http on loopback);
  wildcards are rejected at registration.
- Login/consent interaction at `/interaction/:uid`: the user signs in with
  a gateway API token and explicitly consents. The token must already hold
  every requested MCP scope; scopes it does not hold are rejected in the
  grant (reduced-scope token), and the grant can never exceed the user's
  role. CSRF: double-submit cookie (`SameSite=Strict`) + same-origin
  `Origin` check. This is the same token-exchange pattern as the approval
  web channel; an OAuth-authenticated user can approve writes only with a
  distinct credential, never the requesting one.
- Refresh tokens rotate on every use. Reuse of a consumed refresh token is
  detected by oidc-provider and revokes the whole grant. Authorization
  code replay likewise revokes the issued tokens.
- Access tokens are opaque and validated against PostgreSQL on every
  request, so revocation (endpoint, client deletion, membership disable)
  is immediate. Introspection/revocation are limited to the client's own
  tokens.
- Resource indicator: only `MCP_BRIDGE_PUBLIC_URL + /mcp` is accepted.
- Persistence: all provider models (sessions, grants, codes, tokens,
  clients) live in PostgreSQL (`oidc_models`) with envelope-encrypted
  payloads. Signing keys (RS256) and cookie keys are generated on first
  boot and stored encrypted, or supplied via
  `MCP_BRIDGE_OAUTH_SIGNING_KEYS_JSON` / `MCP_BRIDGE_OAUTH_COOKIE_KEYS`.
  Rotate with `node scripts/admin.js oauth rotate-signing-key` (new key
  signs after restart; previous keys stay published for verification).
- Clients: admin API `POST /api/v1/oauth-clients` or
  `node scripts/admin.js oauth-client create --org acme --redirect-uris ...`.
  Public clients (`token_endpoint_auth_method=none`, PKCE) are the default;
  confidential clients get a one-time-shown secret stored only inside the
  encrypted client payload.
- Dynamic registration, when enabled, is constrained after creation to the
  same policy (exact https/loopback redirects, code+refresh grants, gateway
  scopes); non-conforming registrations are deleted before use.

ChatGPT-shaped flow (not live-tested against ChatGPT): the client reads the
protected-resource metadata from the 401 challenge or well-known URL,
discovers the authorization server, optionally registers dynamically,
runs authorization-code + PKCE with the `/mcp` resource indicator, and
calls `POST /mcp` with the access token.

## External IdP resource server (`external` / `both`)

```bash
MCP_BRIDGE_EXTERNAL_OIDC_ISSUER=https://idp.example.com
MCP_BRIDGE_EXTERNAL_OIDC_AUDIENCE=https://gateway.example.com/mcp   # default: resource
# MCP_BRIDGE_EXTERNAL_OIDC_JWKS_URI=...          # default: from discovery
# MCP_BRIDGE_EXTERNAL_OIDC_JWKS_ORIGINS=https://keys.example.com  # allowlist cross-origin JWKS
# MCP_BRIDGE_EXTERNAL_OIDC_SCOPE_MAP={"gateway.read":"mcp:read"}
# MCP_BRIDGE_EXTERNAL_OIDC_TENANT_CLAIM=org_slug # optional claim mapping
# MCP_BRIDGE_EXTERNAL_OIDC_TENANT_MAP={"acme-idp":"acme"}
```

- Discovery is fetched through the gateway's SSRF-pinned egress (DNS
  validated once, socket pinned, redirects rejected, or the explicit
  operator CONNECT proxy). The discovery document must claim exactly the
  configured issuer. The JWKS URI must share the issuer origin unless the
  operator allowlists the exact origin.
- `jose` verifies signature (RS256/PS256/ES256/EdDSA), issuer, audience and
  expiry with a bounded clock tolerance (default 60s).
- Tenant/user mapping: an external subject has **no** authority until an
  admin maps `(issuer, subject)` to a tenant membership
  (`POST /api/v1/external-identities` or `admin.js external-identity map`),
  optionally restricting scopes/server access. Effective scopes are the
  intersection of token scopes (after `SCOPE_MAP`) and mapping scopes,
  capped by role. Optional claim mapping matches a tenant claim to an
  organization slug plus a verified-email member; it never creates users
  or memberships.
- Revocation policy for stateless JWTs: (1) accepted lifetime is capped
  (`exp - iat <= MCP_BRIDGE_EXTERNAL_OIDC_MAX_TOKEN_LIFETIME_SEC`, default
  3600); (2) an admin denylist by `jti` hash (or whole-token hash) rejects
  a token immediately (`POST /api/v1/oauth/revoked-tokens` or
  `admin.js external-token revoke`); (3) deleting/disabling the mapping,
  membership, user or organization rejects every token for that subject
  immediately, because mapping + membership are re-checked per request.

## Upstream credential vault

In product mode there is **no implicit shared upstream credential**.
Resolution order per request: the user's own vault credential, then an
explicit organization **service** credential created by an admin, then —
only if the operator declared it — shared config credentials with
`oauth.credentialMode: "service"` (or server-level `credentialMode`).
Otherwise the call fails with `AUTH_REQUIRED` and the user must authorize
their own upstream account. Legacy mode keeps the historical shared-config
behavior.

- Credentials (`upstream_credentials`) are per tenant + server + owner
  (`user` or `service`), kinds `oauth` and `static` (authorization /
  x-api-key headers). Secrets (client secret, access/refresh tokens, static
  headers) are envelope-encrypted; list/get responses never contain them.
- Manage via `POST /api/v1/upstream-credentials` (members: own only;
  admins with `admin:servers`: service + others) or
  `admin.js credential create-service|list|revoke`.
- Upstream OAuth uses `openid-client` with a custom fetch injected by the
  gateway, so discovery/token/revocation traffic uses the same SSRF-pinned
  egress and proxy policy as MCP traffic. Egress is never weakened.
- Metadata pinning: the credential pins the issuer; discovery must claim
  exactly that issuer; authorization/token/revocation/JWKS endpoints must
  share the issuer origin unless an admin approved the exact cross-origin
  origins (`approved_endpoint_origins`) on the credential. PKCE S256 is
  required. `state` and `nonce` are generated per flow; the ID-token nonce
  is verified by openid-client when `openid` scope is requested.
- Flows persist in PostgreSQL (`upstream_oauth_flows`): state/nonce/browser
  binding as hashes, PKCE verifier envelope-encrypted, 10-minute expiry,
  atomic one-time consumption. Browser flow:
  `GET /oauth/upstream/start?server_id=docs` (token sign-in + CSRF) →
  upstream authorization → `GET /oauth/upstream/callback` bound to the
  starting browser by an HttpOnly cookie (login-CSRF defense), exact
  redirect URI `MCP_BRIDGE_PUBLIC_URL + /oauth/upstream/callback`.
  API flow: authenticated `POST /oauth/start` / `POST /oauth/callback`
  bound to the principal.
- Refresh is serialized per credential with a PostgreSQL advisory lock, so
  concurrent callers cannot race a rotating refresh token; the loser of
  the race re-reads and uses the winner's token. Refresh failure marks the
  credential `needs_reauth`. Client-credentials grants are supported for
  service credentials.
- Revocation wipes local secret material and best-effort calls the
  upstream revocation endpoint first.

## Limits

- No DPoP/mTLS sender-constraining, no PAR/JAR, no device/CIBA flows.
- Embedded access tokens are opaque (database-validated), not JWTs; the ID
  token is a JWT. External mode accepts JWT access tokens only.
- Approval notifications and a full account portal (password login, MFA,
  recovery) are out of scope: browser login exchanges an existing API
  token. Put a real IdP in front (external mode) for password/MFA needs.
- ChatGPT/Claude/Cursor were not live-tested in this stage; the embedded
  flow is verified locally end-to-end and the external mode against a local
  IdP mock. PGlite tests do not prove managed-Postgres behavior.
