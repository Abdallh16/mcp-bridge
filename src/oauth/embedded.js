'use strict';
// Embedded OAuth 2.1 / OpenID Connect authorization server for self-hosted
// deployments, built on oidc-provider (certified, maintained) — no home-grown
// authorization-server protocol code. This module only supplies:
//   - the PostgreSQL adapter (encrypted payloads, see store.js),
//   - signing/cookie keys (env-supplied or generated + stored encrypted),
//   - account lookup bound to tenant memberships,
//   - the login/consent interaction (gateway API token + explicit consent,
//     CSRF-protected), which is also the approval-web login integration:
//     the same token+cookie pattern, and OAuth principals can be approvers
//     only through their own distinct credential, never the requesting one.
// Policy: authorization_code + refresh_token only, PKCE S256 required for
// every client, exact redirect URIs, refresh rotation on every use with
// oidc-provider's consumed-token reuse detection (grant revocation),
// revocation + introspection for a client's own tokens, resource indicator
// for the MCP endpoint, opaque access tokens validated against the database
// so revocation is immediate.
const crypto = require('node:crypto');
const { Provider } = require('oidc-provider');
const { generateKeyPair, exportJWK, calculateJwkThumbprint } = require('jose');
const { OAuthError, sha256Hex, validateRedirectUris } = require('./store');
const { GATEWAY_SCOPES, OAUTH_SCOPES } = require('./config');

const CSRF_COOKIE = 'mcp_bridge_oauth_csrf';
const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};
function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function parseCookies(req) {
  const cookies = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const index = part.indexOf('=');
    if (index > 0) cookies[part.slice(0, index).trim()] = part.slice(index + 1).trim();
  }
  return cookies;
}
function accountIdFor(tenantId, userId) { return `${tenantId}:${userId}`; }
function parseAccountId(accountId) {
  const match = /^([0-9a-f-]{36}):([0-9a-f-]{36})$/i.exec(String(accountId || ''));
  return match ? { tenantId: match[1], userId: match[2] } : null;
}

class EmbeddedAuthorizationServer {
  constructor(config, store, identity, { resource, now = () => new Date() } = {}) {
    this.config = config; this.store = store; this.identity = identity;
    this.resource = resource; this.now = now;
    this.provider = null; this.signingKeys = null;
  }
  async signingJwks() {
    if (this.config.signingKeysJson) {
      const parsed = JSON.parse(this.config.signingKeysJson);
      const keys = Array.isArray(parsed) ? parsed : parsed.keys;
      if (!Array.isArray(keys) || !keys.length) {
        throw new Error('MCP_BRIDGE_OAUTH_SIGNING_KEYS_JSON must contain a non-empty keys array of private JWKs.');
      }
      return keys;
    }
    const stored = await this.store.getProviderState('signing_keys');
    if (stored?.keys?.length) return stored.keys;
    const keys = [await this.generateSigningKey()];
    await this.store.setProviderState('signing_keys', { keys });
    return keys;
  }
  async generateSigningKey() {
    const { privateKey } = await generateKeyPair('RS256',
      { extractable: true, modulusLength: 2048 });
    const jwk = await exportJWK(privateKey);
    jwk.kid = await calculateJwkThumbprint(jwk);
    jwk.alg = 'RS256'; jwk.use = 'sig';
    return jwk;
  }
  // Rotation: prepend a fresh signing key; previous keys stay published for
  // verification until the operator removes them. Takes effect on restart
  // (documented), so a rotation is a deliberate operator action.
  async rotateSigningKey(actor) {
    if (this.config.signingKeysJson) {
      throw new OAuthError('INVALID_ARGUMENTS',
        'Signing keys are supplied by environment; rotate them there and restart.', 400);
    }
    const stored = await this.store.getProviderState('signing_keys');
    const keys = stored?.keys || await this.signingJwks();
    const fresh = await this.generateSigningKey();
    await this.store.setProviderState('signing_keys', { keys: [fresh, ...keys].slice(0, 4) });
    await this.store.audit(null, actor, actor?.tenantId || null, 'oauth.signing_key_rotated',
      'oauth_provider', fresh.kid, { retained_keys: Math.min(keys.length + 1, 4) });
    return { kid: fresh.kid, retained_keys: Math.min(keys.length + 1, 4), restart_required: true };
  }
  async cookieKeys() {
    if (this.config.cookieKeys?.length) return this.config.cookieKeys;
    const stored = await this.store.getProviderState('cookie_keys');
    if (stored?.keys?.length) return stored.keys;
    const keys = [crypto.randomBytes(32).toString('base64url')];
    await this.store.setProviderState('cookie_keys', { keys });
    return keys;
  }
  async init() {
    if (this.provider) return this.provider;
    const [jwks, cookieKeys] = [await this.signingJwks(), await this.cookieKeys()];
    this.signingKeys = jwks;
    const store = this.store; const identity = this.identity;
    const resource = this.resource; const config = this.config;
    const provider = new Provider(config.issuer, {
      adapter: (model) => store.adapter(model),
      clients: [],
      jwks: { keys: jwks },
      cookies: {
        keys: cookieKeys,
        long: { signed: true, httpOnly: true, sameSite: 'lax', path: '/' },
        short: { signed: true, httpOnly: true, sameSite: 'lax', path: '/' },
      },
      scopes: OAUTH_SCOPES,
      claims: {
        openid: ['sub'],
        profile: ['name', 'tenant_id', 'organization_slug', 'role'],
        email: ['email', 'email_verified'],
      },
      responseTypes: ['code'],
      grantTypes: ['authorization_code', 'refresh_token'],
      pkce: { required: () => true, methods: ['S256'] },
      rotateRefreshToken: () => true,
      // MCP OAuth clients request offline_access without prompt=consent,
      // which strict OIDC would strip. Our interaction always shows an
      // explicit consent screen naming offline access, so issue refresh
      // tokens to clients allowed the refresh_token grant after consent.
      issueRefreshToken: async (ctx, client) => client.grantTypeAllowed('refresh_token'),
      expiresWithSession: async () => false,
      ttl: {
        AccessToken: config.accessTokenTtlSec,
        AuthorizationCode: config.authorizationCodeTtlSec,
        RefreshToken: config.refreshTokenTtlSec,
        IdToken: 3600,
        Interaction: 600,
        Session: config.sessionTtlSec,
        Grant: config.refreshTokenTtlSec,
      },
      interactions: { url: (ctx, interaction) => `/interaction/${interaction.uid}` },
      features: {
        devInteractions: { enabled: false },
        revocation: {
          enabled: true,
          allowedPolicy: async (ctx, client, token) => token.clientId === client.clientId,
        },
        introspection: {
          enabled: true,
          allowedPolicy: async (ctx, client, token) => token.clientId === client.clientId,
        },
        resourceIndicators: {
          enabled: true,
          defaultResource: () => resource,
          getResourceServerInfo: async (ctx, requested) => {
            if (requested !== resource) {
              const error = new Error('Unknown resource indicator.');
              error.error = 'invalid_target';
              throw error;
            }
            return { scope: GATEWAY_SCOPES.join(' '), audience: resource,
              accessTokenTTL: config.accessTokenTtlSec };
          },
        },
        registration: { enabled: Boolean(config.dynamicRegistration) },
        registrationManagement: { enabled: false },
      },
      // Dynamic registration (when the operator enables it) is constrained
      // to the same client shape as admin-registered clients.
      extraClientMetadata: {
        properties: ['tenant_id'],
        validator: (ctx, key, value) => {
          if (key === 'tenant_id' && value !== undefined && value !== null &&
              typeof value !== 'string') throw new Error('tenant_id must be a string');
        },
      },
      async findAccount(ctx, sub) {
        const parsed = parseAccountId(sub);
        if (!parsed) return undefined;
        const row = await identity.membershipRow(store.database, parsed.tenantId, parsed.userId)
          .catch(() => null);
        if (!row || row.status !== 'active' || row.user_status !== 'active' ||
            row.organization_status !== 'active') return undefined;
        return {
          accountId: sub,
          async claims() {
            return { sub, email: row.email || undefined, email_verified: Boolean(row.email),
              name: row.display_name, tenant_id: parsed.tenantId,
              organization_slug: row.organization_slug, role: row.role };
          },
        };
      },
      renderError: async (ctx, out, error) => {
        ctx.type = 'html';
        ctx.body = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>mcp-bridge authorization error</title></head><body>
<h1>Authorization error</h1><p>${escapeHtml(out.error_description || out.error || 'Request failed.')}</p>
</body></html>`;
      },
    });
    provider.proxy = false;
    if (config.dynamicRegistration) {
      provider.on('registration_create.success', async (ctx, client) => {
        // Constrain dynamically registered clients after creation; anything
        // outside policy is deleted again before it can be used.
        try {
          validateRedirectUris(client.redirectUris);
          const grants = client.grantTypes || [];
          if (grants.some((g) => !['authorization_code', 'refresh_token'].includes(g))) {
            throw new Error('grant type not allowed');
          }
          if ((client.responseTypes || []).some((t) => t !== 'code')) {
            throw new Error('response type not allowed');
          }
          const scopes = String(client.scope || '').split(/\s+/).filter(Boolean);
          if (scopes.some((s) => !OAUTH_SCOPES.includes(s))) throw new Error('scope not allowed');
        } catch {
          await store.adapter('Client').destroy(client.clientId).catch(() => {});
          ctx.status = 400;
          ctx.body = { error: 'invalid_client_metadata',
            error_description: 'Client metadata is outside gateway policy.' };
        }
      });
    }
    this.provider = provider;
    this.callback = provider.callback();
    return provider;
  }
  // Validate an opaque access token against the database (immediate
  // revocation) and build the gateway principal.
  async authenticate(token) {
    const unauthorized = () => new OAuthError('UNAUTHORIZED', 'A valid Bearer <redacted> is required.', 401);
    const payload = await this.store.adapter('AccessToken').find(token);
    if (!payload || !payload.accountId || !payload.clientId) throw unauthorized();
    if (payload.exp && payload.exp * 1000 <= this.now().getTime()) throw unauthorized();
    const parsed = parseAccountId(payload.accountId);
    if (!parsed) throw unauthorized();
    const scopes = String(payload.scope || '').split(/\s+/).filter((s) => GATEWAY_SCOPES.includes(s));
    const synthetic = await this.store.syntheticToken({
      tenantId: parsed.tenantId, userId: parsed.userId,
      key: `embedded:${payload.grantId || payload.jti}:${payload.clientId}`,
      name: `oauth ${payload.clientId}`, scopes, serverRestrictions: null,
      expiresAt: payload.exp ? new Date(payload.exp * 1000) : null,
    });
    const principal = await this.identity.principalForUser(parsed.tenantId, parsed.userId, {
      scopes, tokenId: synthetic.id, tokenPrefix: synthetic.prefix, authMethod: 'oauth',
    });
    principal.oauth = { issuer: this.config.issuer, clientId: payload.clientId,
      grantId: payload.grantId || null, expiresAt: payload.exp || null };
    return principal;
  }
  // ---- login / consent interaction --------------------------------------
  async handleInteraction(req, res, uid, { readFormBody, secure }) {
    const provider = await this.init();
    let details;
    try { details = await provider.interactionDetails(req, res); }
    catch {
      res.writeHead(400, PAGE_HEADERS);
      return res.end('<!doctype html><html><body><h1>Authorization session expired</h1></body></html>');
    }
    if (details.uid !== uid) {
      res.writeHead(400, PAGE_HEADERS);
      return res.end('<!doctype html><html><body><h1>Authorization session mismatch</h1></body></html>');
    }
    const params = details.params || {};
    const requestedScopes = String(params.scope || '').split(/\s+/).filter(Boolean);
    if (req.method === 'GET') {
      const csrf = crypto.randomBytes(32).toString('base64url');
      const client = await this.store.adapter('Client').find(params.client_id).catch(() => null);
      const redirectHost = (() => { try { return new URL(params.redirect_uri).host; } catch { return 'unknown'; } })();
      const scopeItems = requestedScopes.map((s) =>
        `<li><code>${escapeHtml(s)}</code></li>`).join('') || '<li>(none)</li>';
      res.writeHead(200, { ...PAGE_HEADERS,
        'set-cookie': `${CSRF_COOKIE}=${csrf}; HttpOnly; SameSite=Strict; Path=/interaction; Max-Age=600${secure ? '; Secure' : ''}` });
      return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mcp-bridge authorization</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:40rem;padding:0 1rem;line-height:1.45}
input{padding:.45rem;width:min(32rem,90%)}button{margin-right:.5rem;padding:.45rem 1rem;cursor:pointer}
.card{border:1px solid #8884;border-radius:.5rem;padding:1rem}</style></head><body>
<h1>Authorize MCP client</h1>
<div class="card">
<p><strong>${escapeHtml(client?.client_name || params.client_id || 'Unknown client')}</strong>
(<code>${escapeHtml(params.client_id || '')}</code>) wants access to your mcp-bridge
organization. It will be redirected to <code>${escapeHtml(redirectHost)}</code>.</p>
<p>Requested scopes:</p><ul>${scopeItems}</ul>
<p>Sign in with your gateway API token. The token must already hold every
requested MCP scope; the grant can never exceed your role. Offline access
means the client receives a rotating refresh token.</p>
<form method="post" action="/interaction/${escapeHtml(uid)}">
<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
<label>API token <input name="token" type="password" autocomplete="off" required></label>
<p><button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny" formnovalidate>Deny</button></p>
</form></div></body></html>`);
    }
    if (req.method !== 'POST') {
      res.writeHead(405, PAGE_HEADERS);
      return res.end('<!doctype html><html><body><h1>Method not allowed</h1></body></html>');
    }
    // Login CSRF defenses: double-submit CSRF cookie (SameSite=Strict) plus
    // same-origin Origin check when the browser sends one.
    const form = await readFormBody(req);
    const cookies = parseCookies(req);
    const expected = cookies[CSRF_COOKIE] || '';
    const presented = String(form.csrf || '');
    const csrfOk = expected.length >= 32 && presented.length === expected.length &&
      crypto.timingSafeEqual(Buffer.from(sha256Hex(presented), 'hex'),
        Buffer.from(sha256Hex(expected), 'hex'));
    const origin = req.headers.origin;
    const originOk = !origin || origin === new URL(this.config.issuer).origin;
    if (!csrfOk || !originOk) {
      res.writeHead(403, PAGE_HEADERS);
      return res.end('<!doctype html><html><body><h1>Forbidden</h1><p>CSRF check failed.</p></body></html>');
    }
    if (form.decision === 'deny') {
      return provider.interactionFinished(req, res,
        { error: 'access_denied', error_description: 'The user denied the request.' },
        { mergeWithLastSubmission: false });
    }
    let actor;
    try {
      if (typeof form.token !== 'string' || !form.token || form.token.length > 4096) throw new Error('token');
      actor = await this.identity.authenticate(form.token);
    } catch {
      res.writeHead(401, PAGE_HEADERS);
      return res.end('<!doctype html><html><body><h1>Sign-in failed</h1><p>Invalid API token.</p></body></html>');
    }
    if (actor.mustRotate) {
      res.writeHead(403, PAGE_HEADERS);
      return res.end('<!doctype html><html><body><h1>Token rotation required</h1></body></html>');
    }
    const requestedMcpScopes = requestedScopes.filter((s) => GATEWAY_SCOPES.includes(s));
    const grantedMcpScopes = requestedMcpScopes.filter((s) => (actor.scopes || []).includes(s));
    if (!grantedMcpScopes.length) {
      res.writeHead(403, PAGE_HEADERS);
      return res.end(`<!doctype html><html><body><h1>Scope not held</h1>
<p>Your API token does not hold any of the requested MCP scopes, so no grant was created.</p></body></html>`);
    }
    const accountId = accountIdFor(actor.tenantId, actor.userId);
    const grant = new provider.Grant({ accountId, clientId: params.client_id });
    const oidcScopes = [...new Set(['openid',
      ...requestedScopes.filter((s) => ['profile', 'email', 'offline_access'].includes(s)),
      ...grantedMcpScopes])];
    grant.addOIDCScope(oidcScopes.join(' '));
    grant.addResourceScope(this.resource, grantedMcpScopes.join(' '));
    // Scopes the login token does not hold are explicitly rejected so the
    // provider issues a reduced-scope grant instead of re-prompting.
    const rejectedMcpScopes = requestedMcpScopes.filter((s) => !grantedMcpScopes.includes(s));
    if (rejectedMcpScopes.length) {
      grant.rejectOIDCScope(rejectedMcpScopes.join(' '));
      grant.rejectResourceScope(this.resource, rejectedMcpScopes.join(' '));
    }
    const grantId = await grant.save();
    await this.store.audit(null, actor, actor.tenantId, 'oauth.grant_consented', 'oauth_grant',
      grantId, { client_id: params.client_id, scopes: grantedMcpScopes,
        offline_access: requestedScopes.includes('offline_access') });
    return provider.interactionFinished(req, res,
      { login: { accountId }, consent: { grantId } }, { mergeWithLastSubmission: false });
  }
}

module.exports = { EmbeddedAuthorizationServer, parseAccountId, accountIdFor, PAGE_HEADERS, escapeHtml, parseCookies };
