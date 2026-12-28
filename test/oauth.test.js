'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const net = require('node:net');
const { PGlite } = require('@electric-sql/pglite');
const { SignJWT, generateKeyPair, exportJWK } = require('jose');
const { migrate } = require('../src/foundation/migrations');
const { AuditService } = require('../src/foundation/repositories');
const { SecretCipher } = require('../src/foundation/secrets');
const { IdentityService } = require('../src/identity/service');
const { ApprovalService } = require('../src/approvals/service');
const { normalizeOAuthConfig } = require('../src/oauth/config');
const { OAuthStore } = require('../src/oauth/store');
const { UpstreamCredentialVault, validateUpstreamMetadata } = require('../src/oauth/vault');
const { createGateway } = require('../src/server');

class PGliteDatabase {
  constructor(db) { this.db = db; }
  async query(text, params = []) { return this.db.query(text, params); }
  async exec(sql) { return this.db.exec(sql); }
  async transaction(callback) {
    return this.db.transaction(async (tx) => callback({
      query: (text, params = []) => tx.query(text, params),
      exec: (sql) => tx.exec(sql),
    }));
  }
  async close() { await this.db.close(); }
}
const listen = (s, port = 0) => new Promise((r) => s.listen(port, '127.0.0.1', () => r(s.address().port)));
const close = (s) => new Promise((r) => { s.closeAllConnections?.(); s.close(() => r()); });
async function freePort() {
  const server = net.createServer();
  const port = await listen(server);
  await close(server);
  return port;
}
function cookieJar() {
  const jar = new Map();
  return {
    absorb(res) {
      for (const cookie of res.headers.getSetCookie?.() || []) {
        const [pair] = cookie.split(';');
        const index = pair.indexOf('=');
        if (index > 0) jar.set(pair.slice(0, index), pair.slice(index + 1));
      }
    },
    header() { return [...jar].map(([k, v]) => `${k}=${v}`).join('; '); },
    get(name) { return jar.get(name); },
  };
}
async function rawRequest(url, { method = 'GET', headers = {}, body, jar } = {}) {
  const res = await fetch(url, { method, redirect: 'manual',
    headers: { ...(jar ? { cookie: jar.header() } : {}), ...headers }, body });
  jar?.absorb(res);
  const text = await res.text();
  let parsed = null;
  try { parsed = text ? JSON.parse(text) : null; } catch { parsed = { raw: text }; }
  return { status: res.status, headers: res.headers, body: parsed, text };
}
const form = (values) => ({ 'content-type': 'application/x-www-form-urlencoded' });
const rpc = (base, method, params, headers = {}) => rawRequest(`${base}/mcp`, {
  method: 'POST', headers: { 'content-type': 'application/json', ...headers },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
});
const bearer = (token) => ({ authorization: `Bearer ${token}` });

async function makeFoundation() {
  const database = new PGliteDatabase(await PGlite.create());
  assert.deepEqual((await migrate(database)).newlyApplied, [1, 2, 3, 4, 5, 6]);
  const keyring = { activeKeyId: 'test', keys: new Map([['test', crypto.randomBytes(32)]]) };
  const cipher = new SecretCipher(keyring);
  const audit = new AuditService(database, { signingKey: crypto.randomBytes(32) });
  const identity = new IdentityService(database, audit);
  const approvals = new ApprovalService(database, audit, {});
  const oauthStore = new OAuthStore(database, cipher, audit, identity);
  const vault = new UpstreamCredentialVault(oauthStore, {});
  return { database, cipher, audit, identity, approvals, oauthStore, vault,
    foundation: { mode: 'product', identity, approvals, audit, oauthStore, vault,
      logger: { error() {}, info() {} },
      readiness: async () => ({ ok: true, mode: 'product', database: 'ok' }) } };
}

test('stage 4 embedded authorization server: PKCE, exact redirect, login CSRF, consent, rotation, reuse, revocation', async () => {
  const env = await makeFoundation();
  const port = await freePort();
  const publicUrl = `http://127.0.0.1:${port}`;
  const oauth = normalizeOAuthConfig({ mode: 'embedded', publicUrl,
    embedded: { dynamicRegistration: true } });
  let gateway;
  try {
    const boot = await env.identity.bootstrap({ slug: 'acme', name: 'Acme', email: 'owner@acme.test' });
    const owner = await env.identity.authenticate(boot.token);
    const memberUser = await env.identity.createUser(owner, { email: 'member@acme.test', role: 'member' });
    await env.identity.setGrant(owner, { serverId: 'docs', subjectType: 'role', subjectId: 'member' });
    const memberToken = await env.identity.createToken(owner, { userId: memberUser.user.id,
      name: 'member', scopes: ['mcp:read', 'mcp:call', 'mcp:write:request'] });
    const readOnlyToken = await env.identity.createToken(owner, { userId: memberUser.user.id,
      name: 'reader', scopes: ['mcp:read'] });
    const created = await env.oauthStore.createClient(owner, {
      clientId: 'chat-client', name: 'Chat Client',
      redirectUris: ['http://127.0.0.1:9999/cb'],
      scopes: ['openid', 'offline_access', 'mcp:read', 'mcp:call'],
      tokenEndpointAuthMethod: 'none' });
    assert.equal(created.client.client_id, 'chat-client');
    await assert.rejects(() => env.oauthStore.createClient(owner, {
      clientId: 'evil', redirectUris: ['https://*.example.com/cb'] }), /wildcard/);
    await assert.rejects(() => env.oauthStore.createClient(owner, {
      clientId: 'evil2', redirectUris: ['http://example.com/cb'] }), /https/);

    gateway = createGateway({ allowPrivateEndpoints: true, rateLimitMax: 10000,
      foundation: env.foundation, oauth,
      servers: [{ id: 'docs', endpoint: 'https://docs.example.com/mcp' }] });
    await gateway.ready();
    await listen(gateway.server, port);
    const base = publicUrl;

    const protectedResource = await rawRequest(`${base}/.well-known/oauth-protected-resource`);
    assert.equal(protectedResource.status, 200);
    assert.equal(protectedResource.body.resource, `${base}/mcp`);
    assert.deepEqual(protectedResource.body.authorization_servers, [base]);
    const discovery = await rawRequest(`${base}/.well-known/openid-configuration`);
    assert.equal(discovery.body.issuer, base);
    assert.deepEqual(discovery.body.code_challenge_methods_supported, ['S256']);
    const asMetadata = await rawRequest(`${base}/.well-known/oauth-authorization-server`);
    assert.equal(asMetadata.body.authorization_endpoint, `${base}/auth`);
    assert.equal(asMetadata.body.registration_endpoint, `${base}/reg`);
    const unauthenticated = await rpc(base, 'initialize', { protocolVersion: '2025-06-18' });
    assert.equal(unauthenticated.status, 401);
    assert.match(unauthenticated.headers.get('www-authenticate'),
      /resource_metadata=".*oauth-protected-resource"/);

    // Dynamic registration constrained to gateway policy.
    const registered = await rawRequest(`${base}/reg`, { method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ client_name: 'Dynamic', redirect_uris: ['http://127.0.0.1:8888/cb'],
        grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'],
        token_endpoint_auth_method: 'none', scope: 'openid offline_access mcp:read' }) });
    assert.equal(registered.status, 201, registered.text);
    const evilRegistration = await rawRequest(`${base}/reg`, { method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['https://evil.example.com/cb'],
        grant_types: ['authorization_code', 'client_credentials'], response_types: ['code'],
        token_endpoint_auth_method: 'none', scope: 'openid admin:users' }) });
    assert.ok(evilRegistration.status >= 400, evilRegistration.text);

    const verifier = crypto.randomBytes(48).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    const authorizeUrl = (overrides = {}) => {
      const params = new URLSearchParams({
        response_type: 'code', client_id: 'chat-client',
        redirect_uri: 'http://127.0.0.1:9999/cb',
        scope: 'openid offline_access mcp:read mcp:call',
        state: 'state-123', nonce: 'nonce-123',
        code_challenge: challenge, code_challenge_method: 'S256',
        resource: `${base}/mcp`, ...overrides });
      return `${base}/auth?${params}`;
    };
    // Exact redirect: an unregistered redirect_uri never receives a redirect.
    const badRedirect = await rawRequest(authorizeUrl({ redirect_uri: 'http://127.0.0.1:9999/evil' }));
    assert.ok(badRedirect.status >= 400);
    assert.ok(!String(badRedirect.headers.get('location') || '').includes('/evil'));
    // PKCE is required.
    const noPkceParams = new URLSearchParams({ response_type: 'code', client_id: 'chat-client',
      redirect_uri: 'http://127.0.0.1:9999/cb', scope: 'openid mcp:read', state: 's' });
    const noPkce = await rawRequest(`${base}/auth?${noPkceParams}`);
    assert.ok(noPkce.status >= 400 || String(noPkce.headers.get('location') || '').includes('error'));

    async function fullFlow(token) {
      const jar = cookieJar();
      let res = await rawRequest(authorizeUrl(), { jar });
      assert.equal(res.status, 303, res.text + ' loc=' + res.headers.get('location'));
      const interactionPath = res.headers.get('location');
      assert.match(interactionPath, /^\/interaction\//);
      res = await rawRequest(new URL(interactionPath, base), { jar });
      assert.equal(res.status, 200, res.text);
      const csrf = /name="csrf" value="([^"]+)"/.exec(res.text)[1];
      // Login CSRF: missing CSRF token and cross-site Origin are rejected.
      const csrfAttack = await rawRequest(new URL(interactionPath, base), { method: 'POST', jar,
        headers: form(), body: new URLSearchParams({ token, decision: 'approve' }) });
      assert.equal(csrfAttack.status, 403);
      const originAttack = await rawRequest(new URL(interactionPath, base), { method: 'POST', jar,
        headers: { ...form(), origin: 'https://evil.example.com' },
        body: new URLSearchParams({ token, csrf, decision: 'approve' }) });
      assert.equal(originAttack.status, 403);
      res = await rawRequest(new URL(interactionPath, base), { method: 'POST', jar,
        headers: { ...form(), origin: base },
        body: new URLSearchParams({ token, csrf, decision: 'approve' }) });
      assert.equal(res.status, 303, res.text);
      for (let hop = 0; hop < 8; hop += 1) {
        const location = res.headers.get('location');
        if (location.startsWith('http://127.0.0.1:9999/cb')) {
          const callback = new URL(location);
          assert.equal(callback.searchParams.get('state'), 'state-123');
          return callback.searchParams.get('code');
        }
        res = await rawRequest(new URL(location, base), { jar });
        if (res.status === 200 && location.startsWith('/interaction/')) {
          // A second consent interaction: approve it the same way.
          const csrf2 = /name="csrf" value="([^"]+)"/.exec(res.text)[1];
          res = await rawRequest(new URL(location, base), { method: 'POST', jar,
            headers: { ...form(), origin: base },
            body: new URLSearchParams({ token, csrf: csrf2, decision: 'approve' }) });
        }
        assert.equal(res.status, 303, res.text);
      }
      throw new Error('authorization flow did not reach the redirect URI');
    }
    const code = await fullFlow(memberToken.token);
    const tokenRequest = (body) => rawRequest(`${base}/token`, { method: 'POST',
      headers: form(), body: new URLSearchParams(body) });
    const wrongVerifier = await tokenRequest({ grant_type: 'authorization_code', code,
      redirect_uri: 'http://127.0.0.1:9999/cb', client_id: 'chat-client',
      code_verifier: crypto.randomBytes(48).toString('base64url') });
    assert.ok(wrongVerifier.status >= 400);
    const tokens = await tokenRequest({ grant_type: 'authorization_code', code,
      redirect_uri: 'http://127.0.0.1:9999/cb', client_id: 'chat-client', code_verifier: verifier });
    // Note: oidc-provider may consume the code on the failed attempt; if so
    // this asserts the safer behavior and the flow is repeated below.
    let accessToken; let refreshToken; let usedCode = code;
    if (tokens.status === 200) {
      ({ access_token: accessToken, refresh_token: refreshToken } = tokens.body);
    } else {
      const code2 = await fullFlow(memberToken.token); usedCode = code2;
      const tokens2 = await tokenRequest({ grant_type: 'authorization_code', code: code2,
        redirect_uri: 'http://127.0.0.1:9999/cb', client_id: 'chat-client', code_verifier: verifier });
      assert.equal(tokens2.status, 200, tokens2.text);
      ({ access_token: accessToken, refresh_token: refreshToken } = tokens2.body);
    }
    assert.ok(accessToken && refreshToken);

    // The OAuth access token drives MCP with the consenting user's tenant.
    const init = await rpc(base, 'initialize', { protocolVersion: '2025-06-18' }, bearer(accessToken));
    assert.equal(init.status, 200, init.text);
    const sessionHeaders = { ...bearer(accessToken),
      'mcp-session-id': init.headers.get('mcp-session-id') };
    const tools = await rpc(base, 'tools/list', {}, sessionHeaders);
    assert.equal(tools.status, 200);
    assert.ok(tools.body.result.tools.length >= 10);
    const me = await rawRequest(`${base}/api/v1/me`, { headers: bearer(accessToken) });
    assert.equal(me.body.user_id, memberUser.user.id);
    assert.equal(me.body.tenant_id, owner.tenantId);

    // Introspection: own client only.
    const introspect = await rawRequest(`${base}/token/introspection`, { method: 'POST',
      headers: form(), body: new URLSearchParams({ token: accessToken, client_id: 'chat-client' }) });
    assert.equal(introspect.body.active, true, introspect.text);

    // Authorization code replay fails and revokes the grant it issued.
    const codeReplay = await tokenRequest({ grant_type: 'authorization_code', code: usedCode,
      redirect_uri: 'http://127.0.0.1:9999/cb', client_id: 'chat-client', code_verifier: verifier });
    assert.ok(codeReplay.status >= 400, 'authorization code replay must fail');
    const afterCodeReplay = await rpc(base, 'initialize', { protocolVersion: '2025-06-18' },
      bearer(accessToken));
    assert.equal(afterCodeReplay.status, 401, 'code replay revokes issued tokens');
    const freshCode = await fullFlow(memberToken.token);
    const freshTokens = await tokenRequest({ grant_type: 'authorization_code', code: freshCode,
      redirect_uri: 'http://127.0.0.1:9999/cb', client_id: 'chat-client', code_verifier: verifier });
    assert.equal(freshTokens.status, 200, freshTokens.text);
    accessToken = freshTokens.body.access_token;
    refreshToken = freshTokens.body.refresh_token;

    // Refresh rotation on every use; reuse of the consumed token revokes
    // the whole grant.
    const refreshed = await tokenRequest({ grant_type: 'refresh_token',
      refresh_token: refreshToken, client_id: 'chat-client' });
    assert.equal(refreshed.status, 200, refreshed.text);
    assert.notEqual(refreshed.body.refresh_token, refreshToken);
    const reuse = await tokenRequest({ grant_type: 'refresh_token',
      refresh_token: refreshToken, client_id: 'chat-client' });
    assert.ok(reuse.status >= 400, 'refresh token reuse must fail');
    const afterReuse = await tokenRequest({ grant_type: 'refresh_token',
      refresh_token: refreshed.body.refresh_token, client_id: 'chat-client' });
    assert.ok(afterReuse.status >= 400, 'grant must be revoked after refresh reuse');
    const revokedAccess = await rpc(base, 'initialize', { protocolVersion: '2025-06-18' },
      bearer(refreshed.body.access_token));
    assert.equal(revokedAccess.status, 401);

    // Scope cap: a read-only login token cannot grant mcp:call.
    const readCode = await fullFlow(readOnlyToken.token);
    const readTokens = await tokenRequest({ grant_type: 'authorization_code', code: readCode,
      redirect_uri: 'http://127.0.0.1:9999/cb', client_id: 'chat-client', code_verifier: verifier });
    assert.equal(readTokens.status, 200, readTokens.text);
    assert.ok(!String(readTokens.body.scope).includes('mcp:call'));
    const readInit = await rpc(base, 'initialize', { protocolVersion: '2025-06-18' },
      bearer(readTokens.body.access_token));
    const readSession = { ...bearer(readTokens.body.access_token),
      'mcp-session-id': readInit.headers.get('mcp-session-id') };
    const deniedCall = await rpc(base, 'tools/call',
      { name: 'call_tool', arguments: { server_id: 'docs', tool_name: 'x', arguments: {} } },
      readSession);
    assert.equal(deniedCall.body.result.isError, true);

    // Revocation endpoint kills the access token immediately.
    const revoke = await rawRequest(`${base}/token/revocation`, { method: 'POST', headers: form(),
      body: new URLSearchParams({ token: readTokens.body.access_token, client_id: 'chat-client' }) });
    assert.equal(revoke.status, 200, revoke.text);
    const afterRevoke = await rpc(base, 'initialize', { protocolVersion: '2025-06-18' },
      bearer(readTokens.body.access_token));
    assert.equal(afterRevoke.status, 401);

    // Secret leakage: stored model payloads are ciphertext; client list has
    // no secret material.
    const { rows } = await env.database.query('SELECT ciphertext FROM oidc_models');
    const blob = Buffer.concat(rows.map((r) => Buffer.from(r.ciphertext))).toString('latin1');
    assert.ok(!blob.includes(accessToken) && !blob.includes(refreshToken));
    const clients = await env.oauthStore.listClients(owner);
    assert.ok(!JSON.stringify(clients).includes('client_secret'));
  } finally {
    if (gateway) await close(gateway.server);
    await env.database.close();
  }
});

test('stage 4 external OIDC resource server: issuer/audience/signature/expiry, mapping, revocation policy', async () => {
  const env = await makeFoundation();
  const { privateKey, publicKey } = await generateKeyPair('RS256',
    { extractable: true, modulusLength: 2048 });
  const jwk = await exportJWK(publicKey); jwk.kid = 'idp-1'; jwk.alg = 'RS256'; jwk.use = 'sig';
  const { privateKey: rogueKey } = await generateKeyPair('RS256',
    { extractable: true, modulusLength: 2048 });
  let idpPort;
  let crossOriginJwks = false;
  const idp = http.createServer((req, res) => {
    const issuer = `http://127.0.0.1:${idpPort}`;
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url === '/.well-known/openid-configuration') {
      return res.end(JSON.stringify({ issuer,
        authorization_endpoint: `${issuer}/auth`, token_endpoint: `${issuer}/token`,
        jwks_uri: crossOriginJwks ? 'https://keys.evil.example.com/jwks' : `${issuer}/jwks`,
        response_types_supported: ['code'], subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256'] }));
    }
    if (req.url === '/jwks') return res.end(JSON.stringify({ keys: [jwk] }));
    res.writeHead(404); return res.end('{}');
  });
  idpPort = await listen(idp);
  const issuer = `http://127.0.0.1:${idpPort}`;
  const port = await freePort();
  const publicUrl = `http://127.0.0.1:${port}`;
  const oauth = normalizeOAuthConfig({ mode: 'external', publicUrl,
    external: { issuer, audience: `${publicUrl}/mcp`,
      scopeMap: { 'gateway.read': 'mcp:read', 'gateway.call': 'mcp:call' } } });
  let gateway;
  try {
    const boot = await env.identity.bootstrap({ slug: 'acme', name: 'Acme', email: 'owner@acme.test' });
    const owner = await env.identity.authenticate(boot.token);
    const memberUser = await env.identity.createUser(owner, { email: 'member@acme.test', role: 'member' });
    await env.oauthStore.mapExternalIdentity(owner, { issuer, subject: 'ext-user-1',
      userId: memberUser.user.id, scopes: ['mcp:read', 'mcp:call'] });
    gateway = createGateway({ allowPrivateEndpoints: true, rateLimitMax: 10000,
      foundation: env.foundation, oauth, servers: [] });
    await gateway.ready();
    await listen(gateway.server, port);
    const base = publicUrl;
    const sign = async (claims = {}, key = privateKey) => new SignJWT({
      scope: 'gateway.read gateway.call', azp: 'chatgpt', jti: crypto.randomUUID(), ...claims })
      .setProtectedHeader({ alg: 'RS256', kid: 'idp-1' })
      .setIssuer(claims.iss || issuer).setAudience(claims.aud || `${base}/mcp`)
      .setSubject(claims.sub || 'ext-user-1')
      .setIssuedAt(claims.iat || Math.floor(Date.now() / 1000))
      .setExpirationTime(claims.exp || Math.floor(Date.now() / 1000) + 600)
      .sign(key);
    const initWith = async (token) => rpc(base, 'initialize', { protocolVersion: '2025-06-18' }, bearer(token));

    const valid = await sign();
    assert.equal((await initWith(valid)).status, 200);
    const me = await rawRequest(`${base}/api/v1/me`, { headers: bearer(valid) });
    assert.equal(me.body.user_id, memberUser.user.id);
    assert.deepEqual(me.body.scopes.sort(), ['mcp:call', 'mcp:read']);
    assert.equal((await initWith(await sign({ aud: 'https://other.example.com/mcp' }))).status, 401,
      'wrong audience rejected');
    assert.equal((await initWith(await sign({ iss: 'https://evil.example.com' }))).status, 401,
      'wrong issuer rejected');
    assert.equal((await initWith(await sign({
      iat: Math.floor(Date.now() / 1000) - 7200, exp: Math.floor(Date.now() / 1000) - 3600 }))).status, 401,
      'expired rejected');
    assert.equal((await initWith(await sign({}, rogueKey))).status, 401, 'bad signature rejected');
    assert.equal((await initWith(await sign({ sub: 'unmapped-user' }))).status, 401,
      'unmapped subject has no authority');
    assert.equal((await initWith(await sign({
      iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 7200 }))).status, 401,
      'over-long token lifetime rejected by revocation policy');
    // Denylist revocation is immediate.
    const jti = crypto.randomUUID();
    const doomed = await sign({ jti });
    assert.equal((await initWith(doomed)).status, 200);
    await env.oauthStore.revokeExternalToken(owner, { issuer, jti, reason: 'test' });
    assert.equal((await initWith(doomed)).status, 401, 'denylisted jti rejected');
    // Deleting the mapping revokes every token for the subject.
    await env.oauthStore.deleteExternalIdentity(owner, { issuer, subject: 'ext-user-1' });
    assert.equal((await initWith(valid)).status, 401, 'mapping deletion revokes access');
    await env.oauthStore.mapExternalIdentity(owner, { issuer, subject: 'ext-user-1',
      userId: memberUser.user.id, scopes: ['mcp:read'] });
    const readOnly = await sign();
    const readMe = await rawRequest(`${base}/api/v1/me`, { headers: bearer(readOnly) });
    assert.deepEqual(readMe.body.scopes, ['mcp:read'], 'mapping scopes cap token scopes');
    // Cross-origin JWKS in discovery is rejected (origin pinning).
    crossOriginJwks = true;
    gateway.oauth.externalVerifier.discovery = null;
    gateway.oauth.externalVerifier.discoveryAt = 0;
    assert.equal((await initWith(await sign())).status, 502,
      'cross-origin JWKS origin must be allowlisted explicitly');
    crossOriginJwks = false;
  } finally {
    if (gateway) await close(gateway.server);
    await close(idp);
    await env.database.close();
  }
});

test('stage 4 upstream credential vault: per-user OAuth, browser callback CSRF, refresh race, cross-tenant isolation', async () => {
  const env = await makeFoundation();
  // Mock upstream authorization server + MCP server.
  const codes = new Map();
  const refreshTokens = new Map();
  let refreshCalls = 0;
  let revokeCalls = 0;
  const upstreamAuth = [];
  let asPort;
  const as = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const issuer = `http://127.0.0.1:${asPort}`;
    const json = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === '/.well-known/oauth-authorization-server') {
      return json(200, { issuer, authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`, revocation_endpoint: `${issuer}/revoke`,
        jwks_uri: `${issuer}/jwks`, code_challenge_methods_supported: ['S256'],
        grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
        response_types_supported: ['code'],
        token_endpoint_auth_methods_supported: ['client_secret_basic', 'none'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256'] });
    }
    if (url.pathname === '/authorize') {
      const code = crypto.randomBytes(16).toString('base64url');
      codes.set(code, { challenge: url.searchParams.get('code_challenge'),
        nonce: url.searchParams.get('nonce'), redirectUri: url.searchParams.get('redirect_uri'),
        clientId: url.searchParams.get('client_id') });
      const redirect = new URL(url.searchParams.get('redirect_uri'));
      redirect.searchParams.set('code', code);
      redirect.searchParams.set('state', url.searchParams.get('state'));
      redirect.searchParams.set('iss', issuer);
      res.writeHead(303, { location: redirect.href });
      return res.end();
    }
    const chunks = []; for await (const c of req) chunks.push(c);
    const params = new URLSearchParams(Buffer.concat(chunks).toString());
    if (url.pathname === '/revoke') { revokeCalls += 1; return json(200, {}); }
    if (url.pathname === '/token') {
      const grant = params.get('grant_type');
      if (grant === 'authorization_code') {
        const record = codes.get(params.get('code'));
        if (!record) return json(400, { error: 'invalid_grant' });
        codes.delete(params.get('code'));
        const challenge = crypto.createHash('sha256')
          .update(params.get('code_verifier') || '').digest('base64url');
        if (challenge !== record.challenge) return json(400, { error: 'invalid_grant' });
        if (params.get('redirect_uri') !== record.redirectUri) return json(400, { error: 'invalid_grant' });
        const refresh = `rt-${crypto.randomBytes(12).toString('base64url')}`;
        refreshTokens.set(refresh, { clientId: record.clientId });
        return json(200, { access_token: `at-user-${crypto.randomBytes(6).toString('hex')}`,
          token_type: 'Bearer', expires_in: 3600, refresh_token: refresh, scope: 'docs.read' });
      }
      if (grant === 'refresh_token') {
        refreshCalls += 1;
        await new Promise((r) => setTimeout(r, 80));
        const presented = params.get('refresh_token');
        if (!refreshTokens.has(presented)) return json(400, { error: 'invalid_grant' });
        refreshTokens.delete(presented);
        const refresh = `rt-${crypto.randomBytes(12).toString('base64url')}`;
        refreshTokens.set(refresh, {});
        return json(200, { access_token: `at-refreshed-${crypto.randomBytes(6).toString('hex')}`,
          token_type: 'Bearer', expires_in: 3600, refresh_token: refresh });
      }
      if (grant === 'client_credentials') {
        return json(200, { access_token: 'at-service', token_type: 'Bearer', expires_in: 3600 });
      }
      return json(400, { error: 'unsupported_grant_type' });
    }
    return json(404, {});
  });
  asPort = await listen(as);
  const issuer = `http://127.0.0.1:${asPort}`;
  const mcpUpstream = http.createServer(async (req, res) => {
    upstreamAuth.push(req.headers.authorization || null);
    const chunks = []; for await (const c of req) chunks.push(c);
    const payload = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    if (payload.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    let result;
    if (payload.method === 'initialize') {
      result = { protocolVersion: payload.params.protocolVersion, capabilities: { tools: {} },
        serverInfo: { name: 'docs', version: '1' } };
    } else if (payload.method === 'tools/list') {
      result = { tools: [{ name: 'search_docs', description: 'Search',
        inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] };
    } else if (payload.method === 'tools/call') {
      result = { content: [{ type: 'text', text: 'ok' }], isError: false };
    } else {
      res.writeHead(400, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ jsonrpc: '2.0', id: payload.id, error: { code: -32601, message: 'no' } }));
    }
    res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'docs-session' });
    return res.end(JSON.stringify({ jsonrpc: '2.0', id: payload.id, result }));
  });
  const mcpPort = await listen(mcpUpstream);
  const port = await freePort();
  const publicUrl = `http://127.0.0.1:${port}`;
  const oauth = normalizeOAuthConfig({ mode: 'embedded', publicUrl, embedded: {} });
  let gateway;
  try {
    const boot = await env.identity.bootstrap({ slug: 'acme', name: 'Acme', email: 'owner@acme.test' });
    const owner = await env.identity.authenticate(boot.token);
    const aliceUser = await env.identity.createUser(owner, { email: 'alice@acme.test', role: 'member' });
    const bobUser = await env.identity.createUser(owner, { email: 'bob@acme.test', role: 'member' });
    await env.identity.setGrant(owner, { serverId: 'docs', subjectType: 'role', subjectId: 'member' });
    const aliceToken = await env.identity.createToken(owner, { userId: aliceUser.user.id,
      name: 'alice', scopes: ['mcp:read', 'mcp:call', 'mcp:write:request'] });
    const bobToken = await env.identity.createToken(owner, { userId: bobUser.user.id,
      name: 'bob', scopes: ['mcp:read', 'mcp:call', 'mcp:write:request'] });
    const alice = await env.identity.authenticate(aliceToken.token);
    const bob = await env.identity.authenticate(bobToken.token);
    const other = await env.identity.createOrganization({ system: true },
      { slug: 'other', name: 'Other', ownerEmail: 'owner@other.test' });
    const otherOwner = await env.identity.authenticate(other.token);

    // Alice creates her own upstream OAuth credential (write-only secret).
    const credential = await env.vault.createCredential(alice, {
      serverId: 'docs', ownerType: 'user', name: 'Alice docs',
      metadata: { issuer, client_id: 'docs-client', scopes: ['docs.read'] },
      secret: { client_secret: 'alice-client-secret' } });
    assert.equal(credential.status, 'needs_reauth');
    assert.ok(!JSON.stringify(credential).includes('alice-client-secret'));
    // Bob cannot create a service credential; cross-tenant listing is empty.
    await assert.rejects(() => env.vault.createCredential(bob, {
      serverId: 'docs', ownerType: 'service',
      metadata: { issuer, client_id: 'x' }, secret: {} }), /admin/);
    assert.deepEqual(await env.vault.listCredentials(otherOwner), []);
    assert.equal(await env.vault.resolveCredential(otherOwner, 'docs'), null);
    // Metadata pinning unit checks: cross-origin token endpoint rejected
    // unless the exact origin was admin-approved.
    assert.throws(() => validateUpstreamMetadata(
      { issuer: 'https://as.example.com', token_endpoint: 'https://evil.example.com/token',
        authorization_endpoint: 'https://as.example.com/authorize' },
      { issuer: 'https://as.example.com' }), /cross-origin/);
    assert.equal(validateUpstreamMetadata(
      { issuer: 'https://as.example.com', token_endpoint: 'https://evil.example.com/token' },
      { issuer: 'https://as.example.com', approved_endpoint_origins: ['https://evil.example.com'] })
      .token_endpoint, 'https://evil.example.com/token');
    assert.throws(() => validateUpstreamMetadata(
      { issuer: 'https://other.example.com', token_endpoint: 'https://other.example.com/token' },
      { issuer: 'https://as.example.com' }), /issuer mismatch/);

    gateway = createGateway({ allowPrivateEndpoints: true, rateLimitMax: 10000,
      foundation: env.foundation, oauth,
      servers: [{ id: 'docs', endpoint: `http://127.0.0.1:${mcpPort}/mcp`,
        headers: { authorization: 'Bearer <redacted>' },
        oauth: { issuer, clientId: 'shared-client', clientSecret: 'shared-secret',
          grantType: 'client_credentials' } }] });
    await gateway.ready();
    await listen(gateway.server, port);
    const base = publicUrl;

    // Browser flow: start page CSRF, then redirect chain through upstream AS
    // back to the gateway callback bound to the starting browser.
    const jar = cookieJar();
    let res = await rawRequest(`${base}/oauth/upstream/start?server_id=docs`, { jar });
    assert.equal(res.status, 200, res.text);
    const csrf = /name="csrf" value="([^"]+)"/.exec(res.text)[1];
    const csrfAttack = await rawRequest(`${base}/oauth/upstream/start`, { method: 'POST', jar,
      headers: form(), body: new URLSearchParams({ server_id: 'docs', token: aliceToken.token }) });
    assert.equal(csrfAttack.status, 403);
    res = await rawRequest(`${base}/oauth/upstream/start`, { method: 'POST', jar,
      headers: { ...form(), origin: base },
      body: new URLSearchParams({ server_id: 'docs', token: aliceToken.token, csrf }) });
    assert.equal(res.status, 303, res.text);
    const authorizeLocation = res.headers.get('location');
    assert.ok(authorizeLocation.startsWith(`${issuer}/authorize`));
    assert.match(authorizeLocation, /code_challenge_method=S256/);
    assert.match(authorizeLocation, /nonce=/);
    // Callback without the browser binding cookie fails (login CSRF).
    const asRedirect = await rawRequest(authorizeLocation, {});
    const callbackUrl = asRedirect.headers.get('location');
    assert.ok(callbackUrl.startsWith(`${base}/oauth/upstream/callback`));
    const unbound = await rawRequest(callbackUrl, {});
    assert.equal(unbound.status, 401);
    // The flow was consumed by the unbound attempt; start a fresh one.
    res = await rawRequest(`${base}/oauth/upstream/start?server_id=docs`, { jar });
    const csrf2 = /name="csrf" value="([^"]+)"/.exec(res.text)[1];
    res = await rawRequest(`${base}/oauth/upstream/start`, { method: 'POST', jar,
      headers: { ...form(), origin: base },
      body: new URLSearchParams({ server_id: 'docs', token: aliceToken.token, csrf: csrf2 }) });
    const asRedirect2 = await rawRequest(res.headers.get('location'), {});
    const callback2 = asRedirect2.headers.get('location');
    const completed = await rawRequest(callback2, { jar });
    assert.equal(completed.status, 200, completed.text);
    assert.match(completed.text, /authorized/);
    // State replay: the same callback cannot be used twice.
    const replay = await rawRequest(callback2, { jar });
    assert.equal(replay.status, 401);

    // Alice's MCP calls carry her own upstream token, never the shared one.
    const initAlice = await rpc(base, 'initialize', { protocolVersion: '2025-06-18' }, bearer(aliceToken.token));
    const aliceSession = { ...bearer(aliceToken.token),
      'mcp-session-id': initAlice.headers.get('mcp-session-id') };
    const search = await rpc(base, 'tools/call',
      { name: 'search_tools', arguments: { query: 'search' } }, aliceSession);
    assert.equal(search.body.result.isError, false, JSON.stringify(search.body));
    assert.ok(upstreamAuth.some((h) => h && h.startsWith('Bearer at-user-')));
    assert.ok(!upstreamAuth.includes('Bearer <redacted>'));
    assert.ok(!upstreamAuth.includes('Bearer at-service'));

    // Bob has no credential: shared config credential must not be used.
    const initBob = await rpc(base, 'initialize', { protocolVersion: '2025-06-18' }, bearer(bobToken.token));
    const bobSession = { ...bearer(bobToken.token),
      'mcp-session-id': initBob.headers.get('mcp-session-id') };
    const bobSearch = await rpc(base, 'tools/call',
      { name: 'search_tools', arguments: { query: 'search' } }, bobSession);
    assert.equal(bobSearch.body.result.structuredContent.results.length, 0,
      'bob must not reach docs with alice or shared credentials');

    // Refresh race: expire Alice's access token, then race parallel calls;
    // exactly one upstream refresh may happen for the rotating token.
    const row = await env.vault.resolveCredential(alice, 'docs');
    const secret = env.vault.decryptSecret(row);
    const expired = env.vault.encryptSecret(row.tenant_id, row.id,
      { ...secret, expires_at: new Date(Date.now() - 1000).toISOString() });
    const { encryptedColumns } = require('../src/oauth/store');
    await env.database.query(
      `UPDATE upstream_credentials SET key_id=$1, wrapped_key=$2, wrapped_key_nonce=$3,
         wrapped_key_tag=$4, ciphertext=$5, nonce=$6, auth_tag=$7 WHERE tenant_id=$8 AND id=$9`,
      [...encryptedColumns(expired), row.tenant_id, row.id]);
    const before = refreshCalls;
    const results = await Promise.all([0, 1, 2, 3].map(() =>
      env.vault.getAccessToken(alice, 'docs')));
    assert.equal(refreshCalls - before, 1, 'refresh must be serialized per credential');
    assert.ok(results.every((r) => r.token === results[0].token));

    // Stored tokens are ciphertext only.
    const { rows } = await env.database.query('SELECT ciphertext FROM upstream_credentials');
    const blob = Buffer.concat(rows.filter((r) => r.ciphertext)
      .map((r) => Buffer.from(r.ciphertext))).toString('latin1');
    assert.ok(!blob.includes('alice-client-secret'));
    assert.ok(!blob.includes(results[0].token));

    // Explicit organization service credential: admin-created, then Bob can
    // use it (and only because it was declared a service account).
    await env.vault.createCredential(owner, {
      serverId: 'docs', ownerType: 'service', name: 'Docs service',
      metadata: { issuer, client_id: 'svc-client', grant_type: 'client_credentials',
        scopes: ['docs.read'] },
      secret: { client_secret: 'svc-secret' } });
    const bobSearch2 = await rpc(base, 'tools/call',
      { name: 'search_tools', arguments: { query: 'search', server_id: 'docs' } }, bobSession);
    assert.ok(bobSearch2.body.result.structuredContent.results.length >= 1,
      JSON.stringify(bobSearch2.body));
    assert.ok(upstreamAuth.includes('Bearer at-service'));

    // Revocation wipes the secret and calls the upstream revocation endpoint.
    const revoked = await env.vault.revokeCredential(alice, credential.id);
    assert.equal(revoked.revoked, true);
    assert.ok(revokeCalls >= 1);
    const after = await env.vault.getCredentialRow(owner.tenantId, credential.id);
    assert.equal(after.status, 'revoked');
    assert.equal(after.ciphertext, null);
  } finally {
    if (gateway) await close(gateway.server);
    await close(as);
    await close(mcpUpstream);
    await env.database.close();
  }
});
