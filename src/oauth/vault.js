'use strict';
// Upstream credential vault (Stage 4): per-tenant, per-user (or explicit
// organization service-account) upstream credentials, envelope-encrypted in
// PostgreSQL. Upstream OAuth uses openid-client (certified) with a custom
// fetch injected by the gateway, so discovery/token/userinfo traffic goes
// through the same SSRF-pinned egress as MCP traffic — DNS is validated
// once and the socket pinned, or the operator's explicit CONNECT proxy is
// used. Egress policy is never weakened for OAuth.
//
// Metadata policy: the issuer is pinned in the credential; discovery
// documents must claim exactly that issuer; authorization/token/revocation/
// JWKS endpoints must share the issuer origin unless an admin explicitly
// approved the exact cross-origin endpoint origins on the credential.
const crypto = require('node:crypto');
const client = require('openid-client');
const { OAuthError, sha256Hex, encryptedColumns, encryptedRecord } = require('./store');
const { isLoopback } = require('./config');

function fail(code, message, status = 400) { throw new OAuthError(code, message, status); }
function iso(value) { return value ? new Date(value).toISOString() : null; }
const SERVER_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function assertHttpsUrl(value, label, { allowPrivate = false, allowQuery = true } = {}) {
  // Raw-string hygiene first: the WHATWG URL parser silently strips
  // tabs/newlines and trims spaces, so "https://issuer/token\t@evil"
  // would parse to a different URL than the string an operator or a
  // metadata document appears to declare. Reject, never normalize away.
  if (typeof value !== 'string' || !value || value.length > 2048 ||
      /[\s\u0000-\u001f\u007f]/.test(value)) {
    fail('INVALID_ARGUMENTS', `${label} is invalid.`);
  }
  let url;
  try { url = new URL(value); } catch { fail('INVALID_ARGUMENTS', `${label} is invalid.`); }
  if (url.username || url.password) fail('INVALID_ARGUMENTS', `${label} must not contain credentials.`);
  if (url.hash) fail('INVALID_ARGUMENTS', `${label} must not contain a fragment.`);
  if (!allowQuery && url.search) fail('INVALID_ARGUMENTS', `${label} must not contain a query.`);
  if (url.port && (Number(url.port) < 1 || Number(url.port) > 65535)) {
    fail('INVALID_ARGUMENTS', `${label} port is invalid.`);
  }
  if (url.protocol !== 'https:' &&
      !(allowPrivate && (url.protocol === 'http:')) &&
      !(url.protocol === 'http:' && isLoopback(url.hostname))) {
    fail('INVALID_ARGUMENTS', `${label} must be https.`);
  }
  return url;
}
function stringArrayField(metadata, field) {
  const value = metadata[field];
  if (value === undefined) return null;
  if (!Array.isArray(value) || value.length > 100 ||
      value.some((entry) => typeof entry !== 'string' || !entry || entry.length > 256)) {
    fail('AUTH_REQUIRED', `Upstream OAuth metadata ${field} is malformed.`, 502);
  }
  return value;
}
// Pure metadata validation, exported for tests. Returns the endpoint set.
// Every endpoint the client library might use is origin-pinned, not just
// the token endpoint: registration/PAR/introspection/end-session/device
// endpoints in a hostile discovery document must not become a side door
// to an unapproved origin if a future flow enables them.
const METADATA_ENDPOINT_FIELDS = [
  ['authorization_endpoint', false], ['token_endpoint', true],
  ['revocation_endpoint', false], ['jwks_uri', false],
  ['userinfo_endpoint', false], ['registration_endpoint', false],
  ['pushed_authorization_request_endpoint', false],
  ['introspection_endpoint', false], ['end_session_endpoint', false],
  ['device_authorization_endpoint', false],
];
function validateUpstreamMetadata(metadata, credentialMeta, { allowPrivate = false } = {}) {
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
    fail('AUTH_REQUIRED', 'Upstream OAuth metadata discovery failed.', 502);
  }
  const issuer = credentialMeta.issuer;
  if (issuer && metadata.issuer !== issuer) {
    fail('AUTH_REQUIRED', 'Upstream OAuth issuer mismatch; metadata is not pinned to the configured issuer.', 502);
  }
  const effectiveIssuer = issuer || metadata.issuer;
  if (!effectiveIssuer) fail('AUTH_REQUIRED', 'Upstream OAuth metadata has no issuer.', 502);
  // Issuers carry no query/fragment (OIDC Discovery); endpoints are
  // returned in normalized form, never as the raw metadata string.
  const issuerUrl = assertHttpsUrl(effectiveIssuer, 'issuer',
    { allowPrivate, allowQuery: false });
  const issuerOrigin = issuerUrl.origin;
  const approvedOrigins = new Set(credentialMeta.approved_endpoint_origins || []);
  const endpoints = {};
  for (const [field, required] of METADATA_ENDPOINT_FIELDS) {
    const value = metadata[field] || credentialMeta[field];
    if (!value) {
      if (required) fail('AUTH_REQUIRED', `Upstream OAuth metadata is missing ${field}.`, 502);
      continue;
    }
    const url = assertHttpsUrl(value, field, { allowPrivate });
    if (url.origin !== issuerOrigin && !approvedOrigins.has(url.origin)) {
      fail('AUTH_REQUIRED',
        `Upstream OAuth ${field} is cross-origin (${url.origin}); an admin must approve that exact origin on the credential.`, 502);
    }
    endpoints[field] = url.toString();
  }
  const pkce = stringArrayField(metadata, 'code_challenge_methods_supported');
  if (pkce && !pkce.includes('S256')) {
    fail('AUTH_REQUIRED', 'Upstream authorization server does not support PKCE S256.', 502);
  }
  const responseTypes = stringArrayField(metadata, 'response_types_supported');
  if (responseTypes && endpoints.authorization_endpoint &&
      !responseTypes.includes('code')) {
    fail('AUTH_REQUIRED', 'Upstream authorization server does not support the code response type.', 502);
  }
  const grantTypes = stringArrayField(metadata, 'grant_types_supported');
  if (grantTypes && endpoints.authorization_endpoint &&
      !grantTypes.includes('authorization_code')) {
    fail('AUTH_REQUIRED', 'Upstream authorization server does not support authorization_code.', 502);
  }
  stringArrayField(metadata, 'token_endpoint_auth_methods_supported');
  stringArrayField(metadata, 'scopes_supported');
  return { issuer: effectiveIssuer, ...endpoints,
    authorization_response_iss_parameter_supported:
      Boolean(metadata.authorization_response_iss_parameter_supported) };
}
function publicCredential(row) {
  const meta = row.metadata || {};
  return { id: row.id, tenant_id: row.tenant_id, server_id: row.server_id,
    owner_type: row.owner_type, owner_user_id: row.owner_user_id, name: row.name,
    kind: row.kind, status: row.status,
    issuer: meta.issuer || null, client_id: meta.client_id || null,
    scopes: meta.scopes || [], grant_type: meta.grant_type || null,
    approved_endpoint_origins: meta.approved_endpoint_origins || [],
    has_secret: Boolean(row.ciphertext),
    created_at: iso(row.created_at), updated_at: iso(row.updated_at),
    revoked_at: iso(row.revoked_at) };
}
function cleanMetadata(input = {}, { allowPrivate = false } = {}) {
  const meta = {};
  if (input.issuer) meta.issuer = String(assertHttpsUrl(input.issuer, 'issuer', { allowPrivate, allowQuery: false })).replace(/\/$/, '');
  for (const field of ['authorization_endpoint', 'token_endpoint', 'revocation_endpoint', 'jwks_uri']) {
    if (input[field]) meta[field] = String(assertHttpsUrl(input[field], field, { allowPrivate }));
  }
  if (input.client_id) {
    if (String(input.client_id).length > 512 ||
        /[\u0000-\u001f\u007f]/.test(String(input.client_id))) {
      fail('INVALID_ARGUMENTS', 'client_id is invalid.');
    }
    meta.client_id = String(input.client_id);
  }
  if (input.scopes !== undefined) {
    const scopes = Array.isArray(input.scopes) ? input.scopes : String(input.scopes).split(/\s+/).filter(Boolean);
    if (scopes.length > 50 || scopes.some((s) => typeof s !== 'string' || !/^[\x21\x23-\x5b\x5d-\x7e]{1,128}$/.test(s))) {
      fail('INVALID_ARGUMENTS', 'scopes are invalid.');
    }
    meta.scopes = [...new Set(scopes)];
  }
  if (input.grant_type) {
    if (!['authorization_code', 'client_credentials'].includes(input.grant_type)) {
      fail('INVALID_ARGUMENTS', 'grant_type must be authorization_code or client_credentials.');
    }
    meta.grant_type = input.grant_type;
  }
  if (input.resource) meta.resource = String(assertHttpsUrl(input.resource, 'resource', { allowPrivate }));
  if (input.redirect_uri) meta.redirect_uri = String(assertHttpsUrl(input.redirect_uri, 'redirect_uri', { allowPrivate }));
  if (input.approved_endpoint_origins !== undefined) {
    if (!Array.isArray(input.approved_endpoint_origins) || input.approved_endpoint_origins.length > 10) {
      fail('INVALID_ARGUMENTS', 'approved_endpoint_origins must be an array of at most 10 origins.');
    }
    meta.approved_endpoint_origins = input.approved_endpoint_origins.map((origin) => {
      const url = assertHttpsUrl(origin, 'approved_endpoint_origin',
        { allowPrivate, allowQuery: false });
      // Exact origins only: a path here would be silently discarded,
      // approving more than the operator wrote.
      if (url.pathname && url.pathname !== '/') {
        fail('INVALID_ARGUMENTS', 'approved_endpoint_origin must be an exact origin without a path.');
      }
      return url.origin;
    });
  }
  if (input.token_endpoint_auth_method) {
    if (!['client_secret_basic', 'client_secret_post', 'none'].includes(input.token_endpoint_auth_method)) {
      fail('INVALID_ARGUMENTS', 'token_endpoint_auth_method is invalid.');
    }
    meta.token_endpoint_auth_method = input.token_endpoint_auth_method;
  }
  return meta;
}

class UpstreamCredentialVault {
  // transport: { fetchJson(url,{signal,timeoutMs}), pinnedFetch(url,options) }
  // injected by the gateway; allowPrivate mirrors the gateway endpoint policy
  // (local development/tests only).
  constructor(store, { transport = null, publicUrl = null, allowPrivate = false,
    now = () => new Date() } = {}) {
    this.store = store; this.database = store.database; this.cipher = store.cipher;
    this.transport = transport; this.publicUrl = publicUrl;
    this.allowPrivate = allowPrivate; this.now = now;
  }
  secretContext(tenantId, credentialId) {
    return { tenant_id: tenantId, purpose: 'upstream-credential-v1', owner_type: 'credential',
      owner_id: credentialId };
  }
  encryptSecret(tenantId, credentialId, secret) {
    return this.cipher.encrypt(JSON.stringify(secret), this.secretContext(tenantId, credentialId));
  }
  decryptSecret(row) {
    if (!row.ciphertext) return {};
    return JSON.parse(this.cipher.decrypt(encryptedRecord(row),
      this.secretContext(row.tenant_id, row.id)));
  }
  assertCanManage(actor, ownerType, ownerUserId) {
    if (actor?.system) return;
    if (!actor?.tenantId) fail('UNAUTHORIZED', 'A tenant identity is required.', 401);
    const isAdmin = ['owner', 'admin'].includes(actor.role) &&
      (actor.scopes || []).includes('admin:servers');
    if (ownerType === 'service' && !isAdmin) {
      fail('FORBIDDEN', 'Organization service credentials require an admin with admin:servers.', 403);
    }
    if (ownerType === 'user' && ownerUserId !== actor.userId && !isAdmin) {
      fail('FORBIDDEN', 'You can only manage your own upstream credentials.', 403);
    }
  }
  async createCredential(actor, { serverId, ownerType = 'user', ownerUserId, name, kind = 'oauth',
    metadata = {}, secret = {} } = {}) {
    if (!SERVER_ID_RE.test(serverId || '')) fail('INVALID_ARGUMENTS', 'server_id is invalid.');
    if (!['user', 'service'].includes(ownerType)) fail('INVALID_ARGUMENTS', 'owner_type must be user or service.');
    if (!['oauth', 'static'].includes(kind)) fail('INVALID_ARGUMENTS', 'kind must be oauth or static.');
    const owner = ownerType === 'user' ? (ownerUserId || actor?.userId) : null;
    if (ownerType === 'user' && !UUID_RE.test(owner || '')) fail('INVALID_ARGUMENTS', 'owner_user_id is required.');
    this.assertCanManage(actor, ownerType, owner);
    const tenantId = actor.tenantId;
    if (!tenantId) fail('INVALID_ARGUMENTS', 'A tenant actor is required.');
    const meta = cleanMetadata(metadata, { allowPrivate: this.allowPrivate });
    if (kind === 'oauth' && !meta.client_id) fail('INVALID_ARGUMENTS', 'client_id is required for OAuth credentials.');
    if (kind === 'oauth' && !meta.issuer && !meta.token_endpoint) {
      fail('INVALID_ARGUMENTS', 'issuer or token_endpoint is required for OAuth credentials.');
    }
    // Cross-origin endpoint approval is an admin decision, never self-service.
    if (meta.approved_endpoint_origins?.length && !actor.system &&
        !(['owner', 'admin'].includes(actor.role) && (actor.scopes || []).includes('admin:servers'))) {
      fail('FORBIDDEN', 'Approving cross-origin OAuth endpoints requires an admin.', 403);
    }
    const cleanSecret = {};
    if (kind === 'oauth') {
      if (secret.client_secret) cleanSecret.client_secret = String(secret.client_secret).slice(0, 4096);
      if (secret.refresh_token) cleanSecret.refresh_token = String(secret.refresh_token).slice(0, 8192);
      if (secret.access_token) {
        cleanSecret.access_token = String(secret.access_token).slice(0, 8192);
        cleanSecret.expires_at = secret.expires_at || null;
      }
    } else {
      const headers = secret.headers || {};
      if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
        fail('INVALID_ARGUMENTS', 'static credential secret.headers must be an object.');
      }
      cleanSecret.headers = {};
      for (const [headerName, value] of Object.entries(headers)) {
        const lower = headerName.toLowerCase();
        if (!['authorization', 'x-api-key'].includes(lower)) {
          fail('INVALID_ARGUMENTS', `Static credential header ${headerName} is not allowed.`);
        }
        if (typeof value !== 'string' || !value || value.length > 8192 || /[\r\n]/.test(value)) {
          fail('INVALID_ARGUMENTS', 'Static credential header value is invalid.');
        }
        cleanSecret.headers[lower] = value;
      }
      if (!Object.keys(cleanSecret.headers).length) {
        fail('INVALID_ARGUMENTS', 'static credential requires authorization or x-api-key header.');
      }
    }
    const id = crypto.randomUUID();
    const encrypted = this.encryptSecret(tenantId, id, cleanSecret);
    const status = kind === 'oauth' && meta.grant_type !== 'client_credentials' &&
      !cleanSecret.refresh_token && !cleanSecret.access_token ? 'needs_reauth' : 'active';
    return this.database.transaction(async (tx) => {
      if (owner) {
        const member = await tx.query(
          'SELECT 1 FROM organization_memberships WHERE tenant_id=$1 AND user_id=$2', [tenantId, owner]);
        if (!member.rows[0]) fail('NOT_FOUND', 'User not found.', 404);
      }
      let rows;
      try {
        ({ rows } = await tx.query(`
          INSERT INTO upstream_credentials (id, tenant_id, server_id, owner_type, owner_user_id,
            name, kind, status, metadata, key_id, wrapped_key, wrapped_key_nonce, wrapped_key_tag,
            ciphertext, nonce, auth_tag, created_by)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12,$13,$14,$15,$16,$17)
          RETURNING *`,
        [id, tenantId, serverId, ownerType, owner,
          String(name || `${serverId} credential`).slice(0, 128), kind, status,
          JSON.stringify(meta), ...encryptedColumns(encrypted),
          actor.system ? null : actor.userId]));
      } catch (error) {
        if (error?.code === '23505') {
          fail('CONFLICT', 'An active credential already exists for this server and owner; revoke it first.', 409);
        }
        throw error;
      }
      await this.store.audit(tx, actor, tenantId, 'upstream_credential.created',
        'upstream_credential', id, { server_id: serverId, owner_type: ownerType,
          owner_user_id: owner, kind, issuer: meta.issuer || null });
      return publicCredential(rows[0]);
    });
  }
  async listCredentials(actor) {
    if (!actor?.tenantId && !actor?.system) fail('UNAUTHORIZED', 'A tenant identity is required.', 401);
    const isAdmin = actor.system || (['owner', 'admin'].includes(actor.role) &&
      (actor.scopes || []).includes('admin:servers'));
    const { rows } = isAdmin
      ? await this.database.query(
        'SELECT * FROM upstream_credentials WHERE tenant_id=$1 ORDER BY created_at', [actor.tenantId])
      : await this.database.query(
        `SELECT * FROM upstream_credentials WHERE tenant_id=$1
         AND (owner_type='service' OR owner_user_id=$2) ORDER BY created_at`,
        [actor.tenantId, actor.userId]);
    return rows.map(publicCredential);
  }
  async getCredentialRow(tenantId, credentialId) {
    const { rows } = await this.database.query(
      'SELECT * FROM upstream_credentials WHERE tenant_id=$1 AND id=$2', [tenantId, credentialId]);
    return rows[0] || null;
  }
  async revokeCredential(actor, credentialId, { signal } = {}) {
    const row = await this.getCredentialRow(actor.tenantId, credentialId);
    if (!row) fail('NOT_FOUND', 'Upstream credential not found.', 404);
    this.assertCanManage(actor, row.owner_type, row.owner_user_id);
    // Best-effort upstream revocation before wiping local secret material.
    let upstreamRevoked = false;
    if (row.kind === 'oauth' && row.status !== 'revoked') {
      try {
        const secret = this.decryptSecret(row);
        const token = secret.refresh_token || secret.access_token;
        if (token) {
          const config = await this.clientConfiguration(row, secret, signal);
          if (config.serverMetadata().revocation_endpoint) {
            await client.tokenRevocation(config, token);
            upstreamRevoked = true;
          }
        }
      } catch { /* local revocation stands regardless */ }
    }
    await this.database.transaction(async (tx) => {
      await tx.query(
        `UPDATE upstream_credentials SET status='revoked', revoked_at=$1, ciphertext=NULL,
           wrapped_key=NULL, key_id=NULL, updated_at=now()
         WHERE tenant_id=$2 AND id=$3`,
        [this.now(), actor.tenantId, credentialId]);
      await this.store.audit(tx, actor, actor.tenantId, 'upstream_credential.revoked',
        'upstream_credential', credentialId,
        { server_id: row.server_id, owner_type: row.owner_type, upstream_revoked: upstreamRevoked });
    });
    return { revoked: true, id: credentialId, upstream_revoked: upstreamRevoked };
  }
  // Resolution order is explicit: the user's own credential first, then an
  // admin-created organization service credential. Nothing else is shared.
  async resolveCredential(principal, serverId) {
    if (!principal?.tenantId) return null;
    const { rows } = await this.database.query(
      `SELECT * FROM upstream_credentials
       WHERE tenant_id=$1 AND server_id=$2 AND status IN ('active','needs_reauth')
         AND ((owner_type='user' AND owner_user_id=$3) OR owner_type='service')
       ORDER BY CASE WHEN owner_type='user' THEN 0 ELSE 1 END LIMIT 1`,
      [principal.tenantId, serverId, principal.userId]);
    return rows[0] || null;
  }
  async discoverMetadata(row, signal) {
    const meta = row.metadata || {};
    if (!meta.issuer) {
      // Endpoints were pinned directly on the credential by its creator.
      return validateUpstreamMetadata(
        { issuer: meta.token_endpoint ? new URL(meta.token_endpoint).origin : null,
          authorization_endpoint: meta.authorization_endpoint,
          token_endpoint: meta.token_endpoint,
          revocation_endpoint: meta.revocation_endpoint, jwks_uri: meta.jwks_uri },
        { ...meta, issuer: meta.token_endpoint ? new URL(meta.token_endpoint).origin : null },
        { allowPrivate: this.allowPrivate });
    }
    if (!this.transport?.fetchJson) fail('AUTH_REQUIRED', 'Upstream OAuth transport is unavailable.', 502);
    const egress = this.egressProfileFor(meta);
    const metadata = await this.transport.fetchJson(
      `${meta.issuer}/.well-known/oauth-authorization-server`, { signal, egress }).catch(() => null)
      || await this.transport.fetchJson(
        `${meta.issuer}/.well-known/openid-configuration`, { signal, egress }).catch(() => null);
    return validateUpstreamMetadata(metadata, meta, { allowPrivate: this.allowPrivate });
  }
  async clientConfiguration(row, secret, signal) {
    const meta = row.metadata || {};
    const endpoints = await this.discoverMetadata(row, signal);
    const serverMetadata = {
      issuer: endpoints.issuer,
      authorization_endpoint: endpoints.authorization_endpoint,
      token_endpoint: endpoints.token_endpoint,
      revocation_endpoint: endpoints.revocation_endpoint,
      jwks_uri: endpoints.jwks_uri,
      userinfo_endpoint: endpoints.userinfo_endpoint,
      authorization_response_iss_parameter_supported:
        endpoints.authorization_response_iss_parameter_supported,
      code_challenge_methods_supported: ['S256'],
      grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
      response_types_supported: ['code'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256', 'PS256', 'ES256', 'EdDSA'],
    };
    const authMethod = meta.token_endpoint_auth_method ||
      (secret.client_secret ? 'client_secret_basic' : 'none');
    const config = new client.Configuration(serverMetadata, meta.client_id,
      secret.client_secret || undefined,
      authMethod === 'client_secret_post' ? client.ClientSecretPost(secret.client_secret)
        : authMethod === 'none' ? client.None()
        : client.ClientSecretBasic(secret.client_secret));
    if (this.transport?.pinnedFetch) {
      const egress = this.egressProfileFor(meta);
      config[client.customFetch] = (url, options = {}) =>
        this.transport.pinnedFetch(url, { ...options, egress });
    }
    if (this.allowPrivate) client.allowInsecureRequests(config);
    return config;
  }
  redirectUri(row) {
    const meta = row.metadata || {};
    const expected = this.publicUrl ? `${this.publicUrl}/oauth/upstream/callback` : null;
    if (meta.redirect_uri && expected && meta.redirect_uri !== expected) {
      fail('AUTH_REQUIRED', 'Credential redirect_uri does not match the gateway callback URI.', 502);
    }
    const uri = meta.redirect_uri || expected;
    if (!uri) fail('AUTH_REQUIRED', 'MCP_BRIDGE_PUBLIC_URL is required for upstream OAuth flows.', 502);
    return uri;
  }
  // Stage 5: upstream OAuth traffic is confined to the issuer origin
  // plus admin-approved exact endpoint origins (allowlisted egress),
  // on top of issuer/origin metadata pinning. Private/dev mode keeps
  // the gateway's explicit allowPrivate behavior.
  egressProfileFor(meta = {}) {
    if (this.allowPrivate) return undefined;
    const origins = new Set(meta.approved_endpoint_origins || []);
    for (const value of [meta.issuer, meta.token_endpoint,
      meta.authorization_endpoint, meta.revocation_endpoint, meta.jwks_uri]) {
      if (value) { try { origins.add(new URL(value).origin); } catch { /* validated elsewhere */ } }
    }
    if (!origins.size) return undefined;
    return { profile: 'allowlisted', allowedPorts: [443],
      allowedOrigins: [...origins], dynamicAllowedOrigins: [] };
  }
  // Start a persistent authorization-code flow. browserBinding (a random
  // cookie value) binds the browser callback to the browser that started
  // the flow (login-CSRF defense); API-started flows bind to the principal.
  async startFlow(principal, serverId, { browserBinding = null, signal } = {}) {
    const row = await this.resolveCredential(principal, serverId);
    if (!row || row.kind !== 'oauth') {
      fail('AUTH_REQUIRED',
        'No upstream OAuth credential exists for this user and server; create one first.', 401);
    }
    if (row.owner_type === 'service' && !(['owner', 'admin'].includes(principal.role) &&
        (principal.scopes || []).includes('admin:servers'))) {
      fail('FORBIDDEN', 'Only an admin can authorize an organization service credential.', 403);
    }
    const secret = this.decryptSecret(row);
    const config = await this.clientConfiguration(row, secret, signal);
    if (!config.serverMetadata().authorization_endpoint) {
      fail('AUTH_REQUIRED', 'Upstream authorization endpoint is not configured.', 502);
    }
    const meta = row.metadata || {};
    const verifier = client.randomPKCECodeVerifier();
    const challenge = await client.calculatePKCECodeChallenge(verifier);
    const state = client.randomState();
    const nonce = client.randomNonce();
    const flowId = crypto.randomUUID();
    const encrypted = this.cipher.encrypt(JSON.stringify({ verifier, nonce }),
      { tenant_id: principal.tenantId, purpose: 'upstream-oauth-flow-v1', owner_type: 'flow',
        owner_id: flowId });
    const expiresAt = new Date(this.now().getTime() + 10 * 60000);
    await this.database.query(`
      INSERT INTO upstream_oauth_flows (id, tenant_id, credential_id, user_id, state_hash,
        nonce_hash, browser_binding_hash, redirect_uri, key_id, wrapped_key, wrapped_key_nonce,
        wrapped_key_tag, ciphertext, nonce, auth_tag, expires_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
    [flowId, principal.tenantId, row.id, principal.userId, sha256Hex(state), sha256Hex(nonce),
      browserBinding ? sha256Hex(browserBinding) : null, this.redirectUri(row),
      ...encryptedColumns(encrypted), expiresAt]);
    const url = client.buildAuthorizationUrl(config, {
      redirect_uri: this.redirectUri(row),
      scope: (meta.scopes?.length ? meta.scopes : ['openid']).join(' '),
      state, nonce, code_challenge: challenge, code_challenge_method: 'S256',
      ...(meta.resource ? { resource: meta.resource } : {}),
    });
    await this.store.audit(null, principal, principal.tenantId, 'upstream_oauth.flow_started',
      'upstream_credential', row.id, { server_id: serverId, owner_type: row.owner_type });
    return { authorization_url: url.href, flow_id: flowId, expires_in_seconds: 600,
      credential_id: row.id, owner_type: row.owner_type };
  }
  async completeFlow({ state, code, iss, browserBinding = null, principal = null, signal }) {
    if (!state || typeof state !== 'string' || state.length > 512) {
      fail('AUTH_REQUIRED', 'OAuth state is invalid or expired.', 401);
    }
    if (!code || typeof code !== 'string' || code.length > 4096) {
      fail('INVALID_ARGUMENTS', 'code is required.');
    }
    // Atomic one-time consumption: exactly one caller wins the flow.
    const { rows } = await this.database.query(
      `UPDATE upstream_oauth_flows SET consumed_at=$1
       WHERE state_hash=$2 AND consumed_at IS NULL AND expires_at > $1 RETURNING *`,
      [this.now(), sha256Hex(state)]);
    const flow = rows[0];
    if (!flow) fail('AUTH_REQUIRED', 'OAuth state is invalid or expired.', 401);
    if (flow.browser_binding_hash) {
      if (!browserBinding || sha256Hex(browserBinding) !== flow.browser_binding_hash) {
        fail('AUTH_REQUIRED', 'OAuth callback browser binding mismatch.', 401);
      }
    }
    if (principal && (principal.tenantId !== flow.tenant_id || principal.userId !== flow.user_id)) {
      fail('AUTH_REQUIRED', 'OAuth flow belongs to a different user.', 401);
    }
    const row = await this.getCredentialRow(flow.tenant_id, flow.credential_id);
    if (!row || row.status === 'revoked') fail('AUTH_REQUIRED', 'Upstream credential was revoked.', 401);
    const flowSecret = JSON.parse(this.cipher.decrypt(encryptedRecord(flow),
      { tenant_id: flow.tenant_id, purpose: 'upstream-oauth-flow-v1', owner_type: 'flow',
        owner_id: flow.id }));
    if (sha256Hex(flowSecret.nonce || '') !== flow.nonce_hash) {
      fail('AUTH_REQUIRED', 'OAuth flow integrity check failed.', 401);
    }
    const secret = this.decryptSecret(row);
    const config = await this.clientConfiguration(row, secret, signal);
    const callbackUrl = new URL(flow.redirect_uri);
    callbackUrl.searchParams.set('code', code);
    callbackUrl.searchParams.set('state', state);
    if (iss) callbackUrl.searchParams.set('iss', iss);
    const meta = row.metadata || {};
    let tokens;
    try {
      tokens = await client.authorizationCodeGrant(config, callbackUrl, {
        expectedState: state,
        // openid-client verifies the ID-token nonce against the exact
        // value stored (encrypted) when the flow was started.
        expectedNonce: (meta.scopes || []).includes('openid') ? flowSecret.nonce : undefined,
        pkceCodeVerifier: flowSecret.verifier,
        idTokenExpected: (meta.scopes || []).includes('openid'),
      }, meta.resource ? { resource: meta.resource } : undefined);
    } catch (error) {
      fail('AUTH_REQUIRED',
        `Upstream OAuth code exchange failed (${error?.code || error?.name || 'error'}).`, 502);
    }
    await this.storeTokens(row, secret, tokens, { userId: flow.user_id });
    return { authorized: true, server_id: row.server_id, credential_id: row.id,
      owner_type: row.owner_type, tenant_id: flow.tenant_id, user_id: flow.user_id };
  }
  async storeTokens(row, previousSecret, tokens, { userId = null } = {}) {
    const secret = { ...previousSecret,
      access_token: tokens.access_token,
      expires_at: tokens.expires_in
        ? new Date(this.now().getTime() + Math.min(tokens.expires_in, 86400) * 1000).toISOString()
        : null,
      ...(tokens.refresh_token ? { refresh_token: tokens.refresh_token } : {}),
      token_type: tokens.token_type || 'Bearer',
      scope: tokens.scope || null,
    };
    const encrypted = this.encryptSecret(row.tenant_id, row.id, secret);
    await this.database.transaction(async (tx) => {
      await tx.query(
        `UPDATE upstream_credentials SET status='active', key_id=$1, wrapped_key=$2,
           wrapped_key_nonce=$3, wrapped_key_tag=$4, ciphertext=$5, nonce=$6, auth_tag=$7,
           updated_at=now()
         WHERE tenant_id=$8 AND id=$9 AND status <> 'revoked'`,
        [...encryptedColumns(encrypted), row.tenant_id, row.id]);
      await this.store.audit(tx, userId ? { userId } : null, row.tenant_id,
        'upstream_oauth.tokens_stored', 'upstream_credential', row.id,
        { server_id: row.server_id, owner_type: row.owner_type,
          refresh_token_rotated: Boolean(tokens.refresh_token) });
    });
    return secret;
  }
  // Access token for an upstream call, refreshing under a per-credential
  // advisory lock so concurrent callers cannot race a rotating refresh
  // token. Returns null when no credential exists for this principal.
  async getAccessToken(principal, serverId, { signal } = {}) {
    const row = await this.resolveCredential(principal, serverId);
    if (!row) return null;
    if (row.kind === 'static') return { headers: this.decryptSecret(row).headers || {}, credential: row };
    const secret = this.decryptSecret(row);
    const fresh = secret.access_token && secret.expires_at &&
      new Date(secret.expires_at).getTime() - 30000 > this.now().getTime();
    if (fresh) return { token: secret.access_token, credential: row };
    const meta = row.metadata || {};
    if (!secret.refresh_token && meta.grant_type !== 'client_credentials') {
      fail('AUTH_REQUIRED',
        'Upstream OAuth authorization is required for this server; start the flow via /oauth/upstream/start.', 401);
    }
    // Serialize refresh per credential across processes/replicas.
    return this.database.transaction(async (tx) => {
      const lockKey = Number.parseInt(sha256Hex(`upstream-credential:${row.id}`).slice(0, 8), 16);
      await tx.query('SELECT pg_advisory_xact_lock($1)', [lockKey]);
      const current = (await tx.query(
        'SELECT * FROM upstream_credentials WHERE tenant_id=$1 AND id=$2',
        [row.tenant_id, row.id])).rows[0];
      if (!current || current.status === 'revoked') {
        fail('AUTH_REQUIRED', 'Upstream credential was revoked.', 401);
      }
      const currentSecret = this.decryptSecret(current);
      if (currentSecret.access_token && currentSecret.expires_at &&
          new Date(currentSecret.expires_at).getTime() - 30000 > this.now().getTime()) {
        return { token: currentSecret.access_token, credential: current };
      }
      const config = await this.clientConfiguration(current, currentSecret, signal);
      let tokens;
      try {
        tokens = meta.grant_type === 'client_credentials' && !currentSecret.refresh_token
          ? await client.clientCredentialsGrant(config,
            { ...(meta.scopes?.length ? { scope: meta.scopes.join(' ') } : {}),
              ...(meta.resource ? { resource: meta.resource } : {}) })
          : await client.refreshTokenGrant(config, currentSecret.refresh_token,
            meta.resource ? { resource: meta.resource } : undefined);
      } catch {
        await tx.query(
          `UPDATE upstream_credentials SET status='needs_reauth', updated_at=now()
           WHERE tenant_id=$1 AND id=$2 AND status='active'`, [row.tenant_id, row.id]);
        fail('AUTH_REQUIRED', 'Upstream OAuth refresh failed; reauthorization is required.', 401);
      }
      const nextSecret = { ...currentSecret, access_token: tokens.access_token,
        expires_at: tokens.expires_in
          ? new Date(this.now().getTime() + Math.min(tokens.expires_in, 86400) * 1000).toISOString()
          : null,
        ...(tokens.refresh_token ? { refresh_token: tokens.refresh_token } : {}) };
      const encrypted = this.encryptSecret(row.tenant_id, row.id, nextSecret);
      await tx.query(
        `UPDATE upstream_credentials SET status='active', key_id=$1, wrapped_key=$2,
           wrapped_key_nonce=$3, wrapped_key_tag=$4, ciphertext=$5, nonce=$6, auth_tag=$7,
           updated_at=now()
         WHERE tenant_id=$8 AND id=$9`,
        [...encryptedColumns(encrypted), row.tenant_id, row.id]);
      return { token: tokens.access_token, credential: current };
    });
  }
}

module.exports = { UpstreamCredentialVault, validateUpstreamMetadata, publicCredential, cleanMetadata };
