'use strict';
// PostgreSQL storage for gateway OAuth (Stage 4): the oidc-provider adapter,
// embedded-provider state (signing/cookie keys), OAuth client registration,
// external identity mappings, the external-JWT revocation denylist, and the
// synthetic per-grant API-token rows that bind OAuth principals into the
// existing gateway-session / approval machinery.
//
// Every secret-bearing payload is envelope-encrypted with the Stage 1
// SecretCipher. The plaintext of a synthetic token is random and never
// disclosed, so it can never be presented as an API token; it exists only so
// gateway sessions and approvals have a stable, revocable credential id.
const crypto = require('node:crypto');
const { GATEWAY_SCOPES, OAUTH_SCOPES, isLoopback } = require('./config');

class OAuthError extends Error {
  constructor(code, message, status = 400) { super(message); this.code = code; this.type = code; this.status = status; }
}
function fail(code, message, status) { throw new OAuthError(code, message, status); }
function sha256Hex(value) { return crypto.createHash('sha256').update(String(value)).digest('hex'); }
function iso(value) { return value ? new Date(value).toISOString() : null; }
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const GRANTABLE = new Set(['AccessToken', 'AuthorizationCode', 'RefreshToken', 'DeviceCode',
  'BackchannelAuthenticationRequest', 'PreAuthorizedCode']);

function encryptedColumns(encrypted) {
  return [encrypted.keyId, encrypted.wrappedKey, encrypted.wrappedKeyNonce, encrypted.wrappedKeyTag,
    encrypted.ciphertext, encrypted.nonce, encrypted.authTag];
}
function encryptedRecord(row) {
  return { keyId: row.key_id, wrappedKey: row.wrapped_key, wrappedKeyNonce: row.wrapped_key_nonce,
    wrappedKeyTag: row.wrapped_key_tag, ciphertext: row.ciphertext, nonce: row.nonce, authTag: row.auth_tag };
}
const ENCRYPTED_SQL = 'key_id=$%d, wrapped_key=$%d, wrapped_key_nonce=$%d, wrapped_key_tag=$%d, ciphertext=$%d, nonce=$%d, auth_tag=$%d';

function validateRedirectUris(uris) {
  if (!Array.isArray(uris) || !uris.length || uris.length > 20) {
    fail('INVALID_ARGUMENTS', 'redirect_uris must be a non-empty array of at most 20 exact URIs.');
  }
  return uris.map((value) => {
    let url;
    try { url = new URL(String(value)); } catch { fail('INVALID_ARGUMENTS', 'redirect_uri is invalid.'); }
    if (url.hash) fail('INVALID_ARGUMENTS', 'redirect_uri must not contain a fragment.');
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback(url.hostname))) {
      fail('INVALID_ARGUMENTS', 'redirect_uri must be https (http only on loopback).');
    }
    // Exact match only: no wildcards, no pattern matching, ever.
    if (String(value).includes('*')) fail('INVALID_ARGUMENTS', 'redirect_uri wildcards are not allowed.');
    return String(value);
  });
}
function validateClientScopes(scopes) {
  const list = scopes === undefined ? ['openid', 'offline_access', 'mcp:read', 'mcp:call']
    : (Array.isArray(scopes) ? scopes : String(scopes).split(/\s+/).filter(Boolean));
  if (!list.length || list.some((s) => !OAUTH_SCOPES.includes(s))) {
    fail('INVALID_ARGUMENTS', `scopes must be a subset of ${OAUTH_SCOPES.join(', ')}.`);
  }
  return [...new Set(list)];
}

class OAuthStore {
  constructor(database, cipher, audit, identity, { now = () => new Date() } = {}) {
    if (!database || !cipher) throw new Error('OAuthStore requires a database and secret cipher.');
    this.database = database; this.cipher = cipher; this.auditService = audit || null;
    this.identity = identity || null; this.now = now;
  }
  async audit(tx, actor, tenantId, eventType, resourceType, resourceId, details = {}, outcome = 'ok') {
    if (!this.auditService) return null;
    return this.auditService.append({
      tenantId: tenantId || null,
      actorType: actor?.system ? 'system' : actor?.userId ? 'user' : 'anonymous',
      actorId: actor?.userId || (actor?.system ? 'system' : null),
      eventType, resourceType, resourceId: resourceId ? String(resourceId) : null, outcome,
      details, createdAt: this.now(),
    }, tx);
  }
  encryptJson(value, context) { return this.cipher.encrypt(JSON.stringify(value), context); }
  decryptJson(row, context) { return JSON.parse(this.cipher.decrypt(encryptedRecord(row), context)); }

  // ---- oidc-provider adapter -------------------------------------------
  // Interface per oidc-provider docs: upsert/find/findByUid/findByUserCode/
  // consume/destroy/revokeByGrantId. Payloads are encrypted at rest.
  adapter(model) {
    const store = this;
    const contextFor = (id) => ({ tenant_id: 'deployment', purpose: 'oidc-model-v1', model, id: String(id) });
    return {
      async upsert(id, payload, expiresIn) {
        const encrypted = store.encryptJson(payload, contextFor(id));
        const expiresAt = typeof expiresIn === 'number' && Number.isFinite(expiresIn)
          ? new Date(store.now().getTime() + expiresIn * 1000) : null;
        await store.database.query(`
          INSERT INTO oidc_models (model, id, grant_id, uid, user_code,
            key_id, wrapped_key, wrapped_key_nonce, wrapped_key_tag, ciphertext, nonce, auth_tag,
            expires_at, consumed_at)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
          ON CONFLICT (model, id) DO UPDATE SET
            grant_id=EXCLUDED.grant_id, uid=EXCLUDED.uid, user_code=EXCLUDED.user_code,
            key_id=EXCLUDED.key_id, wrapped_key=EXCLUDED.wrapped_key,
            wrapped_key_nonce=EXCLUDED.wrapped_key_nonce, wrapped_key_tag=EXCLUDED.wrapped_key_tag,
            ciphertext=EXCLUDED.ciphertext, nonce=EXCLUDED.nonce, auth_tag=EXCLUDED.auth_tag,
            expires_at=EXCLUDED.expires_at, consumed_at=EXCLUDED.consumed_at, updated_at=now()`,
        [model, String(id), payload.grantId || null, payload.uid || null, payload.userCode || null,
          ...encryptedColumns(encrypted), expiresAt,
          payload.consumed ? new Date(payload.consumed * 1000) : null]);
      },
      async find(id) {
        if (!id) return undefined;
        const { rows } = await store.database.query(
          'SELECT * FROM oidc_models WHERE model=$1 AND id=$2', [model, String(id)]);
        const row = rows[0];
        if (!row) return undefined;
        if (row.expires_at && new Date(row.expires_at) <= store.now()) return undefined;
        try { return store.decryptJson(row, contextFor(id)); }
        catch { return undefined; } // tampered/undecryptable model is not authority
      },
      async findByUid(uid) {
        const { rows } = await store.database.query(
          'SELECT id FROM oidc_models WHERE model=$1 AND uid=$2', [model, String(uid)]);
        return rows[0] ? this.find(rows[0].id) : undefined;
      },
      async findByUserCode(userCode) {
        const { rows } = await store.database.query(
          'SELECT id FROM oidc_models WHERE model=$1 AND user_code=$2', [model, String(userCode)]);
        return rows[0] ? this.find(rows[0].id) : undefined;
      },
      async consume(id) {
        const payload = await this.find(id);
        if (!payload) return;
        payload.consumed = Math.floor(store.now().getTime() / 1000);
        const { rows } = await store.database.query(
          'SELECT expires_at FROM oidc_models WHERE model=$1 AND id=$2', [model, String(id)]);
        const remaining = rows[0]?.expires_at
          ? Math.max(1, Math.floor((new Date(rows[0].expires_at) - store.now()) / 1000)) : undefined;
        await this.upsert(id, payload, remaining);
      },
      async destroy(id) {
        await store.database.query('DELETE FROM oidc_models WHERE model=$1 AND id=$2', [model, String(id)]);
      },
      async revokeByGrantId(grantId) {
        await store.database.query(
          `DELETE FROM oidc_models WHERE grant_id=$1 AND model = ANY($2::text[])`,
          [String(grantId), [...GRANTABLE]]);
      },
    };
  }
  async cleanupExpired() {
    const result = await this.database.query(
      'DELETE FROM oidc_models WHERE expires_at IS NOT NULL AND expires_at <= $1', [this.now()]);
    await this.database.query(
      'DELETE FROM upstream_oauth_flows WHERE expires_at <= $1 AND consumed_at IS NULL', [this.now()]);
    await this.database.query(
      'DELETE FROM oauth_revoked_tokens WHERE expires_at IS NOT NULL AND expires_at <= $1', [this.now()]);
    return { removed: result.rowCount || 0 };
  }

  // ---- embedded provider state ------------------------------------------
  async getProviderState(key) {
    const { rows } = await this.database.query('SELECT * FROM oauth_provider_state WHERE key=$1', [key]);
    if (!rows[0]) return null;
    return this.decryptJson(rows[0], { tenant_id: 'deployment', purpose: 'oauth-provider-state-v1', key });
  }
  async setProviderState(key, value) {
    const encrypted = this.encryptJson(value,
      { tenant_id: 'deployment', purpose: 'oauth-provider-state-v1', key });
    await this.database.query(`
      INSERT INTO oauth_provider_state (key, key_id, wrapped_key, wrapped_key_nonce, wrapped_key_tag,
        ciphertext, nonce, auth_tag)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
      ON CONFLICT (key) DO UPDATE SET key_id=EXCLUDED.key_id, wrapped_key=EXCLUDED.wrapped_key,
        wrapped_key_nonce=EXCLUDED.wrapped_key_nonce, wrapped_key_tag=EXCLUDED.wrapped_key_tag,
        ciphertext=EXCLUDED.ciphertext, nonce=EXCLUDED.nonce, auth_tag=EXCLUDED.auth_tag, updated_at=now()`,
    [key, ...encryptedColumns(encrypted)]);
  }

  // ---- OAuth clients (embedded authorization server) ---------------------
  // Clients are oidc-provider Client models in the adapter table; the secret
  // (when any) exists only inside the encrypted payload and is shown once.
  async createClient(actor, { clientId, name, redirectUris, scopes, tokenEndpointAuthMethod = 'none',
    grantTypes = ['authorization_code', 'refresh_token'] } = {}) {
    if (!actor?.system) {
      if (!actor?.tenantId || !['owner', 'admin'].includes(actor.role) ||
          !(actor.scopes || []).includes('admin:tokens')) {
        fail('FORBIDDEN', 'Administrator role and admin:tokens scope are required.', 403);
      }
    }
    const id = clientId ? String(clientId) : `mbc_${crypto.randomBytes(18).toString('base64url')}`;
    if (!/^[A-Za-z0-9._~-]{3,128}$/.test(id)) fail('INVALID_ARGUMENTS', 'client_id is invalid.');
    const uris = validateRedirectUris(redirectUris);
    const scopeList = validateClientScopes(scopes);
    if (!['none', 'client_secret_basic', 'client_secret_post'].includes(tokenEndpointAuthMethod)) {
      fail('INVALID_ARGUMENTS', 'token_endpoint_auth_method must be none, client_secret_basic or client_secret_post.');
    }
    const grants = [...new Set(grantTypes)];
    if (!grants.length || grants.some((g) => !['authorization_code', 'refresh_token'].includes(g))) {
      fail('INVALID_ARGUMENTS', 'Only authorization_code and refresh_token grants are supported.');
    }
    const existing = await this.adapter('Client').find(id);
    if (existing) fail('CONFLICT', 'client_id already exists.', 409);
    const secret = tokenEndpointAuthMethod === 'none' ? null : crypto.randomBytes(32).toString('base64url');
    const payload = {
      client_id: id, client_name: name ? String(name).slice(0, 128) : id,
      redirect_uris: uris, grant_types: grants, response_types: ['code'],
      token_endpoint_auth_method: tokenEndpointAuthMethod,
      scope: scopeList.join(' '),
      ...(secret ? { client_secret: secret } : {}),
      // Tenant that registered the client (informational; user consent still
      // binds the grant to the consenting user's tenant).
      tenant_id: actor?.tenantId || null,
      created_at: Math.floor(this.now().getTime() / 1000),
    };
    await this.adapter('Client').upsert(id, payload);
    await this.audit(null, actor, actor?.tenantId || null, 'oauth.client_created', 'oauth_client', id,
      { redirect_uris: uris, scopes: scopeList, token_endpoint_auth_method: tokenEndpointAuthMethod });
    return { client: publicClient(payload), ...(secret ? { client_secret: secret } : {}) };
  }
  async listClients(actor) {
    if (!actor?.system && (!['owner', 'admin'].includes(actor?.role) ||
        !(actor.scopes || []).includes('admin:tokens'))) {
      fail('FORBIDDEN', 'Administrator role and admin:tokens scope are required.', 403);
    }
    const { rows } = await this.database.query(
      "SELECT id FROM oidc_models WHERE model='Client' ORDER BY created_at");
    const clients = [];
    for (const row of rows) {
      const payload = await this.adapter('Client').find(row.id);
      if (!payload) continue;
      if (!actor?.system && payload.tenant_id && payload.tenant_id !== actor.tenantId) continue;
      clients.push(publicClient(payload));
    }
    return clients;
  }
  async deleteClient(actor, clientId) {
    if (!actor?.system && (!['owner', 'admin'].includes(actor?.role) ||
        !(actor.scopes || []).includes('admin:tokens'))) {
      fail('FORBIDDEN', 'Administrator role and admin:tokens scope are required.', 403);
    }
    const payload = await this.adapter('Client').find(String(clientId));
    if (!payload || (!actor?.system && payload.tenant_id && payload.tenant_id !== actor.tenantId)) {
      fail('NOT_FOUND', 'OAuth client not found.', 404);
    }
    await this.adapter('Client').destroy(String(clientId));
    await this.audit(null, actor, actor?.tenantId || null, 'oauth.client_deleted', 'oauth_client',
      String(clientId), {});
    return { deleted: true, client_id: String(clientId) };
  }

  // ---- external identity mappings ----------------------------------------
  async mapExternalIdentity(actor, { issuer, subject, userId, scopes, serverRestrictions } = {}) {
    if (!actor?.system) {
      if (!actor?.tenantId || !['owner', 'admin'].includes(actor.role) ||
          !(actor.scopes || []).includes('admin:users')) {
        fail('FORBIDDEN', 'Administrator role and admin:users scope are required.', 403);
      }
    }
    const tenantId = actor?.tenantId;
    if (!tenantId) fail('INVALID_ARGUMENTS', 'A tenant actor is required.');
    if (!issuer || String(issuer).length > 512) fail('INVALID_ARGUMENTS', 'issuer is required.');
    if (!subject || String(subject).length > 512) fail('INVALID_ARGUMENTS', 'subject is required.');
    if (!UUID_RE.test(userId || '')) fail('INVALID_ARGUMENTS', 'user_id must be a user id.');
    const scopeList = scopes === undefined ? ['mcp:read', 'mcp:call']
      : [...new Set(scopes)].filter((s) => GATEWAY_SCOPES.includes(s));
    if (scopes !== undefined && scopeList.length !== [...new Set(scopes)].length) {
      fail('INVALID_ARGUMENTS', `scopes must be a subset of ${GATEWAY_SCOPES.join(', ')}.`);
    }
    const restrictions = serverRestrictions === undefined ? null : serverRestrictions;
    if (restrictions !== null && (!Array.isArray(restrictions) ||
        restrictions.some((s) => typeof s !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(s)))) {
      fail('INVALID_ARGUMENTS', 'server_restrictions must be an array of server ids.');
    }
    return this.database.transaction(async (tx) => {
      const member = await tx.query(
        'SELECT 1 FROM organization_memberships WHERE tenant_id=$1 AND user_id=$2', [tenantId, userId]);
      if (!member.rows[0]) fail('NOT_FOUND', 'User not found.', 404);
      const { rows } = await tx.query(`
        INSERT INTO external_identities (tenant_id, issuer, subject, user_id, scopes,
          server_restrictions, status, created_by)
        VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,'active',$7)
        ON CONFLICT (tenant_id, issuer, subject) DO UPDATE SET
          user_id=EXCLUDED.user_id, scopes=EXCLUDED.scopes,
          server_restrictions=EXCLUDED.server_restrictions, status='active', updated_at=now()
        RETURNING *`,
      [tenantId, String(issuer), String(subject), userId, JSON.stringify(scopeList),
        restrictions === null ? null : JSON.stringify(restrictions),
        actor.system ? null : actor.userId]);
      await this.audit(tx, actor, tenantId, 'oauth.external_identity_mapped', 'external_identity',
        `${issuer}|${subject}`, { user_id: userId, scopes: scopeList });
      return publicExternalIdentity(rows[0]);
    });
  }
  async listExternalIdentities(actor) {
    if (!actor?.system && (!['owner', 'admin'].includes(actor?.role) ||
        !(actor.scopes || []).includes('admin:users'))) {
      fail('FORBIDDEN', 'Administrator role and admin:users scope are required.', 403);
    }
    const { rows } = await this.database.query(
      'SELECT * FROM external_identities WHERE tenant_id=$1 ORDER BY created_at', [actor.tenantId]);
    return rows.map(publicExternalIdentity);
  }
  async deleteExternalIdentity(actor, { issuer, subject } = {}) {
    if (!actor?.system && (!['owner', 'admin'].includes(actor?.role) ||
        !(actor.scopes || []).includes('admin:users'))) {
      fail('FORBIDDEN', 'Administrator role and admin:users scope are required.', 403);
    }
    const result = await this.database.query(
      'DELETE FROM external_identities WHERE tenant_id=$1 AND issuer=$2 AND subject=$3',
      [actor.tenantId, String(issuer || ''), String(subject || '')]);
    if (!result.rowCount) fail('NOT_FOUND', 'External identity not found.', 404);
    await this.audit(null, actor, actor.tenantId, 'oauth.external_identity_deleted',
      'external_identity', `${issuer}|${subject}`, {});
    return { deleted: true };
  }
  async findExternalIdentity(issuer, subject) {
    const { rows } = await this.database.query(
      `SELECT * FROM external_identities WHERE issuer=$1 AND subject=$2 AND status='active'`,
      [issuer, subject]);
    return rows[0] || null;
  }

  // ---- external JWT revocation denylist -----------------------------------
  async revokeExternalToken(actor, { issuer, jti, token, reason, expiresAt } = {}) {
    if (!actor?.system && (!['owner', 'admin'].includes(actor?.role) ||
        !(actor.scopes || []).includes('admin:tokens'))) {
      fail('FORBIDDEN', 'Administrator role and admin:tokens scope are required.', 403);
    }
    if (!issuer) fail('INVALID_ARGUMENTS', 'issuer is required.');
    const hash = jti ? sha256Hex(`jti:${jti}`) : token ? sha256Hex(`token:${token}`) : null;
    if (!hash) fail('INVALID_ARGUMENTS', 'jti or token is required.');
    await this.database.query(`
      INSERT INTO oauth_revoked_tokens (issuer, token_hash, tenant_id, reason, expires_at)
      VALUES ($1,$2,$3,$4,$5) ON CONFLICT (issuer, token_hash) DO NOTHING`,
    [String(issuer), hash, actor?.tenantId || null,
      reason ? String(reason).slice(0, 128) : null, expiresAt || null]);
    await this.audit(null, actor, actor?.tenantId || null, 'oauth.external_token_revoked',
      'oauth_token', hash.slice(0, 16), { issuer: String(issuer) });
    return { revoked: true };
  }
  async isExternalTokenRevoked(issuer, { jti, token } = {}) {
    const hashes = [];
    if (jti) hashes.push(sha256Hex(`jti:${jti}`));
    if (token) hashes.push(sha256Hex(`token:${token}`));
    if (!hashes.length) return false;
    const { rows } = await this.database.query(
      'SELECT 1 FROM oauth_revoked_tokens WHERE issuer=$1 AND token_hash = ANY($2::text[])',
      [issuer, hashes]);
    return Boolean(rows[0]);
  }

  // ---- synthetic per-grant credential --------------------------------------
  // One api_tokens row per OAuth grant (embedded) or per
  // (issuer, subject, client) (external). Its plaintext is random, hashed and
  // never disclosed. Revoking the row is an admin kill switch for that grant;
  // a fresh grant gets a fresh row. Scopes/expiry track the live grant.
  async syntheticToken({ tenantId, userId, key, name, scopes, serverRestrictions, expiresAt }) {
    const prefix = `oauth_${sha256Hex(key).slice(0, 32)}`;
    const scopeList = [...new Set(scopes)].filter((s) => GATEWAY_SCOPES.includes(s));
    const existing = (await this.database.query(
      'SELECT * FROM api_tokens WHERE token_prefix=$1', [prefix])).rows[0];
    if (existing) {
      if (existing.tenant_id !== tenantId || existing.user_id !== userId) {
        fail('UNAUTHORIZED', 'A valid Bearer <redacted> is required.', 401);
      }
      if (existing.revoked_at) fail('UNAUTHORIZED', 'A valid Bearer <redacted> is required.', 401);
      const stale = JSON.stringify(existing.scopes) !== JSON.stringify(scopeList) ||
        JSON.stringify(existing.server_restrictions) !== JSON.stringify(serverRestrictions ?? null) ||
        (expiresAt && (!existing.expires_at || new Date(existing.expires_at) < new Date(expiresAt)));
      if (stale) {
        await this.database.query(
          `UPDATE api_tokens SET scopes=$1::jsonb, server_restrictions=$2::jsonb,
             expires_at=GREATEST(expires_at, $3)
           WHERE tenant_id=$4 AND id=$5 AND revoked_at IS NULL`,
        [JSON.stringify(scopeList),
          serverRestrictions == null ? null : JSON.stringify(serverRestrictions),
          expiresAt || null, tenantId, existing.id]);
      }
      return { id: existing.id, prefix };
    }
    const id = crypto.randomUUID();
    const plaintext = crypto.randomBytes(32).toString('base64url');
    try {
      await this.database.query(`
        INSERT INTO api_tokens (id, tenant_id, user_id, name, token_prefix, token_hash, scopes,
          server_restrictions, expires_at, created_by)
        VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9,NULL)`,
      [id, tenantId, userId, String(name).slice(0, 128), prefix, sha256Hex(plaintext),
        JSON.stringify(scopeList),
        serverRestrictions == null ? null : JSON.stringify(serverRestrictions),
        expiresAt || null]);
    } catch (error) {
      // Concurrent first use of the same grant: the other writer won.
      if (error?.code === '23505') {
        return this.syntheticToken({ tenantId, userId, key, name, scopes, serverRestrictions, expiresAt });
      }
      throw error;
    }
    return { id, prefix };
  }
}

function publicClient(payload) {
  return { client_id: payload.client_id, client_name: payload.client_name || null,
    redirect_uris: payload.redirect_uris, grant_types: payload.grant_types,
    response_types: payload.response_types,
    token_endpoint_auth_method: payload.token_endpoint_auth_method,
    scope: payload.scope, tenant_id: payload.tenant_id || null };
}
function publicExternalIdentity(row) {
  return row && { tenant_id: row.tenant_id, issuer: row.issuer, subject: row.subject,
    user_id: row.user_id, scopes: row.scopes, server_restrictions: row.server_restrictions,
    status: row.status, created_at: iso(row.created_at), updated_at: iso(row.updated_at) };
}

module.exports = { OAuthStore, OAuthError, sha256Hex, validateRedirectUris, validateClientScopes,
  encryptedColumns, encryptedRecord, ENCRYPTED_SQL, publicClient, publicExternalIdentity };
