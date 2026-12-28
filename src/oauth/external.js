'use strict';
// External OIDC resource-server mode: the gateway accepts JWT access tokens
// issued by an operator-configured IdP and maps them to a tenant membership.
// Validation is done by jose (signature, issuer, audience, expiry); this
// module only adds discovery pinning, scope/tenant mapping and the local
// revocation policy. No home-grown JWT verification.
//
// Revocation policy for stateless JWTs (documented in docs/OAUTH.md):
//   1. accepted token lifetime is capped (exp - iat <= maxTokenLifetimeSec);
//   2. an admin denylist (by jti hash, or whole-token hash) rejects a token
//      immediately;
//   3. disabling the external-identity mapping, membership, user or
//      organization rejects every token for that subject immediately,
//      because mapping + membership are re-checked on each request.
const { jwtVerify, createRemoteJWKSet, decodeJwt, customFetch } = require('jose');
const { OAuthError } = require('./store');

const ALGORITHMS = ['RS256', 'PS256', 'ES256', 'EdDSA'];

class ExternalOidcVerifier {
  // fetchJson(url, {signal}) and pinnedFetch(url, options) are injected by
  // the gateway so discovery/JWKS traffic goes through the same SSRF-pinned
  // egress (DNS validation + socket pinning / explicit proxy) as upstream
  // MCP traffic. They must never follow redirects.
  constructor(config, store, identity, { fetchJson, pinnedFetch, now = () => new Date() } = {}) {
    this.config = config; this.store = store; this.identity = identity;
    this.fetchJson = fetchJson; this.pinnedFetch = pinnedFetch; this.now = now;
    this.discovery = null; this.discoveryAt = 0; this.jwks = null;
  }
  async discover(signal) {
    const fresh = this.discovery && this.now().getTime() - this.discoveryAt < 10 * 60000;
    if (fresh) return this.discovery;
    const { issuer } = this.config;
    let metadata = null;
    if (!this.config.jwksUri) {
      metadata = await this.fetchJson(`${issuer}/.well-known/openid-configuration`, { signal })
        .catch(() => null);
      if (!metadata) {
        metadata = await this.fetchJson(`${issuer}/.well-known/oauth-authorization-server`, { signal })
          .catch(() => null);
      }
      if (!metadata || typeof metadata !== 'object') {
        throw new OAuthError('AUTH_REQUIRED', 'External identity provider discovery failed.', 502);
      }
      // Issuer pinning: the discovery document must claim exactly the
      // configured issuer, byte for byte.
      if (metadata.issuer !== issuer) {
        throw new OAuthError('AUTH_REQUIRED', 'External identity provider issuer mismatch.', 502);
      }
      if (typeof metadata.jwks_uri !== 'string' || !metadata.jwks_uri) {
        throw new OAuthError('AUTH_REQUIRED', 'External identity provider has no JWKS URI.', 502);
      }
    }
    const jwksUri = this.config.jwksUri || metadata.jwks_uri;
    let jwksUrl;
    // Raw-string hygiene: URL parsing strips tabs/newlines, so a
    // discovery document must not smuggle a different URI than declared.
    if (typeof jwksUri !== 'string' || jwksUri.length > 2048 ||
        /[\s\u0000-\u001f\u007f]/.test(jwksUri)) {
      throw new OAuthError('AUTH_REQUIRED', 'External identity provider JWKS URI is invalid.', 502);
    }
    try { jwksUrl = new URL(jwksUri); } catch {
      throw new OAuthError('AUTH_REQUIRED', 'External identity provider JWKS URI is invalid.', 502);
    }
    if (jwksUrl.username || jwksUrl.password || jwksUrl.hash) {
      throw new OAuthError('AUTH_REQUIRED', 'External identity provider JWKS URI is invalid.', 502);
    }
    const issuerOrigin = new URL(issuer).origin;
    // JWKS origin pinning: same origin as the issuer, or an origin the
    // operator explicitly allowlisted. A compromised discovery document
    // cannot silently move key material to another origin.
    if (jwksUrl.origin !== issuerOrigin &&
        !this.config.allowedJwksOrigins.includes(jwksUrl.origin)) {
      throw new OAuthError('AUTH_REQUIRED',
        'External identity provider JWKS origin is not pinned; allowlist it explicitly to accept it.', 502);
    }
    if (jwksUrl.protocol !== 'https:' && jwksUrl.hostname !== '127.0.0.1' &&
        jwksUrl.hostname !== 'localhost' && jwksUrl.hostname !== '[::1]') {
      throw new OAuthError('AUTH_REQUIRED', 'External identity provider JWKS URI must be https.', 502);
    }
    this.jwks = createRemoteJWKSet(jwksUrl, {
      cacheMaxAge: 10 * 60000, cooldownDuration: 30000,
      ...(this.pinnedFetch ? { [customFetch]: this.pinnedFetch } : {}),
    });
    this.discovery = { metadata, jwksUri };
    this.discoveryAt = this.now().getTime();
    return this.discovery;
  }
  mapScopes(claims) {
    const raw = typeof claims.scope === 'string' ? claims.scope.split(/\s+/)
      : Array.isArray(claims.scp) ? claims.scp
      : typeof claims.scp === 'string' ? claims.scp.split(/\s+/) : [];
    const mapped = [];
    for (const scope of raw) {
      if (typeof scope !== 'string' || !scope || scope.length > 256) continue;
      const target = this.config.scopeMap[scope] || scope;
      if (typeof target === 'string' && target) mapped.push(target);
    }
    return [...new Set(mapped)];
  }
  async resolveMapping(claims) {
    const subject = String(claims.sub);
    const explicit = await this.store.findExternalIdentity(this.config.issuer, subject);
    if (explicit) {
      return { tenantId: explicit.tenant_id, userId: explicit.user_id,
        scopes: explicit.scopes || [], serverRestrictions: explicit.server_restrictions };
    }
    // Optional claim-based mapping: a configured tenant claim value maps to
    // an organization slug, and the subject is matched to an existing member
    // by verified email. This never creates users or memberships.
    if (this.config.tenantClaim) {
      const claimValue = claims[this.config.tenantClaim];
      const slug = typeof claimValue === 'string'
        ? (this.config.tenantClaimMap[claimValue] || claimValue) : null;
      const email = claims[this.config.emailClaim];
      if (slug && typeof email === 'string' && claims.email_verified === true && this.identity) {
        const org = await this.identity.getOrganizationBySlug(slug).catch(() => null);
        if (org) {
          const { rows } = await this.store.database.query(
            `SELECT m.user_id FROM organization_memberships m JOIN users u ON u.id=m.user_id
             WHERE m.tenant_id=$1 AND u.email=$2 AND m.status='active' AND u.status='active'`,
            [org.id, email.toLowerCase()]);
          if (rows[0]) {
            return { tenantId: org.id, userId: rows[0].user_id, scopes: null, serverRestrictions: null };
          }
        }
      }
    }
    return null;
  }
  async authenticate(token, signal) {
    const unauthorized = () => new OAuthError('UNAUTHORIZED', 'A valid Bearer <redacted> is required.', 401);
    let header;
    try { header = decodeJwt(token); } catch { throw unauthorized(); }
    if (header.iss !== this.config.issuer) throw unauthorized();
    await this.discover(signal);
    let claims;
    try {
      ({ payload: claims } = await jwtVerify(token, this.jwks, {
        issuer: this.config.issuer,
        audience: this.config.audience,
        algorithms: ALGORITHMS,
        clockTolerance: this.config.clockToleranceSec,
        currentDate: this.now(),
      }));
    } catch { throw unauthorized(); }
    const nowSec = Math.floor(this.now().getTime() / 1000);
    if (typeof claims.sub !== 'string' || !claims.sub || claims.sub.length > 512 ||
        typeof claims.exp !== 'number' || typeof claims.iat !== 'number' ||
        !Number.isFinite(claims.exp) || !Number.isFinite(claims.iat)) {
      throw unauthorized();
    }
    if (claims.jti !== undefined &&
        (typeof claims.jti !== 'string' || claims.jti.length > 512)) throw unauthorized();
    if (claims.exp <= claims.iat ||
        claims.iat > nowSec + this.config.clockToleranceSec) throw unauthorized();
    if (claims.exp - claims.iat > this.config.maxTokenLifetimeSec) throw unauthorized();
    if (claims.nbf && claims.nbf > nowSec + this.config.clockToleranceSec) throw unauthorized();
    if (await this.store.isExternalTokenRevoked(this.config.issuer,
      { jti: claims.jti, token })) throw unauthorized();
    const mapping = await this.resolveMapping(claims);
    if (!mapping) throw unauthorized();
    const tokenScopes = this.mapScopes(claims);
    // Effective scopes: intersection of token scopes and mapping scopes
    // (when the mapping restricts them). Role capping happens in identity.
    const scopes = mapping.scopes === null ? tokenScopes
      : tokenScopes.filter((s) => mapping.scopes.includes(s));
    const clientId = [claims.azp, claims.client_id]
      .find((value) => typeof value === 'string' && value && value.length <= 512) ||
      'unknown-client';
    const synthetic = await this.store.syntheticToken({
      tenantId: mapping.tenantId, userId: mapping.userId,
      key: `external:${this.config.issuer}:${claims.sub}:${clientId}`,
      name: `external oidc ${clientId}`,
      scopes, serverRestrictions: mapping.serverRestrictions,
      expiresAt: new Date(claims.exp * 1000),
    });
    const principal = await this.identity.principalForUser(mapping.tenantId, mapping.userId, {
      scopes, tokenId: synthetic.id, tokenPrefix: synthetic.prefix,
      serverRestrictions: mapping.serverRestrictions, authMethod: 'external_oidc',
    });
    principal.oauth = { issuer: this.config.issuer, subject: String(claims.sub), clientId,
      jti: claims.jti || null, expiresAt: claims.exp };
    return principal;
  }
}

module.exports = { ExternalOidcVerifier };
