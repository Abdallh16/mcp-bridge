'use strict';
// Gateway OAuth/OIDC configuration (Stage 4). Two independent modes, either
// or both, product mode only:
//   external - this gateway is an OAuth resource server for an external IdP
//              (issuer/audience/JWKS validated with jose).
//   embedded - this gateway is its own authorization server (oidc-provider)
//              for self-hosted deployments without an external IdP.
// Default is off; API tokens keep working in every mode.
const { SCOPES } = require('../identity/service');

const GATEWAY_SCOPES = SCOPES;
const OAUTH_SCOPES = ['openid', 'profile', 'email', 'offline_access', ...GATEWAY_SCOPES];

function isLoopback(hostname) {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1' || hostname === '[::1]';
}
function parsePublicUrl(value) {
  if (!value) return null;
  let url;
  try { url = new URL(String(value)); } catch { throw new Error('MCP_BRIDGE_PUBLIC_URL must be a valid URL.'); }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error('MCP_BRIDGE_PUBLIC_URL must not contain credentials, query or fragment.');
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback(url.hostname))) {
    throw new Error('MCP_BRIDGE_PUBLIC_URL must be https (http is allowed only on loopback for local development).');
  }
  if (url.pathname !== '/' && url.pathname !== '') {
    throw new Error('MCP_BRIDGE_PUBLIC_URL must be an origin without a path; the gateway issuer is the origin.');
  }
  return url.origin;
}
function parseIssuer(value, label) {
  if (!value) return null;
  let url;
  try { url = new URL(String(value)); } catch { throw new Error(`${label} must be a valid URL.`); }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error(`${label} must not contain credentials, query or fragment.`);
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback(url.hostname))) {
    throw new Error(`${label} must be https (http is allowed only on loopback for local development).`);
  }
  return String(value).replace(/\/$/, '');
}
function parseJsonObject(value, label) {
  if (!value) return null;
  let parsed;
  try { parsed = typeof value === 'string' ? JSON.parse(value) : value; }
  catch { throw new Error(`${label} must contain valid JSON.`); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label} must contain a JSON object.`);
  }
  return parsed;
}
function bool(value, fallback = false) {
  if (value === undefined || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
}
function positiveInt(value, fallback, max) {
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? Math.min(parsed, max) : fallback;
}

// Accepts either an env map (production) or a plain object (tests /
// programmatic use) with the same field names minus the env prefix handling
// done by oauthConfigFromEnv.
function normalizeOAuthConfig(raw = {}) {
  const mode = String(raw.mode || 'off').toLowerCase();
  if (!['off', 'external', 'embedded', 'both'].includes(mode)) {
    throw new Error('MCP_BRIDGE_OAUTH_MODE must be off, external, embedded or both.');
  }
  const externalEnabled = mode === 'external' || mode === 'both';
  const embeddedEnabled = mode === 'embedded' || mode === 'both';
  const publicUrl = parsePublicUrl(raw.publicUrl);
  if (mode !== 'off' && !publicUrl) {
    throw new Error('MCP_BRIDGE_PUBLIC_URL is required when gateway OAuth is enabled.');
  }
  const resource = publicUrl ? `${publicUrl}/mcp` : null;
  let external = null;
  if (externalEnabled) {
    const issuer = parseIssuer(raw.external?.issuer, 'MCP_BRIDGE_EXTERNAL_OIDC_ISSUER');
    if (!issuer) throw new Error('MCP_BRIDGE_EXTERNAL_OIDC_ISSUER is required in external OAuth mode.');
    const audience = raw.external?.audience ? String(raw.external.audience) : resource;
    const jwksUri = raw.external?.jwksUri ? parseIssuer(raw.external.jwksUri, 'MCP_BRIDGE_EXTERNAL_OIDC_JWKS_URI') : null;
    const allowedJwksOrigins = (raw.external?.allowedJwksOrigins || []).map((origin) => {
      const parsed = parseIssuer(origin, 'MCP_BRIDGE_EXTERNAL_OIDC_JWKS_ORIGINS');
      return new URL(parsed).origin;
    });
    const scopeMap = parseJsonObject(raw.external?.scopeMap, 'MCP_BRIDGE_EXTERNAL_OIDC_SCOPE_MAP') || {};
    for (const [from, to] of Object.entries(scopeMap)) {
      if (!GATEWAY_SCOPES.includes(to)) {
        throw new Error(`MCP_BRIDGE_EXTERNAL_OIDC_SCOPE_MAP maps ${from} to unknown gateway scope ${to}.`);
      }
    }
    external = {
      issuer, audience, jwksUri, allowedJwksOrigins, scopeMap,
      tenantClaim: raw.external?.tenantClaim ? String(raw.external.tenantClaim) : null,
      tenantClaimMap: parseJsonObject(raw.external?.tenantClaimMap, 'MCP_BRIDGE_EXTERNAL_OIDC_TENANT_MAP') || {},
      emailClaim: raw.external?.emailClaim ? String(raw.external.emailClaim) : 'email',
      clockToleranceSec: positiveInt(raw.external?.clockToleranceSec, 60, 600),
      // Stateless JWTs cannot be un-issued: cap accepted lifetime so the
      // revocation window (denylist + mapping disable aside) stays bounded.
      maxTokenLifetimeSec: positiveInt(raw.external?.maxTokenLifetimeSec, 3600, 86400),
    };
  }
  let embedded = null;
  if (embeddedEnabled) {
    embedded = {
      issuer: publicUrl,
      dynamicRegistration: bool(raw.embedded?.dynamicRegistration, false),
      accessTokenTtlSec: positiveInt(raw.embedded?.accessTokenTtlSec, 3600, 86400),
      refreshTokenTtlSec: positiveInt(raw.embedded?.refreshTokenTtlSec, 30 * 86400, 365 * 86400),
      authorizationCodeTtlSec: positiveInt(raw.embedded?.authorizationCodeTtlSec, 120, 600),
      sessionTtlSec: positiveInt(raw.embedded?.sessionTtlSec, 86400, 30 * 86400),
      signingKeysJson: raw.embedded?.signingKeysJson || null,
      cookieKeys: raw.embedded?.cookieKeys || null,
    };
  }
  return { mode, publicUrl, resource, external, embedded };
}

function oauthConfigFromEnv(env = process.env) {
  return normalizeOAuthConfig({
    mode: env.MCP_BRIDGE_OAUTH_MODE || 'off',
    publicUrl: env.MCP_BRIDGE_PUBLIC_URL,
    external: {
      issuer: env.MCP_BRIDGE_EXTERNAL_OIDC_ISSUER,
      audience: env.MCP_BRIDGE_EXTERNAL_OIDC_AUDIENCE,
      jwksUri: env.MCP_BRIDGE_EXTERNAL_OIDC_JWKS_URI,
      allowedJwksOrigins: env.MCP_BRIDGE_EXTERNAL_OIDC_JWKS_ORIGINS
        ? env.MCP_BRIDGE_EXTERNAL_OIDC_JWKS_ORIGINS.split(',').map((s) => s.trim()).filter(Boolean) : [],
      scopeMap: env.MCP_BRIDGE_EXTERNAL_OIDC_SCOPE_MAP,
      tenantClaim: env.MCP_BRIDGE_EXTERNAL_OIDC_TENANT_CLAIM,
      tenantClaimMap: env.MCP_BRIDGE_EXTERNAL_OIDC_TENANT_MAP,
      clockToleranceSec: env.MCP_BRIDGE_EXTERNAL_OIDC_CLOCK_TOLERANCE_SEC,
      maxTokenLifetimeSec: env.MCP_BRIDGE_EXTERNAL_OIDC_MAX_TOKEN_LIFETIME_SEC,
    },
    embedded: {
      dynamicRegistration: env.MCP_BRIDGE_OAUTH_DYNAMIC_REGISTRATION,
      accessTokenTtlSec: env.MCP_BRIDGE_OAUTH_ACCESS_TOKEN_TTL_SEC,
      refreshTokenTtlSec: env.MCP_BRIDGE_OAUTH_REFRESH_TOKEN_TTL_SEC,
      signingKeysJson: env.MCP_BRIDGE_OAUTH_SIGNING_KEYS_JSON,
      cookieKeys: env.MCP_BRIDGE_OAUTH_COOKIE_KEYS
        ? env.MCP_BRIDGE_OAUTH_COOKIE_KEYS.split(',').map((s) => s.trim()).filter(Boolean) : null,
    },
  });
}

module.exports = { normalizeOAuthConfig, oauthConfigFromEnv, GATEWAY_SCOPES, OAUTH_SCOPES, isLoopback };
