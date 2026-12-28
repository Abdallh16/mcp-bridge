'use strict';
const { IdentityError } = require('./service');

// Minimum versioned control plane. The gateway authenticates the API token
// first; every handler here is tenant-scoped through the principal, so IDs
// from another organization resolve to 404, never to data.
async function handleAdminApi(identity, principal, method, pathname, body = {}, query = new URLSearchParams()) {
  if (!identity) throw new IdentityError('NOT_FOUND', 'Admin API is available in product mode only.', 404);
  const actor = principal;
  const segments = pathname.split('/').filter(Boolean); // api, v1, ...
  const resource = segments[2];
  const id = segments[3] ? decodeURIComponent(segments[3]) : null;
  const action = segments[4] || null;
  const mustRotateAllowed = resource === 'tokens' || resource === 'me';
  if (principal.mustRotate && !mustRotateAllowed) {
    throw new IdentityError('TOKEN_ROTATION_REQUIRED', 'This imported token must be rotated before further use.', 403);
  }
  if (method === 'GET' && resource === 'me' && !id) {
    return { status: 200, body: { tenant_id: principal.tenantId, organization_slug: principal.organizationSlug,
      user_id: principal.userId, email: principal.email, display_name: principal.displayName, role: principal.role,
      scopes: principal.scopes, token_id: principal.tokenId, token_prefix: principal.tokenPrefix,
      server_restrictions: principal.serverRestrictions, must_rotate: principal.mustRotate } };
  }
  if (resource === 'organizations') {
    if (method === 'GET' && !id) return { status: 200, body: { organizations: await identity.listOrganizations(actor) } };
    if (method === 'POST' && !id) {
      const result = await identity.createOrganization(actor, {
        slug: body.slug, name: body.name, expiresInDays: body.expires_in_days });
      return { status: 201, body: result };
    }
  }
  if (resource === 'users') {
    if (method === 'GET' && !id) return { status: 200, body: { users: await identity.listUsers(actor) } };
    if (method === 'POST' && !id) {
      return { status: 201, body: await identity.createUser(actor,
        { email: body.email, displayName: body.display_name, role: body.role }) };
    }
    if (method === 'PATCH' && id && !action) {
      return { status: 200, body: await identity.updateMembership(actor, id, { role: body.role, status: body.status }) };
    }
    if (method === 'POST' && id && action === 'disable') {
      return { status: 200, body: await identity.updateMembership(actor, id, { status: 'disabled' }) };
    }
    if (method === 'POST' && id && action === 'enable') {
      return { status: 200, body: await identity.updateMembership(actor, id, { status: 'active' }) };
    }
  }
  if (resource === 'tokens') {
    if (method === 'GET' && !id) {
      return { status: 200, body: { tokens: await identity.listTokens(actor, { userId: query.get('user_id') || undefined }) } };
    }
    if (method === 'POST' && !id) {
      if (principal.mustRotate) throw new IdentityError('TOKEN_ROTATION_REQUIRED', 'Rotate the imported token instead of creating new tokens.', 403);
      return { status: 201, body: await identity.createToken(actor, {
        userId: body.user_id, name: body.name, scopes: body.scopes,
        serverRestrictions: body.server_restrictions, expiresAt: body.expires_at, expiresInDays: body.expires_in_days }) };
    }
    if (method === 'POST' && id && action === 'rotate') {
      return { status: 201, body: await identity.rotateToken(actor, id, {
        overlapSeconds: body.overlap_seconds, expiresAt: body.expires_at,
        expiresInDays: body.expires_in_days, name: body.name }) };
    }
    if ((method === 'DELETE' && id && !action) || (method === 'POST' && id && action === 'revoke')) {
      return { status: 200, body: await identity.revokeToken(actor, id) };
    }
  }
  if (resource === 'server-grants') {
    if (method === 'GET' && !id) return { status: 200, body: { grants: await identity.listGrants(actor) } };
    if (method === 'POST' && !id) {
      return { status: 201, body: await identity.setGrant(actor, {
        serverId: body.server_id, subjectType: body.subject_type, subjectId: body.subject_id,
        allowedTools: body.allowed_tools, deniedTools: body.denied_tools,
        writePolicy: body.write_policy, status: body.status }) };
    }
    if (method === 'DELETE' && !id) {
      return { status: 200, body: await identity.deleteGrant(actor, {
        serverId: body.server_id || query.get('server_id'),
        subjectType: body.subject_type || query.get('subject_type'),
        subjectId: body.subject_id || query.get('subject_id') }) };
    }
  }
  throw new IdentityError('NOT_FOUND', 'Unknown admin API route.', 404);
}
module.exports = { handleAdminApi };
