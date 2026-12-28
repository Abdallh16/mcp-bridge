'use strict';
const { IdentityError } = require('./service');
const { paginate, etagFor, assertIfMatch, claimIdempotency,
  completeIdempotency, releaseIdempotency } = require('../admin/http-helpers');
const { buildOpenApi, ADMIN_API_VERSION, DEPRECATIONS } = require('../admin/openapi');
const { exportTenant, importTenant, sanitizeServer } = require('../admin/transfer');

const list = (key, items, query, seed) => {
  const { page, pagination } = paginate(items, query, seed);
  return { status: 200, body: { [key]: page, pagination } };
};

// Minimum versioned control plane. The gateway authenticates the API token
// first; every handler here is tenant-scoped through the principal, so IDs
// from another organization resolve to 404, never to data.
async function routeAdminApi(identity, approvals, principal, method, pathname, body, query, oauth, headers) {
  if (!identity) throw new IdentityError('NOT_FOUND', 'Admin API is available in product mode only.', 404);
  const actor = principal;
  const segments = pathname.split('/').filter(Boolean); // api, v1, ...
  const resource = segments[2];
  const id = segments[3] ? decodeURIComponent(segments[3]) : null;
  const action = segments[4] || null;
  const mustRotateAllowed = ['tokens', 'me', 'version', 'openapi.json'].includes(resource);
  if (principal.mustRotate && !mustRotateAllowed) {
    throw new IdentityError('TOKEN_ROTATION_REQUIRED', 'This imported token must be rotated before further use.', 403);
  }
  if (method === 'GET' && resource === 'me' && !id) {
    return { status: 200, body: { tenant_id: principal.tenantId, organization_slug: principal.organizationSlug,
      user_id: principal.userId, email: principal.email, display_name: principal.displayName, role: principal.role,
      scopes: principal.scopes, token_id: principal.tokenId, token_prefix: principal.tokenPrefix,
      server_restrictions: principal.serverRestrictions, must_rotate: principal.mustRotate } };
  }
  if (method === 'GET' && resource === 'openapi.json' && !id) {
    return { status: 200, body: buildOpenApi({ gatewayVersion: oauth?.gatewayVersion || null }) };
  }
  if (method === 'GET' && resource === 'version' && !id) {
    return { status: 200, body: {
      api_version: ADMIN_API_VERSION,
      supported_api_versions: [ADMIN_API_VERSION],
      gateway_version: oauth?.gatewayVersion || null,
      schema_version: oauth?.schemaVersion ?? null,
      deprecations: DEPRECATIONS,
    } };
  }
  if (resource === 'servers' && method === 'GET' && !id) {
    if (!['owner', 'admin'].includes(principal.role) ||
        !(principal.scopes || []).some((scope) => scope.startsWith('admin:'))) {
      throw new IdentityError('FORBIDDEN', 'Administrator role and an admin scope are required.', 403);
    }
    const servers = (oauth?.servers || []).map((server) => {
      try { return sanitizeServer(server); }
      catch { return { id: String(server?.id || ''), invalid: true }; }
    });
    return list('servers', servers, query, ['servers']);
  }
  if (resource === 'export' && method === 'GET' && !id) {
    const bundle = await exportTenant(
      { identity, approvals, tenancy: oauth?.tenancy, oauthStore: oauth?.store, vault: oauth?.vault },
      principal, { servers: oauth?.servers || [], gatewayVersion: oauth?.gatewayVersion || null });
    return { status: 200, body: bundle,
      headers: { 'content-disposition': 'attachment; filename="mcp-bridge-export.json"' } };
  }
  if (resource === 'data-export' && method === 'GET' && !id) {
    if (!oauth?.lifecycle) {
      throw new IdentityError('NOT_FOUND', 'Data export is available in product mode only.', 404);
    }
    const bundle = await oauth.lifecycle.exportTenantData(principal, principal.tenantId);
    return { status: 200, body: bundle,
      headers: { 'content-disposition': 'attachment; filename="mcp-bridge-tenant-data.json"' } };
  }
  if (resource === 'import' && method === 'POST' && !id) {
    const dryRun = ['1', 'true'].includes(String(query.get('dry_run') || body.dry_run || ''));
    const bundle = body.bundle && typeof body.bundle === 'object' ? body.bundle : body;
    const plan = await importTenant(
      { identity, approvals, tenancy: oauth?.tenancy, oauthStore: oauth?.store },
      principal, bundle,
      { dryRun, allowOrgMismatch: Boolean(body.allow_org_mismatch),
        allowPrivate: Boolean(oauth?.allowPrivate) });
    return { status: 200, body: plan };
  }
  if (resource === 'organizations') {
    if (method === 'GET' && !id) return list('organizations', await identity.listOrganizations(actor), query, ['organizations']);
    if (method === 'POST' && !id) {
      const result = await identity.createOrganization(actor, {
        slug: body.slug, name: body.name, expiresInDays: body.expires_in_days });
      return { status: 201, body: result };
    }
  }
  if (resource === 'users') {
    if (method === 'GET' && !id) return list('users', await identity.listUsers(actor), query, ['users', actor.tenantId]);
    if (method === 'POST' && !id) {
      return { status: 201, body: await identity.createUser(actor,
        { email: body.email, displayName: body.display_name, role: body.role }) };
    }
    if (method === 'PATCH' && id && !action) {
      if (headers['if-match'] !== undefined) {
        const current = (await identity.listUsers(actor)).find((row) => row.user.id === id);
        assertIfMatch(headers, current || null, { exists: Boolean(current) });
      }
      const updated = await identity.updateMembership(actor, id, { role: body.role, status: body.status });
      const current = (await identity.listUsers(actor)).find((row) => row.user.id === id);
      return { status: 200, body: updated, headers: current ? { etag: etagFor(current) } : {} };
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
      return list('tokens', await identity.listTokens(actor, { userId: query.get('user_id') || undefined }),
        query, ['tokens', actor.tenantId, query.get('user_id') || '']);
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
    if (method === 'GET' && !id) return list('grants', await identity.listGrants(actor), query, ['grants', actor.tenantId]);
    if (method === 'POST' && !id) {
      if (headers['if-match'] !== undefined) {
        const current = (await identity.listGrants(actor)).find((grant) =>
          grant.server_id === body.server_id && grant.subject_type === body.subject_type &&
          grant.subject_id === body.subject_id);
        assertIfMatch(headers, current || null, { exists: Boolean(current) });
      }
      const created = await identity.setGrant(actor, {
        serverId: body.server_id, subjectType: body.subject_type, subjectId: body.subject_id,
        allowedTools: body.allowed_tools, deniedTools: body.denied_tools,
        writePolicy: body.write_policy, unknownToolPolicy: body.unknown_tool_policy,
        requiredApprovers: body.required_approvers, status: body.status });
      return { status: 201, body: created, headers: { etag: etagFor(created.grant) } };
    }
    if (method === 'DELETE' && !id) {
      return { status: 200, body: await identity.deleteGrant(actor, {
        serverId: body.server_id || query.get('server_id'),
        subjectType: body.subject_type || query.get('subject_type'),
        subjectId: body.subject_id || query.get('subject_id') }) };
    }
  }
  if (resource === 'tool-classifications') {
    if (!approvals) throw new IdentityError('NOT_FOUND', 'Classification API is available in product mode only.', 404);
    if (method === 'GET' && !id) {
      return list('classifications', await approvals.listClassifications(actor,
        { serverId: query.get('server_id') || undefined }),
        query, ['classifications', actor.tenantId, query.get('server_id') || '']);
    }
    if (method === 'POST' && !id) {
      if (headers['if-match'] !== undefined) {
        const current = (await approvals.listClassifications(actor, { serverId: body.server_id }))
          .find((row) => row.tool_name === body.tool_name);
        assertIfMatch(headers, current || null, { exists: Boolean(current) });
      }
      const created = await approvals.setClassification(actor, {
        serverId: body.server_id, toolName: body.tool_name, classification: body.classification,
        catalogDigest: body.catalog_digest, readOnlyHint: body.read_only_hint,
        destructiveHint: body.destructive_hint, notes: body.notes });
      return { status: 201, body: created, headers: { etag: etagFor(created.classification) } };
    }
    if (method === 'DELETE' && !id) {
      return { status: 200, body: await approvals.deleteClassification(actor, {
        serverId: body.server_id || query.get('server_id'),
        toolName: body.tool_name || query.get('tool_name') }) };
    }
  }
  if (resource === 'approvals') {
    if (!approvals) throw new IdentityError('NOT_FOUND', 'Approval API is available in product mode only.', 404);
    if (method === 'GET' && !id) {
      return list('approvals', await approvals.listApprovals(actor,
        { status: query.get('status') || undefined, limit: 500 }),
        query, ['approvals', actor.tenantId, query.get('status') || '']);
    }
    if (method === 'GET' && id && !action) {
      return { status: 200, body: await approvals.getApproval(actor, id) };
    }
    if (method === 'POST' && id && action === 'decide') {
      return { status: 200, body: await approvals.decideApproval(actor, id,
        { decision: body.decision, reason: body.reason, channel: 'api' }) };
    }
    if (method === 'POST' && id && action === 'cancel') {
      return { status: 200, body: await approvals.cancelApproval(actor, id) };
    }
  }
  if (resource === 'executions') {
    if (!approvals) throw new IdentityError('NOT_FOUND', 'Execution API is available in product mode only.', 404);
    if (method === 'GET' && !id) {
      return list('executions', await approvals.listExecutions(actor, { limit: 500 }),
        query, ['executions', actor.tenantId]);
    }
  }
  if (resource === 'oauth-clients') {
    if (!oauth?.store) throw new IdentityError('NOT_FOUND', 'OAuth administration is available in product mode only.', 404);
    if (method === 'GET' && !id) return list('clients', await oauth.store.listClients(actor), query, ['oauth-clients', actor.tenantId]);
    if (method === 'POST' && !id) {
      return { status: 201, body: await oauth.store.createClient(actor, {
        clientId: body.client_id, name: body.client_name || body.name,
        redirectUris: body.redirect_uris, scopes: body.scopes,
        tokenEndpointAuthMethod: body.token_endpoint_auth_method,
        grantTypes: body.grant_types }) };
    }
    if (method === 'DELETE' && id) return { status: 200, body: await oauth.store.deleteClient(actor, id) };
  }
  if (resource === 'oauth' && id === 'revoked-tokens' && method === 'POST') {
    if (!oauth?.store) throw new IdentityError('NOT_FOUND', 'OAuth administration is available in product mode only.', 404);
    return { status: 200, body: await oauth.store.revokeExternalToken(actor, {
      issuer: body.issuer, jti: body.jti, token: body.token, reason: body.reason }) };
  }
  if (resource === 'external-identities') {
    if (!oauth?.store) throw new IdentityError('NOT_FOUND', 'OAuth administration is available in product mode only.', 404);
    if (method === 'GET' && !id) {
      return list('external_identities', await oauth.store.listExternalIdentities(actor),
        query, ['external-identities', actor.tenantId]);
    }
    if (method === 'POST' && !id) {
      return { status: 201, body: await oauth.store.mapExternalIdentity(actor, {
        issuer: body.issuer, subject: body.subject, userId: body.user_id,
        scopes: body.scopes, serverRestrictions: body.server_restrictions }) };
    }
    if (method === 'DELETE' && !id) {
      return { status: 200, body: await oauth.store.deleteExternalIdentity(actor, {
        issuer: body.issuer || query.get('issuer'), subject: body.subject || query.get('subject') }) };
    }
  }
  if (resource === 'upstream-credentials') {
    if (!oauth?.vault) throw new IdentityError('NOT_FOUND', 'Credential vault is available in product mode only.', 404);
    if (method === 'GET' && !id) {
      return list('credentials', await oauth.vault.listCredentials(actor),
        query, ['upstream-credentials', actor.tenantId]);
    }
    if (method === 'POST' && !id) {
      return { status: 201, body: await oauth.vault.createCredential(actor, {
        serverId: body.server_id, ownerType: body.owner_type, ownerUserId: body.owner_user_id,
        name: body.name, kind: body.kind, metadata: body.metadata || {}, secret: body.secret || {} }) };
    }
    if (method === 'POST' && id && action === 'revoke') {
      return { status: 200, body: await oauth.vault.revokeCredential(actor, id) };
    }
    if (method === 'DELETE' && id) {
      return { status: 200, body: await oauth.vault.revokeCredential(actor, id) };
    }
  }
  if (resource === 'quotas') {
    if (!oauth?.tenancy) throw new IdentityError('NOT_FOUND', 'Quota API is available in product mode only.', 404);
    if (method === 'GET' && !id) {
      oauth.tenancy.assertAdmin(actor);
      const usage = await oauth.tenancy.usage(actor);
      const profile = await oauth.tenancy.profileFor(actor.tenantId);
      return { status: 200, body: usage, headers: { etag: etagFor(profile.quotas) } };
    }
    if ((method === 'PUT' || method === 'POST') && !id) {
      if (headers['if-match'] !== undefined) {
        const profile = await oauth.tenancy.profileFor(actor.tenantId);
        assertIfMatch(headers, profile.quotas);
      }
      const updated = await oauth.tenancy.setTenantQuotas(actor, body.profile && typeof body.profile === 'object' ? body.profile : body);
      return { status: 200, body: updated, headers: { etag: etagFor(updated.quotas) } };
    }
  }
  if (resource === 'egress-profile') {
    if (!oauth?.tenancy) throw new IdentityError('NOT_FOUND', 'Egress profile API is available in product mode only.', 404);
    if (method === 'GET' && !id) {
      oauth.tenancy.assertAdmin(actor);
      const profile = await oauth.tenancy.profileFor(actor.tenantId);
      return { status: 200, body: { tenant_id: actor.tenantId, egress: profile.egress, source: profile.source },
        headers: { etag: etagFor(profile.egress) } };
    }
    if ((method === 'PUT' || method === 'POST') && !id) {
      if (headers['if-match'] !== undefined) {
        const profile = await oauth.tenancy.profileFor(actor.tenantId);
        assertIfMatch(headers, profile.egress);
      }
      const updated = await oauth.tenancy.setTenantEgress(actor, body.profile && typeof body.profile === 'object' ? body.profile : body);
      return { status: 200, body: updated, headers: { etag: etagFor(updated.egress) } };
    }
  }
  if (resource === 'audit') {
    if (!oauth?.audit || !oauth?.tenancy) throw new IdentityError('NOT_FOUND', 'Audit API is available in product mode only.', 404);
    oauth.tenancy.assertAdmin(actor);
    if (method === 'GET' && id === 'verify') {
      return { status: 200, body: await oauth.audit.verify() };
    }
    if (method === 'GET' && id === 'checkpoints') {
      return list('checkpoints', await oauth.audit.listCheckpoints({ limit: 500 }),
        query, ['audit-checkpoints']);
    }
    if (method === 'POST' && id === 'checkpoints') {
      return { status: 201, body: { checkpoint: await oauth.audit.checkpoint() } };
    }
    if (method === 'GET' && id === 'export') {
      // Tenant-scoped export only; full-chain export is operator CLI.
      return { status: 200, body: await oauth.audit.exportAudit({
        tenantId: actor.tenantId, limit: query.get('limit') || undefined }) };
    }
  }
  if (resource === 'jobs') {
    if (!oauth?.tenancy) throw new IdentityError('NOT_FOUND', 'Jobs API is available in product mode only.', 404);
    if (method === 'GET' && !id) {
      return list('jobs', await oauth.tenancy.listJobs(actor,
        { status: query.get('status') || undefined, limit: 500 }),
        query, ['jobs', actor.tenantId, query.get('status') || '']);
    }
    if (method === 'POST' && !id) {
      oauth.tenancy.assertAdmin(actor);
      const kind = body.kind;
      if (!['audit.checkpoint', 'quota.cleanup'].includes(kind)) {
        throw new IdentityError('INVALID_ARGUMENTS', 'kind must be audit.checkpoint or quota.cleanup.', 400);
      }
      return { status: 201, body: { job: await oauth.tenancy.enqueueJob(actor.tenantId, kind, {}) } };
    }
  }
  throw new IdentityError('NOT_FOUND', 'Unknown admin API route.', 404);
}
// Versioned entry point. Only /api/v1 exists; other /api/<version> paths
// fail explicitly instead of falling through to a confusing 404 route, and
// every response carries the api-version header. Mutations with an
// Idempotency-Key are claimed durably before the handler runs (see
// src/admin/http-helpers.js); replays never re-execute the handler.
async function handleAdminApi(identity, approvals, principal, method, pathname,
  body = {}, query = new URLSearchParams(), oauth = null, headers = {}) {
  const versionMatch = /^\/api\/([^/]+)\//.exec(pathname);
  if (!versionMatch || versionMatch[1] !== ADMIN_API_VERSION) {
    throw new IdentityError('API_VERSION_UNSUPPORTED',
      `Unsupported Admin API version. Supported: ${ADMIN_API_VERSION} (e.g. /api/${ADMIN_API_VERSION}/me).`, 404);
  }
  const idempotencyKey = headers['idempotency-key'];
  const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
  let claim = null;
  if (mutating && idempotencyKey !== undefined) {
    if (!identity?.database || !principal?.tenantId) {
      throw new IdentityError('NOT_FOUND', 'Admin API is available in product mode only.', 404);
    }
    claim = await claimIdempotency(identity.database, principal,
      { key: idempotencyKey, method, pathname, body });
    if (!claim.claimed) {
      return { status: claim.replay.status, body: claim.replay.body,
        headers: { 'api-version': ADMIN_API_VERSION, 'idempotency-replayed': 'true' } };
    }
  }
  try {
    const result = await routeAdminApi(identity, approvals, principal, method,
      pathname, body, query, oauth, headers);
    result.headers = { 'api-version': ADMIN_API_VERSION, ...(result.headers || {}) };
    if (claim) await completeIdempotency(identity.database, principal, claim, result);
    return result;
  } catch (error) {
    if (claim) await releaseIdempotency(identity.database, principal, claim);
    throw error;
  }
}
module.exports = { handleAdminApi };
