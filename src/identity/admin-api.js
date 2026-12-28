'use strict';
const { IdentityError } = require('./service');

// Minimum versioned control plane. The gateway authenticates the API token
// first; every handler here is tenant-scoped through the principal, so IDs
// from another organization resolve to 404, never to data.
async function handleAdminApi(identity, approvals, principal, method, pathname, body = {}, query = new URLSearchParams(), oauth = null) {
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
        writePolicy: body.write_policy, unknownToolPolicy: body.unknown_tool_policy,
        requiredApprovers: body.required_approvers, status: body.status }) };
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
      return { status: 200, body: { classifications: await approvals.listClassifications(actor,
        { serverId: query.get('server_id') || undefined }) } };
    }
    if (method === 'POST' && !id) {
      return { status: 201, body: await approvals.setClassification(actor, {
        serverId: body.server_id, toolName: body.tool_name, classification: body.classification,
        catalogDigest: body.catalog_digest, readOnlyHint: body.read_only_hint,
        destructiveHint: body.destructive_hint, notes: body.notes }) };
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
      return { status: 200, body: { approvals: await approvals.listApprovals(actor,
        { status: query.get('status') || undefined, limit: query.get('limit') || undefined }) } };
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
      return { status: 200, body: { executions: await approvals.listExecutions(actor,
        { limit: query.get('limit') || undefined }) } };
    }
  }
  if (resource === 'oauth-clients') {
    if (!oauth?.store) throw new IdentityError('NOT_FOUND', 'OAuth administration is available in product mode only.', 404);
    if (method === 'GET' && !id) return { status: 200, body: { clients: await oauth.store.listClients(actor) } };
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
      return { status: 200, body: { external_identities: await oauth.store.listExternalIdentities(actor) } };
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
      return { status: 200, body: { credentials: await oauth.vault.listCredentials(actor) } };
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
      return { status: 200, body: await oauth.tenancy.usage(actor) };
    }
    if ((method === 'PUT' || method === 'POST') && !id) {
      return { status: 200, body: await oauth.tenancy.setTenantQuotas(actor, body.profile && typeof body.profile === 'object' ? body.profile : body) };
    }
  }
  if (resource === 'egress-profile') {
    if (!oauth?.tenancy) throw new IdentityError('NOT_FOUND', 'Egress profile API is available in product mode only.', 404);
    if (method === 'GET' && !id) {
      oauth.tenancy.assertAdmin(actor);
      const profile = await oauth.tenancy.profileFor(actor.tenantId);
      return { status: 200, body: { tenant_id: actor.tenantId, egress: profile.egress, source: profile.source } };
    }
    if ((method === 'PUT' || method === 'POST') && !id) {
      return { status: 200, body: await oauth.tenancy.setTenantEgress(actor, body.profile && typeof body.profile === 'object' ? body.profile : body) };
    }
  }
  if (resource === 'audit') {
    if (!oauth?.audit || !oauth?.tenancy) throw new IdentityError('NOT_FOUND', 'Audit API is available in product mode only.', 404);
    oauth.tenancy.assertAdmin(actor);
    if (method === 'GET' && id === 'verify') {
      return { status: 200, body: await oauth.audit.verify() };
    }
    if (method === 'GET' && id === 'checkpoints') {
      return { status: 200, body: { checkpoints: await oauth.audit.listCheckpoints({ limit: query.get('limit') || undefined }) } };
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
      return { status: 200, body: { jobs: await oauth.tenancy.listJobs(actor,
        { status: query.get('status') || undefined, limit: query.get('limit') || undefined }) } };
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
module.exports = { handleAdminApi };
