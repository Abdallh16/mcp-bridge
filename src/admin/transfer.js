'use strict';
// Stage 7 import/export. The bundle is a tenant configuration snapshot for
// backup, migration between deployments and disaster-recovery drills. It
// NEVER contains secrets by default — and there is no flag to include
// them: API tokens, OAuth client secrets, upstream credential secrets,
// master keys and inline header values are excluded by construction, and
// import rejects a bundle that smuggles them back in. Secret *references*
// (environment variable names) are preserved so the target deployment can
// wire its own secret store.
const { normalizeEgressProfile, assertEgressAllowed } = require('../tenancy/egress');
const { normalizeQuotas } = require('../tenancy/service');

const BUNDLE_FORMAT = 'mcp-bridge.export/v1';
const ENV_NAME_RE = /^[A-Z][A-Z0-9_]{0,127}$/;
const SERVER_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const DIGEST_RE = /^[0-9a-f]{64}$/;

class TransferError extends Error {
  constructor(code, message, status = 400) {
    super(message); this.code = code; this.type = code; this.status = status;
  }
}
const fail = (message, code = 'INVALID_ARGUMENTS', status = 400) => {
  throw new TransferError(code, message, status);
};

// Keys whose values are credentials wherever they appear. Reference-shaped
// keys (headersEnv values, clientSecretEnv, refreshTokenEnv) hold env var
// *names* and are validated separately.
const SECRET_KEYS = new Set([
  'token', 'token_hash', 'secret', 'client_secret', 'clientsecret',
  'password', 'passwd', 'authorization', 'api_key', 'apikey', 'access_token',
  'refresh_token', 'refreshtoken', 'private_key', 'master_key', 'cookie',
  'set-cookie', 'x-api-key', 'proxy-authorization', 'nonce', 'nonce_hash',
  'session_id', 'csrf_token',
]);
function findInlineSecrets(value, path = '$', found = []) {
  if (found.length > 20) return found;
  if (Array.isArray(value)) {
    value.forEach((item, i) => findInlineSecrets(item, `${path}[${i}]`, found));
    return found;
  }
  if (!value || typeof value !== 'object') return found;
  for (const [key, child] of Object.entries(value)) {
    const normalized = key.toLowerCase();
    // Reference-shaped keys hold env var *names*, validated separately by
    // sanitizeServer (strict env-name pattern); their values are not secrets.
    if (normalized === 'headers_env' || normalized === 'headersenv' ||
        normalized.endsWith('_env')) continue;
    if (SECRET_KEYS.has(normalized) && child !== null && child !== undefined && child !== '') {
      found.push(`${path}.${key}`);
    } else if (normalized === 'headers' && child && typeof child === 'object') {
      // Inline header values are credentials in practice; only header
      // names + env references may travel in a bundle.
      for (const name of Object.keys(child)) found.push(`${path}.headers.${name}`);
    } else {
      findInlineSecrets(child, `${path}.${key}`, found);
    }
  }
  return found;
}
function assertNoInlineSecrets(bundle) {
  const found = findInlineSecrets(bundle);
  if (found.length) {
    fail(`Bundle contains inline secret material at ${found.slice(0, 5).join(', ')}` +
      `${found.length > 5 ? ` and ${found.length - 5} more` : ''}. ` +
      'Remove secrets and reference them by environment variable name instead.',
    'SECRET_IN_BUNDLE');
  }
}

// Sanitize one server definition (raw config shape or normalized gateway
// shape) down to what may travel: identity, endpoint origin+path without
// userinfo/query/fragment, env secret references, OAuth public metadata.
function sanitizeServer(raw) {
  if (!raw || typeof raw !== 'object') fail('server entries must be objects.');
  const id = String(raw.id || '');
  if (!SERVER_ID_RE.test(id)) fail(`server id is invalid: ${id || '(missing)'}`);
  let endpoint;
  try { endpoint = new URL(String(raw.endpoint || '')); }
  catch { fail(`server ${id}: endpoint is not a valid URL.`); }
  if (!['https:', 'http:'].includes(endpoint.protocol)) {
    fail(`server ${id}: endpoint must be http(s).`);
  }
  const cleanEndpoint = `${endpoint.origin}${endpoint.pathname}`;
  const headersEnv = {};
  for (const [name, envName] of Object.entries(raw.headersEnv || raw.headers_env || {})) {
    if (!ENV_NAME_RE.test(String(envName))) {
      fail(`server ${id}: headersEnv.${name} must name an environment variable (A-Z, 0-9, _).`);
    }
    headersEnv[String(name).toLowerCase()] = String(envName);
  }
  let oauth = null;
  if (raw.oauth && typeof raw.oauth === 'object') {
    const o = raw.oauth;
    const secretEnv = o.clientSecretEnv || o.client_secret_env || null;
    const refreshEnv = o.refreshTokenEnv || o.refresh_token_env || null;
    for (const [label, envName] of [['clientSecretEnv', secretEnv], ['refreshTokenEnv', refreshEnv]]) {
      if (envName !== null && !ENV_NAME_RE.test(String(envName))) {
        fail(`server ${id}: oauth.${label} must name an environment variable.`);
      }
    }
    oauth = {
      issuer: o.issuer || null,
      client_id: o.clientId || o.client_id || null,
      client_secret_env: secretEnv,
      refresh_token_env: refreshEnv,
      redirect_uri: o.redirectUri || o.redirect_uri || null,
      scopes: Array.isArray(o.scopes) ? o.scopes.map(String) : [],
      resource: o.resource || null,
      grant_type: o.grantType || o.grant_type || null,
      credential_mode: o.credentialMode || o.credential_mode || null,
      approved_endpoint_origins: o.approvedEndpointOrigins || o.approved_endpoint_origins || [],
    };
  }
  return {
    id,
    name: String(raw.name || id).slice(0, 128),
    description: String(raw.description || '').slice(0, 1000),
    endpoint: cleanEndpoint,
    headers_env: headersEnv,
    oauth,
    timeout_ms: raw.timeoutMs || raw.timeout_ms || null,
    max_concurrent: raw.maxConcurrent || raw.max_concurrent || null,
    egress: raw.egress ? normalizeEgressProfile(raw.egress, `server ${id} egress`) : null,
    policy: raw.policy && typeof raw.policy === 'object' ? {
      write_policy: raw.policy.writePolicy || raw.policy.write_policy || null,
      read_only: Boolean(raw.policy.readOnly || raw.policy.read_only),
      allow_servers: raw.policy.allowServers || raw.policy.allow_servers || null,
      deny_servers: raw.policy.denyServers || raw.policy.deny_servers || null,
      allow_tools: raw.policy.allowTools || raw.policy.allow_tools || null,
      deny_tools: raw.policy.denyTools || raw.policy.deny_tools || null,
      read_tools: raw.policy.readTools || raw.policy.read_tools || null,
    } : null,
  };
}
function validateServerEgress(server, tenantEgress, { allowPrivate = false } = {}) {
  const url = new URL(server.endpoint);
  // Per-server profile wins, then tenant profile; both were normalized.
  assertEgressAllowed(url, server.egress || tenantEgress || undefined, { allowPrivate });
}

// Export the calling tenant. `actor` must already be tenant-scoped; every
// list goes through the service layer so role/scope checks still apply and
// another tenant's rows can never enter the bundle.
async function exportTenant({ identity, approvals, tenancy, oauthStore, vault },
  actor, { servers = [], gatewayVersion = null } = {}) {
  if (!actor?.tenantId) fail('A tenant-scoped actor is required.', 'UNAUTHORIZED', 401);
  const organizations = await identity.listOrganizations(actor);
  const organization = organizations.find((org) => org.id === actor.tenantId) || organizations[0];
  if (!organization) fail('Organization not found.', 'NOT_FOUND', 404);
  const userRows = await identity.listUsers(actor);
  const emailById = new Map(userRows.map(({ user }) => [user.id, user.email]));
  const users = userRows.map(({ user, membership }) => ({
    email: user.email, legacy_id: user.legacy_id, display_name: user.display_name,
    role: membership.role, membership_status: membership.status,
    user_status: user.status,
  }));
  const grants = (await identity.listGrants(actor)).map((grant) => ({
    server_id: grant.server_id, subject_type: grant.subject_type,
    // User subjects travel by email and are re-mapped on import; tenant
    // UUIDs are never trusted across deployments.
    subject_id: grant.subject_type === 'role' ? grant.subject_id : null,
    subject_email: grant.subject_type === 'user'
      ? (emailById.get(grant.subject_id) || null) : null,
    allowed_tools: grant.allowed_tools, denied_tools: grant.denied_tools,
    write_policy: grant.write_policy, unknown_tool_policy: grant.unknown_tool_policy,
    required_approvers: grant.required_approvers, status: grant.status,
  }));
  const classifications = approvals
    ? (await approvals.listClassifications(actor, {})).map((row) => ({
      server_id: row.server_id, tool_name: row.tool_name,
      classification: row.classification, catalog_digest: row.catalog_digest,
      upstream_read_only_hint: row.upstream_read_only_hint,
      upstream_destructive_hint: row.upstream_destructive_hint,
      notes: row.notes,
    })) : [];
  const profile = tenancy ? await tenancy.profileFor(actor.tenantId) : null;
  let oauthClients = [];
  let externalIdentities = [];
  let upstreamCredentials = [];
  if (oauthStore) {
    oauthClients = (await oauthStore.listClients(actor))
      .filter((client) => !client.tenant_id || client.tenant_id === actor.tenantId)
      .map((client) => ({
        client_id: client.client_id, client_name: client.client_name,
        redirect_uris: client.redirect_uris, grant_types: client.grant_types,
        token_endpoint_auth_method: client.token_endpoint_auth_method,
        scope: client.scope,
        secret_exported: false,
      }));
    externalIdentities = (await oauthStore.listExternalIdentities(actor)).map((row) => ({
      issuer: row.issuer, subject: row.subject,
      user_email: emailById.get(row.user_id) || null,
      scopes: row.scopes, server_restrictions: row.server_restrictions,
      status: row.status,
    }));
  }
  if (vault) {
    upstreamCredentials = (await vault.listCredentials(actor)).map((row) => ({
      server_id: row.server_id, owner_type: row.owner_type,
      owner_email: row.owner_user_id ? (emailById.get(row.owner_user_id) || null) : null,
      name: row.name, kind: row.kind, status: row.status,
      issuer: row.issuer, client_id: row.client_id, scopes: row.scopes,
      grant_type: row.grant_type,
      approved_endpoint_origins: row.approved_endpoint_origins,
      secret_exported: false,
    }));
  }
  const bundle = {
    format: BUNDLE_FORMAT,
    exported_at: new Date().toISOString(),
    gateway_version: gatewayVersion,
    secrets_included: false,
    organization: { slug: organization.slug, name: organization.name, status: organization.status },
    users,
    servers: servers.map(sanitizeServer),
    server_grants: grants,
    tool_classifications: classifications,
    quotas: profile ? profile.quotas : null,
    egress: profile ? profile.egress : null,
    oauth_clients: oauthClients,
    external_identities: externalIdentities,
    upstream_credentials: upstreamCredentials,
    notes: [
      'API tokens, OAuth client secrets and upstream credential secrets are never exported; re-issue them in the target deployment.',
      'Server header/OAuth secrets travel only as environment variable names (headers_env, client_secret_env).',
      'Approvals, executions, sessions and audit events are not part of a configuration bundle; export audit separately.',
    ],
  };
  assertNoInlineSecrets(bundle);
  return bundle;
}

// Legacy JSON config -> bundle-shaped sanitized snapshot (users lose their
// tokens; they must be re-issued or imported via import-legacy instead).
function exportLegacyConfig(rawConfig, { gatewayVersion = null } = {}) {
  if (!rawConfig || typeof rawConfig !== 'object') fail('config must be a JSON object.');
  const bundle = {
    format: BUNDLE_FORMAT,
    exported_at: new Date().toISOString(),
    gateway_version: gatewayVersion,
    secrets_included: false,
    organization: null,
    users: (rawConfig.users || []).map((user) => ({
      email: null, legacy_id: String(user.id || ''), display_name: String(user.id || ''),
      role: 'member', membership_status: 'active', user_status: 'active',
      token_exported: false,
    })),
    servers: (rawConfig.servers || []).map(sanitizeServer),
    server_grants: [],
    tool_classifications: [],
    quotas: rawConfig.quotas ? normalizeQuotas(rawConfig.quotas) : null,
    egress: rawConfig.egress ? normalizeEgressProfile(rawConfig.egress, 'egress') : null,
    oauth_clients: [],
    external_identities: [],
    upstream_credentials: [],
    notes: ['Legacy user tokens are never exported.'],
  };
  assertNoInlineSecrets(bundle);
  return bundle;
}

function validateBundle(bundle, { allowPrivate = false } = {}) {
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) fail('bundle must be a JSON object.');
  if (bundle.format !== BUNDLE_FORMAT) fail(`bundle.format must be ${BUNDLE_FORMAT}.`);
  if (bundle.secrets_included !== false) fail('bundle.secrets_included must be false; secret-bearing bundles are refused.');
  assertNoInlineSecrets(bundle);
  if (bundle.organization !== null && bundle.organization !== undefined) {
    if (!SLUG_RE.test(bundle.organization.slug || '')) fail('organization.slug is invalid.');
  }
  for (const key of ['users', 'servers', 'server_grants', 'tool_classifications',
    'oauth_clients', 'external_identities', 'upstream_credentials']) {
    if (bundle[key] !== undefined && !Array.isArray(bundle[key])) fail(`${key} must be an array.`);
    if (Array.isArray(bundle[key]) && bundle[key].length > 5000) fail(`${key} is too large.`);
  }
  const egress = bundle.egress ? normalizeEgressProfile(bundle.egress, 'egress', { allowPrivate }) : null;
  const servers = (bundle.servers || []).map(sanitizeServer);
  const serverIds = new Set();
  for (const server of servers) {
    if (serverIds.has(server.id)) fail(`duplicate server id: ${server.id}`);
    serverIds.add(server.id);
    try { validateServerEgress(server, egress, { allowPrivate }); }
    catch (error) { fail(`server ${server.id} fails egress validation: ${error.message}`, 'EGRESS_VALIDATION'); }
  }
  for (const user of bundle.users || []) {
    if (user.email !== null && user.email !== undefined &&
        (typeof user.email !== 'string' || !user.email.includes('@'))) fail('user email is invalid.');
    if (!['owner', 'admin', 'member', 'readonly'].includes(user.role || 'member')) fail('user role is invalid.');
  }
  for (const grant of bundle.server_grants || []) {
    if (grant.server_id !== '*' && !SERVER_ID_RE.test(grant.server_id || '')) fail('grant server_id is invalid.');
    if (!['user', 'role'].includes(grant.subject_type)) fail('grant subject_type is invalid.');
    if (grant.subject_type === 'role' &&
        !['owner', 'admin', 'member', 'readonly'].includes(grant.subject_id)) fail('grant role subject is invalid.');
    if (grant.subject_type === 'user' && !grant.subject_email) {
      fail('user-subject grants must carry subject_email for cross-deployment mapping.');
    }
  }
  for (const row of bundle.tool_classifications || []) {
    if (!SERVER_ID_RE.test(row.server_id || '')) fail('classification server_id is invalid.');
    if (!['read', 'write', 'destructive', 'unknown'].includes(row.classification)) {
      fail('classification value is invalid.');
    }
    if (!DIGEST_RE.test(row.catalog_digest || '')) fail('classification catalog_digest is invalid.');
  }
  if (bundle.quotas) normalizeQuotas(bundle.quotas);
  return { servers, egress };
}

// Import into the actor's existing tenant. The bundle organization slug
// must match the target tenant unless the operator explicitly overrides
// (CLI --allow-org-mismatch / API allow_org_mismatch), which prevents
// applying tenant A's policy to tenant B by accident. Servers are
// validated and reported but NOT written: server definitions live in the
// deployment config file, so the result includes the sanitized server
// block for the operator to merge deliberately.
async function importTenant({ identity, approvals, tenancy, oauthStore },
  actor, bundle, { dryRun = false, allowOrgMismatch = false, allowPrivate = false } = {}) {
  if (!actor?.tenantId) fail('A tenant-scoped actor is required.', 'UNAUTHORIZED', 401);
  const { servers } = validateBundle(bundle, { allowPrivate });
  const organizations = await identity.listOrganizations(actor);
  const organization = organizations.find((org) => org.id === actor.tenantId);
  if (!organization) fail('Target organization not found.', 'NOT_FOUND', 404);
  if (bundle.organization?.slug && bundle.organization.slug !== organization.slug && !allowOrgMismatch) {
    fail(`Bundle organization "${bundle.organization.slug}" does not match target tenant ` +
      `"${organization.slug}". Pass allow_org_mismatch only if this cross-tenant restore is intended.`,
    'TENANT_MISMATCH', 409);
  }
  const plan = {
    dry_run: dryRun,
    target_organization: organization.slug,
    users: { create: [], skip_existing: [], skipped_no_email: [] },
    server_grants: 0,
    tool_classifications: 0,
    quotas: Boolean(bundle.quotas),
    egress: Boolean(bundle.egress),
    oauth_clients: { create: [], note: 'Client secrets are never imported; newly created confidential clients get a fresh secret shown once, existing client_ids are skipped.' },
    external_identities: 0,
    upstream_credentials: {
      imported: 0,
      skipped: (bundle.upstream_credentials || []).length,
      note: 'Credential secrets are never imported; users re-authorize upstream accounts.',
    },
    servers_validated: servers.map((server) => server.id),
    servers_to_merge_into_config: servers,
  };
  const existing = await identity.listUsers(actor);
  const byEmail = new Map(existing.map(({ user }) => [user.email, user]));
  for (const user of bundle.users || []) {
    if (!user.email) { plan.users.skipped_no_email.push(user.legacy_id || '(unknown)'); continue; }
    if (byEmail.has(user.email)) plan.users.skip_existing.push(user.email);
    else plan.users.create.push(user.email);
  }
  plan.server_grants = (bundle.server_grants || []).length;
  plan.tool_classifications = (bundle.tool_classifications || []).length;
  plan.external_identities = (bundle.external_identities || []).length;
  plan.oauth_clients.create = (bundle.oauth_clients || []).map((c) => c.client_id);
  if (dryRun) return plan;

  const created = [];
  for (const user of bundle.users || []) {
    if (!user.email || byEmail.has(user.email)) continue;
    // Owner role from a bundle never escalates the importer: only an
    // existing owner/system actor may create owners (service enforces).
    let result;
    try {
      result = await identity.createUser(actor, {
        email: user.email, displayName: user.display_name || user.email,
        role: user.role || 'member',
      });
    } catch (error) {
      // Same-deployment restore: the user exists globally in another
      // tenant. Only the operator (CLI system actor) may add the
      // membership; API import surfaces the conflict instead.
      if (error.code !== 'CONFLICT' || !actor.system) throw error;
      result = await identity.addExistingUserMembership(actor, {
        email: user.email, role: user.role || 'member' });
    }
    byEmail.set(user.email, result.user);
    created.push(user.email);
  }
  plan.users.created = created;
  for (const grant of bundle.server_grants || []) {
    const subjectId = grant.subject_type === 'role'
      ? grant.subject_id : byEmail.get(grant.subject_email)?.id;
    if (!subjectId) fail(`grant subject ${grant.subject_email} is not a member of the target tenant.`);
    await identity.setGrant(actor, {
      serverId: grant.server_id, subjectType: grant.subject_type, subjectId,
      allowedTools: grant.allowed_tools ?? undefined, deniedTools: grant.denied_tools || [],
      writePolicy: grant.write_policy || 'require_approval',
      unknownToolPolicy: grant.unknown_tool_policy || 'require_approval',
      requiredApprovers: grant.required_approvers ?? undefined,
      status: grant.status || 'active',
    });
  }
  if (approvals) {
    for (const row of bundle.tool_classifications || []) {
      await approvals.setClassification(actor, {
        serverId: row.server_id, toolName: row.tool_name,
        classification: row.classification, catalogDigest: row.catalog_digest,
        readOnlyHint: row.upstream_read_only_hint ?? undefined,
        destructiveHint: row.upstream_destructive_hint ?? undefined,
        notes: row.notes || 'imported from configuration bundle',
      });
    }
  }
  if (tenancy && bundle.quotas) await tenancy.setTenantQuotas(actor, bundle.quotas);
  if (tenancy && bundle.egress) await tenancy.setTenantEgress(actor, bundle.egress);
  if (oauthStore) {
    const existingClients = new Set((await oauthStore.listClients(actor)).map((c) => c.client_id));
    plan.oauth_clients.created = [];
    plan.oauth_clients.skipped_existing = [];
    for (const client of bundle.oauth_clients || []) {
      if (existingClients.has(client.client_id)) {
        plan.oauth_clients.skipped_existing.push(client.client_id);
        continue;
      }
      const scopes = typeof client.scope === 'string'
        ? client.scope.split(/\s+/).filter(Boolean) : client.scopes;
      const result = await oauthStore.createClient(actor, {
        clientId: client.client_id, name: client.client_name,
        redirectUris: client.redirect_uris, scopes,
        tokenEndpointAuthMethod: client.token_endpoint_auth_method || 'none',
        grantTypes: client.grant_types,
      });
      plan.oauth_clients.created.push({
        client_id: client.client_id,
        // A fresh secret, shown once to the importing operator only.
        ...(result.client_secret ? { new_client_secret: result.client_secret } : {}),
      });
    }
    for (const row of bundle.external_identities || []) {
      const user = byEmail.get(row.user_email);
      if (!user) fail(`external identity user ${row.user_email} is not a member of the target tenant.`);
      await oauthStore.mapExternalIdentity(actor, {
        issuer: row.issuer, subject: row.subject, userId: user.id,
        scopes: row.scopes, serverRestrictions: row.server_restrictions,
      });
    }
  }
  return plan;
}

module.exports = {
  BUNDLE_FORMAT, TransferError, findInlineSecrets, assertNoInlineSecrets,
  sanitizeServer, validateBundle, exportTenant, exportLegacyConfig, importTenant,
};
