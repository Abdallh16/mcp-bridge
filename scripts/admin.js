#!/usr/bin/env node
'use strict';
// Operator CLI. Direct database access is the trust boundary: whoever can run
// this with DATABASE_URL + master keyring is the deployment operator. Token
// plaintext is printed exactly once, in the JSON result of create/rotate/
// bootstrap, and is never logged anywhere else.
const fs = require('node:fs');
const { foundationConfigFromEnv } = require('../src/foundation');
const { PgDatabase } = require('../src/foundation/database');
const { migrate } = require('../src/foundation/migrations');
const { AuditService } = require('../src/foundation/repositories');
const { IdentityService } = require('../src/identity/service');
const { ApprovalService } = require('../src/approvals/service');
const { SecretCipher } = require('../src/foundation/secrets');
const { OAuthStore } = require('../src/oauth/store');
const { UpstreamCredentialVault } = require('../src/oauth/vault');
const { EmbeddedAuthorizationServer } = require('../src/oauth/embedded');

function parseArgs(argv) {
  const [command, subcommand, ...rest] = argv;
  const flags = {};
  for (let i = 0; i < rest.length; i += 1) {
    if (!rest[i].startsWith('--')) throw new Error(`Unexpected argument: ${rest[i]}`);
    const key = rest[i].slice(2).replaceAll('-', '_');
    flags[key] = rest[i + 1] && !rest[i + 1].startsWith('--') ? rest[++i] : true;
  }
  return { command, subcommand, flags };
}
const list = (value) => (value ? String(value).split(',').map((v) => v.trim()).filter(Boolean) : undefined);
const usage = `Usage:
  node scripts/admin.js bootstrap --slug acme --name "Acme" --email owner@acme.test [--display-name Name] [--expires-days 90]
  node scripts/admin.js org create --slug acme --name "Acme" --owner-email owner@acme.test
  node scripts/admin.js org list
  node scripts/admin.js user create --org acme --email a@acme.test --role member [--display-name Name]
  node scripts/admin.js user list --org acme
  node scripts/admin.js user set-role --org acme --user-id UUID --role admin
  node scripts/admin.js user disable-membership --org acme --user-id UUID
  node scripts/admin.js user enable-membership --org acme --user-id UUID
  node scripts/admin.js user disable --user-id UUID        (global, operator only)
  node scripts/admin.js user enable --user-id UUID
  node scripts/admin.js token create --org acme --user-id UUID --name laptop --scopes mcp:read,mcp:call [--servers docs,crm] [--expires-days 90]
  node scripts/admin.js token list --org acme [--user-id UUID]
  node scripts/admin.js token rotate --org acme --token-id UUID [--overlap-seconds 86400]
  node scripts/admin.js token revoke --org acme --token-id UUID
  node scripts/admin.js grant set --org acme --server docs --subject-type role --subject-id member [--allowed-tools search_*] [--write-policy require_approval|allow|deny] [--unknown-policy require_approval|deny] [--required-approvers 1|2]
  node scripts/admin.js grant list --org acme
  node scripts/admin.js grant delete --org acme --server docs --subject-type role --subject-id member
  node scripts/admin.js classify set --org acme --server docs --tool delete_doc --classification destructive --catalog-digest <sha256 from describe_tool> --reviewed-by UUID [--notes text]
  node scripts/admin.js classify list --org acme [--server docs]
  node scripts/admin.js classify delete --org acme --server docs --tool delete_doc
  node scripts/admin.js approval list --org acme [--status pending]
  node scripts/admin.js approval show --org acme --approval-id UUID
  node scripts/admin.js approval decide --org acme --approval-id UUID --user-id UUID --decision approve|deny [--reason text]
  node scripts/admin.js approval cancel --org acme --approval-id UUID
  node scripts/admin.js execution list --org acme
  node scripts/admin.js import-legacy --file mcp-bridge.config.json --slug acme --name "Acme" [--owner-id alice] [--expires-days 30]
  node scripts/admin.js oauth-client create --org acme --name "Chat" --redirect-uris https://client.example.com/cb [--client-id id] [--scopes openid,offline_access,mcp:read,mcp:call] [--auth-method none|client_secret_basic]
  node scripts/admin.js oauth-client list --org acme
  node scripts/admin.js oauth-client delete --org acme --client-id id
  node scripts/admin.js oauth rotate-signing-key
  node scripts/admin.js external-identity map --org acme --issuer https://idp.example.com --subject sub --user-id UUID [--scopes mcp:read,mcp:call]
  node scripts/admin.js external-identity list --org acme
  node scripts/admin.js external-identity delete --org acme --issuer https://idp.example.com --subject sub
  node scripts/admin.js external-token revoke --org acme --issuer https://idp.example.com --jti JTI
  node scripts/admin.js credential create-service --org acme --server docs --issuer https://as.example.com --client-id id [--client-secret-env ENV] [--grant-type client_credentials] [--scopes docs.read]
  node scripts/admin.js credential list --org acme
  node scripts/admin.js credential revoke --org acme --credential-id UUID`;

async function main() {
  const { command, subcommand, flags } = parseArgs(process.argv.slice(2));
  if (!command || command === 'help' || command === '--help') { console.log(usage); return; }
  const config = foundationConfigFromEnv({ ...process.env, MCP_BRIDGE_MODE: 'product' });
  const database = new PgDatabase(config.database);
  try {
    await migrate(database);
    const audit = new AuditService(database, { signingKey: config.keyring.keys.get(config.keyring.activeKeyId) });
    const identity = new IdentityService(database, audit);
    const approvals = new ApprovalService(database, audit, { approvalTtlMs: config.approvalTtlMs });
    const cipher = new SecretCipher(config.keyring);
    const oauthStore = new OAuthStore(database, cipher, audit, identity);
    const vault = new UpstreamCredentialVault(oauthStore, { publicUrl: config.oauth?.publicUrl });
    const system = { system: true };
    const tenantActor = async () => {
      const org = await identity.getOrganizationBySlug(flags.org);
      if (!org) throw new Error(`Organization not found: ${flags.org}`);
      return { system: true, tenantId: org.id };
    };
    let result;
    if (command === 'bootstrap') {
      result = await identity.bootstrap({ slug: flags.slug, name: flags.name, email: flags.email,
        displayName: flags.display_name, expiresInDays: flags.expires_days ? Number(flags.expires_days) : undefined });
      console.error('Store the token now: it is shown once and only its hash is kept.');
    } else if (command === 'org' && subcommand === 'create') {
      result = await identity.createOrganization(system, { slug: flags.slug, name: flags.name,
        ownerEmail: flags.owner_email, ownerDisplayName: flags.display_name,
        expiresInDays: flags.expires_days ? Number(flags.expires_days) : undefined });
      console.error('Store the token now: it is shown once and only its hash is kept.');
    } else if (command === 'org' && subcommand === 'list') {
      result = { organizations: await identity.listOrganizations(system) };
    } else if (command === 'user' && subcommand === 'create') {
      result = await identity.createUser(await tenantActor(),
        { email: flags.email, displayName: flags.display_name, role: flags.role || 'member' });
    } else if (command === 'user' && subcommand === 'list') {
      result = { users: await identity.listUsers(await tenantActor()) };
    } else if (command === 'user' && subcommand === 'set-role') {
      result = await identity.updateMembership(await tenantActor(), flags.user_id, { role: flags.role });
    } else if (command === 'user' && subcommand === 'disable-membership') {
      result = await identity.updateMembership(await tenantActor(), flags.user_id, { status: 'disabled' });
    } else if (command === 'user' && subcommand === 'enable-membership') {
      result = await identity.updateMembership(await tenantActor(), flags.user_id, { status: 'active' });
    } else if (command === 'user' && (subcommand === 'disable' || subcommand === 'enable')) {
      result = await identity.setUserStatus(system, flags.user_id, subcommand === 'disable' ? 'disabled' : 'active');
    } else if (command === 'token' && subcommand === 'create') {
      result = await identity.createToken(await tenantActor(), { userId: flags.user_id, name: flags.name,
        scopes: list(flags.scopes), serverRestrictions: flags.servers ? list(flags.servers) : undefined,
        expiresInDays: flags.expires_days ? Number(flags.expires_days) : undefined });
      console.error('Store the token now: it is shown once and only its hash is kept.');
    } else if (command === 'token' && subcommand === 'list') {
      result = { tokens: await identity.listTokens(await tenantActor(), { userId: flags.user_id }) };
    } else if (command === 'token' && subcommand === 'rotate') {
      result = await identity.rotateToken(await tenantActor(), flags.token_id,
        { overlapSeconds: flags.overlap_seconds ? Number(flags.overlap_seconds) : undefined });
      console.error('Store the new token now: it is shown once and only its hash is kept.');
    } else if (command === 'token' && subcommand === 'revoke') {
      result = await identity.revokeToken(await tenantActor(), flags.token_id);
    } else if (command === 'grant' && subcommand === 'set') {
      result = await identity.setGrant(await tenantActor(), { serverId: flags.server, subjectType: flags.subject_type,
        subjectId: flags.subject_id, allowedTools: flags.allowed_tools ? list(flags.allowed_tools) : undefined,
        deniedTools: list(flags.denied_tools) || [], writePolicy: flags.write_policy,
        unknownToolPolicy: flags.unknown_policy, requiredApprovers: flags.required_approvers,
        status: flags.status });
    } else if (command === 'grant' && subcommand === 'list') {
      result = { grants: await identity.listGrants(await tenantActor()) };
    } else if (command === 'grant' && subcommand === 'delete') {
      result = await identity.deleteGrant(await tenantActor(),
        { serverId: flags.server, subjectType: flags.subject_type, subjectId: flags.subject_id });
    } else if (command === 'classify' && subcommand === 'set') {
      result = await approvals.setClassification(await tenantActor(), { serverId: flags.server,
        toolName: flags.tool, classification: flags.classification, catalogDigest: flags.catalog_digest,
        reviewedBy: flags.reviewed_by, notes: flags.notes });
    } else if (command === 'classify' && subcommand === 'list') {
      result = { classifications: await approvals.listClassifications(await tenantActor(), { serverId: flags.server }) };
    } else if (command === 'classify' && subcommand === 'delete') {
      result = await approvals.deleteClassification(await tenantActor(), { serverId: flags.server, toolName: flags.tool });
    } else if (command === 'approval' && subcommand === 'list') {
      result = { approvals: await approvals.listApprovals(await tenantActor(), { status: flags.status }) };
    } else if (command === 'approval' && subcommand === 'show') {
      result = await approvals.getApproval(await tenantActor(), flags.approval_id);
    } else if (command === 'approval' && subcommand === 'decide') {
      // Operator shell is the independent channel; the named approver is
      // still recorded and destructive distinct-approver rules still apply.
      result = await approvals.decideApproval(await tenantActor(), flags.approval_id,
        { decision: flags.decision, reason: flags.reason, channel: 'cli', approverUserId: flags.user_id });
    } else if (command === 'approval' && subcommand === 'cancel') {
      result = await approvals.cancelApproval(await tenantActor(), flags.approval_id);
    } else if (command === 'execution' && subcommand === 'list') {
      result = { executions: await approvals.listExecutions(await tenantActor()) };
    } else if (command === 'oauth-client' && subcommand === 'create') {
      result = await oauthStore.createClient(await tenantActor(), {
        clientId: flags.client_id, name: flags.name,
        redirectUris: list(flags.redirect_uris), scopes: list(flags.scopes),
        tokenEndpointAuthMethod: flags.auth_method || 'none' });
      if (result.client_secret) console.error('Store the client secret now: it is shown once.');
    } else if (command === 'oauth-client' && subcommand === 'list') {
      result = { clients: await oauthStore.listClients(await tenantActor()) };
    } else if (command === 'oauth-client' && subcommand === 'delete') {
      result = await oauthStore.deleteClient(await tenantActor(), flags.client_id);
    } else if (command === 'oauth' && subcommand === 'rotate-signing-key') {
      const embedded = new EmbeddedAuthorizationServer(
        config.oauth?.embedded || {}, oauthStore, identity, { resource: config.oauth?.resource });
      result = await embedded.rotateSigningKey(system);
    } else if (command === 'external-identity' && subcommand === 'map') {
      result = await oauthStore.mapExternalIdentity(await tenantActor(), {
        issuer: flags.issuer, subject: flags.subject, userId: flags.user_id,
        scopes: list(flags.scopes) });
    } else if (command === 'external-identity' && subcommand === 'list') {
      result = { external_identities: await oauthStore.listExternalIdentities(await tenantActor()) };
    } else if (command === 'external-identity' && subcommand === 'delete') {
      result = await oauthStore.deleteExternalIdentity(await tenantActor(),
        { issuer: flags.issuer, subject: flags.subject });
    } else if (command === 'external-token' && subcommand === 'revoke') {
      result = await oauthStore.revokeExternalToken(await tenantActor(),
        { issuer: flags.issuer, jti: flags.jti, reason: flags.reason });
    } else if (command === 'credential' && subcommand === 'create-service') {
      const secret = flags.client_secret_env ? process.env[flags.client_secret_env] : undefined;
      if (flags.client_secret_env && !secret) throw new Error(`Environment variable ${flags.client_secret_env} is not set.`);
      result = await vault.createCredential(await tenantActor(), {
        serverId: flags.server, ownerType: 'service', name: flags.name,
        metadata: { issuer: flags.issuer, client_id: flags.client_id,
          grant_type: flags.grant_type, scopes: list(flags.scopes),
          approved_endpoint_origins: list(flags.approved_endpoint_origins) },
        secret: { client_secret: secret } });
    } else if (command === 'credential' && subcommand === 'list') {
      result = { credentials: await vault.listCredentials(await tenantActor()) };
    } else if (command === 'credential' && subcommand === 'revoke') {
      result = await vault.revokeCredential(await tenantActor(), flags.credential_id);
    } else if (command === 'import-legacy') {
      const raw = JSON.parse(fs.readFileSync(flags.file, 'utf8'));
      result = await identity.importLegacyUsers(system, { slug: flags.slug, name: flags.name, users: raw.users,
        ownerId: flags.owner_id, expiresInDays: flags.expires_days ? Number(flags.expires_days) : 30 });
      console.error('Imported tokens are hashed and flagged force-rotation; rotate each via the admin API.');
    } else {
      console.error(usage); process.exitCode = 2; return;
    }
    console.log(JSON.stringify(result, null, 2));
  } finally { await database.close(); }
}
main().catch((error) => { console.error(error.message); process.exit(1); });
