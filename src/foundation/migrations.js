'use strict';
const { sha256Hex } = require('./canonical');

const MIGRATIONS = [
  {
    version: 1,
    name: 'foundation_tenants_secrets_audit',
    sql: `
CREATE TABLE organizations (
  id UUID PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','deleted')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (id, slug)
);
CREATE TABLE encrypted_secrets (
  id UUID NOT NULL,
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  purpose TEXT NOT NULL CHECK (char_length(purpose) BETWEEN 1 AND 128),
  owner_type TEXT NOT NULL CHECK (char_length(owner_type) BETWEEN 1 AND 64),
  owner_id TEXT NOT NULL CHECK (char_length(owner_id) BETWEEN 1 AND 256),
  key_id TEXT NOT NULL CHECK (char_length(key_id) BETWEEN 1 AND 64),
  wrapped_key BYTEA NOT NULL,
  wrapped_key_nonce BYTEA NOT NULL CHECK (octet_length(wrapped_key_nonce) = 12),
  wrapped_key_tag BYTEA NOT NULL CHECK (octet_length(wrapped_key_tag) = 16),
  ciphertext BYTEA NOT NULL,
  nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
  auth_tag BYTEA NOT NULL CHECK (octet_length(auth_tag) = 16),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, purpose, owner_type, owner_id)
);
CREATE INDEX encrypted_secrets_key_idx ON encrypted_secrets (key_id) WHERE revoked_at IS NULL;
CREATE TABLE audit_events (
  sequence BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  id UUID NOT NULL UNIQUE,
  tenant_id UUID REFERENCES organizations(id) ON DELETE RESTRICT,
  actor_type TEXT NOT NULL CHECK (char_length(actor_type) BETWEEN 1 AND 64),
  actor_id TEXT,
  event_type TEXT NOT NULL CHECK (char_length(event_type) BETWEEN 1 AND 128),
  resource_type TEXT,
  resource_id TEXT,
  outcome TEXT NOT NULL CHECK (outcome IN ('ok','error','denied')),
  details JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object'),
  previous_hash TEXT NOT NULL CHECK (previous_hash ~ '^[0-9a-f]{64}$'),
  event_hash TEXT NOT NULL UNIQUE CHECK (event_hash ~ '^[0-9a-f]{64}$'),
  created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX audit_events_tenant_sequence_idx ON audit_events (tenant_id, sequence);
CREATE TABLE audit_checkpoints (
  id UUID PRIMARY KEY,
  through_sequence BIGINT NOT NULL REFERENCES audit_events(sequence) ON DELETE RESTRICT,
  event_hash TEXT NOT NULL CHECK (event_hash ~ '^[0-9a-f]{64}$'),
  signature TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (through_sequence)
);
CREATE FUNCTION reject_audit_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit records are append-only' USING ERRCODE = '42501';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER audit_events_append_only
BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();
CREATE TRIGGER audit_checkpoints_append_only
BEFORE UPDATE OR DELETE ON audit_checkpoints
FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();
`,
  },

  {
    version: 2,
    name: 'identity_organizations_roles_tokens',
    sql: `
CREATE TABLE users (
  id UUID PRIMARY KEY,
  email TEXT CHECK (email IS NULL OR (char_length(email) BETWEEN 3 AND 320 AND email = lower(email) AND email LIKE '%@%')),
  legacy_id TEXT CHECK (legacy_id IS NULL OR legacy_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  display_name TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 200),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  disabled_at TIMESTAMPTZ,
  CHECK (email IS NOT NULL OR legacy_id IS NOT NULL),
  CHECK ((status = 'disabled') = (disabled_at IS NOT NULL))
);
CREATE UNIQUE INDEX users_email_unique_idx ON users (email) WHERE email IS NOT NULL;
CREATE UNIQUE INDEX users_legacy_id_unique_idx ON users (legacy_id) WHERE legacy_id IS NOT NULL;
CREATE TABLE organization_memberships (
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  role TEXT NOT NULL CHECK (role IN ('owner','admin','member','readonly')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  invited_by UUID REFERENCES users(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  disabled_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, user_id),
  CHECK ((status = 'disabled') = (disabled_at IS NOT NULL))
);
CREATE INDEX memberships_user_idx ON organization_memberships (user_id, status);
CREATE TABLE api_tokens (
  id UUID NOT NULL,
  tenant_id UUID NOT NULL,
  user_id UUID NOT NULL,
  name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
  token_prefix TEXT NOT NULL UNIQUE CHECK (char_length(token_prefix) BETWEEN 8 AND 64),
  token_hash TEXT NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  scopes JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (
    jsonb_typeof(scopes) = 'array' AND
    scopes <@ '["mcp:read","mcp:call","mcp:write:request","admin:users","admin:tokens","admin:servers"]'::jsonb),
  server_restrictions JSONB CHECK (server_restrictions IS NULL OR jsonb_typeof(server_restrictions) = 'array'),
  force_rotation BOOLEAN NOT NULL DEFAULT false,
  expires_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  revoked_reason TEXT CHECK (revoked_reason IS NULL OR char_length(revoked_reason) <= 128),
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT
);
CREATE INDEX api_tokens_tenant_user_idx ON api_tokens (tenant_id, user_id, revoked_at);
CREATE TABLE gateway_sessions (
  id UUID NOT NULL,
  tenant_id UUID NOT NULL,
  user_id UUID NOT NULL,
  api_token_id UUID NOT NULL,
  session_hash TEXT NOT NULL UNIQUE CHECK (session_hash ~ '^[0-9a-f]{64}$'),
  auth_method TEXT NOT NULL DEFAULT 'api_token' CHECK (auth_method IN ('api_token')),
  protocol_version TEXT CHECK (protocol_version IS NULL OR protocol_version ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  idle_expires_at TIMESTAMPTZ NOT NULL,
  absolute_expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  revoked_reason TEXT CHECK (revoked_reason IS NULL OR char_length(revoked_reason) <= 128),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, api_token_id) REFERENCES api_tokens(tenant_id, id) ON DELETE RESTRICT,
  CHECK (idle_expires_at <= absolute_expires_at)
);
CREATE INDEX gateway_sessions_tenant_user_idx ON gateway_sessions (tenant_id, user_id, revoked_at);
CREATE INDEX gateway_sessions_token_idx ON gateway_sessions (tenant_id, api_token_id, revoked_at);
CREATE TABLE server_grants (
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  server_id TEXT NOT NULL CHECK (server_id = '*' OR server_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  subject_type TEXT NOT NULL CHECK (subject_type IN ('user','role')),
  subject_id TEXT NOT NULL CHECK (char_length(subject_id) BETWEEN 1 AND 128),
  allowed_tools JSONB CHECK (allowed_tools IS NULL OR jsonb_typeof(allowed_tools) = 'array'),
  denied_tools JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(denied_tools) = 'array'),
  write_policy TEXT NOT NULL DEFAULT 'confirm' CHECK (write_policy IN ('allow','confirm','deny')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, server_id, subject_type, subject_id),
  FOREIGN KEY (tenant_id, created_by) REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT,
  CHECK (subject_type <> 'role' OR subject_id IN ('owner','admin','member','readonly'))
);
CREATE INDEX server_grants_subject_idx ON server_grants (tenant_id, subject_type, subject_id, status);
`,
  },
  {
    version: 3,
    name: 'tool_classification_approval_workflow',
    sql: `
-- Stage 3: operator tool classification + real approval workflow.
-- confirm_write / readOnlyHint stop being authorization in product mode:
-- existing 'confirm' grants become 'require_approval'.
DO $$
DECLARE c RECORD;
BEGIN
  FOR c IN
    SELECT conname, conrelid::regclass::text AS tbl
    FROM pg_constraint
    WHERE contype = 'c' AND conrelid IN ('api_tokens'::regclass, 'server_grants'::regclass)
      AND (pg_get_constraintdef(oid) LIKE '%mcp:read%' OR pg_get_constraintdef(oid) LIKE '%write_policy%')
  LOOP
    EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', c.tbl, c.conname);
  END LOOP;
END $$;
ALTER TABLE api_tokens ADD CONSTRAINT api_tokens_scopes_check CHECK (
  jsonb_typeof(scopes) = 'array' AND
  scopes <@ '["mcp:read","mcp:call","mcp:write:request","admin:users","admin:tokens","admin:servers","admin:policies","approvals:decide"]'::jsonb);
UPDATE server_grants SET write_policy = 'require_approval' WHERE write_policy = 'confirm';
ALTER TABLE server_grants
  ALTER COLUMN write_policy SET DEFAULT 'require_approval',
  ADD CONSTRAINT server_grants_write_policy_check
    CHECK (write_policy IN ('allow','require_approval','deny')),
  ADD COLUMN unknown_tool_policy TEXT NOT NULL DEFAULT 'require_approval'
    CHECK (unknown_tool_policy IN ('require_approval','deny')),
  ADD COLUMN required_approvers INTEGER
    CHECK (required_approvers IS NULL OR required_approvers IN (1,2)),
  ADD COLUMN policy_version BIGINT NOT NULL DEFAULT 1 CHECK (policy_version > 0);
CREATE TABLE tenant_policy_state (
  tenant_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE RESTRICT,
  version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO tenant_policy_state (tenant_id) SELECT id FROM organizations
  ON CONFLICT (tenant_id) DO NOTHING;
CREATE TABLE tool_classifications (
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  server_id TEXT NOT NULL CHECK (server_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  tool_name TEXT NOT NULL CHECK (char_length(tool_name) BETWEEN 1 AND 256),
  classification TEXT NOT NULL CHECK (classification IN ('read','write','destructive','unknown')),
  catalog_digest TEXT NOT NULL CHECK (catalog_digest ~ '^[0-9a-f]{64}$'),
  upstream_read_only_hint BOOLEAN,
  upstream_destructive_hint BOOLEAN,
  source TEXT NOT NULL DEFAULT 'operator' CHECK (source IN ('operator','import')),
  reviewed_by UUID,
  reviewed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  notes TEXT CHECK (notes IS NULL OR char_length(notes) <= 500),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, server_id, tool_name),
  FOREIGN KEY (tenant_id, reviewed_by)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT
);
CREATE TABLE approvals (
  id UUID NOT NULL,
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  requester_user_id UUID NOT NULL,
  requester_token_id UUID NOT NULL,
  gateway_session_id UUID NOT NULL,
  server_id TEXT NOT NULL CHECK (server_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  server_origin TEXT CHECK (server_origin IS NULL OR char_length(server_origin) <= 512),
  tool_name TEXT NOT NULL CHECK (char_length(tool_name) BETWEEN 1 AND 256),
  classification TEXT NOT NULL CHECK (classification IN ('write','destructive','unknown')),
  catalog_digest TEXT NOT NULL CHECK (catalog_digest ~ '^[0-9a-f]{64}$'),
  policy_version BIGINT NOT NULL CHECK (policy_version > 0),
  arguments_digest TEXT NOT NULL CHECK (arguments_digest ~ '^[0-9a-f]{64}$'),
  argument_summary JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(argument_summary) = 'object'),
  nonce_hash TEXT NOT NULL CHECK (nonce_hash ~ '^[0-9a-f]{64}$'),
  required_approvals INTEGER NOT NULL DEFAULT 1 CHECK (required_approvals IN (1,2)),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','approved','denied','expired','consumed','cancelled','execution_unknown')),
  expires_at TIMESTAMPTZ NOT NULL,
  decided_at TIMESTAMPTZ,
  consumed_at TIMESTAMPTZ,
  cancelled_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, requester_user_id)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, requester_token_id)
    REFERENCES api_tokens(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, gateway_session_id)
    REFERENCES gateway_sessions(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX approvals_tenant_status_idx ON approvals (tenant_id, status, expires_at);
CREATE INDEX approvals_requester_idx ON approvals (tenant_id, requester_user_id, created_at DESC);
CREATE UNIQUE INDEX approvals_active_binding_idx ON approvals
  (tenant_id, requester_user_id, gateway_session_id, server_id, tool_name,
   arguments_digest, catalog_digest, policy_version)
  WHERE status IN ('pending','approved');
CREATE TABLE approval_decisions (
  tenant_id UUID NOT NULL,
  approval_id UUID NOT NULL,
  approver_user_id UUID NOT NULL,
  approver_token_id UUID,
  decision TEXT NOT NULL CHECK (decision IN ('approve','deny')),
  channel TEXT NOT NULL CHECK (channel IN ('web','api','cli')),
  reason TEXT CHECK (reason IS NULL OR char_length(reason) <= 500),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, approval_id, approver_user_id),
  FOREIGN KEY (tenant_id, approval_id) REFERENCES approvals(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approver_user_id)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approver_token_id)
    REFERENCES api_tokens(tenant_id, id) ON DELETE RESTRICT
);
CREATE TABLE executions (
  id UUID NOT NULL,
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  approval_id UUID,
  requester_user_id UUID NOT NULL,
  gateway_session_id UUID,
  server_id TEXT NOT NULL CHECK (server_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  tool_name TEXT NOT NULL CHECK (char_length(tool_name) BETWEEN 1 AND 256),
  classification TEXT NOT NULL CHECK (classification IN ('read','write','destructive','unknown')),
  arguments_digest TEXT NOT NULL CHECK (arguments_digest ~ '^[0-9a-f]{64}$'),
  catalog_digest TEXT NOT NULL CHECK (catalog_digest ~ '^[0-9a-f]{64}$'),
  policy_version BIGINT NOT NULL CHECK (policy_version > 0),
  idempotency_key TEXT NOT NULL CHECK (char_length(idempotency_key) BETWEEN 1 AND 200),
  status TEXT NOT NULL DEFAULT 'started'
    CHECK (status IN ('started','succeeded','failed','execution_unknown')),
  outcome_error_type TEXT CHECK (outcome_error_type IS NULL OR char_length(outcome_error_type) <= 128),
  response_bytes INTEGER CHECK (response_bytes IS NULL OR response_bytes >= 0),
  response_digest TEXT CHECK (response_digest IS NULL OR response_digest ~ '^[0-9a-f]{64}$'),
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key),
  FOREIGN KEY (tenant_id, approval_id) REFERENCES approvals(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, requester_user_id)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, gateway_session_id)
    REFERENCES gateway_sessions(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX executions_approval_idx ON executions (tenant_id, approval_id)
  WHERE approval_id IS NOT NULL;
CREATE INDEX executions_tenant_started_idx ON executions (tenant_id, started_at DESC);
CREATE TABLE approval_web_sessions (
  id UUID NOT NULL,
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  user_id UUID NOT NULL,
  api_token_id UUID NOT NULL,
  session_hash TEXT NOT NULL UNIQUE CHECK (session_hash ~ '^[0-9a-f]{64}$'),
  csrf_hash TEXT NOT NULL CHECK (csrf_hash ~ '^[0-9a-f]{64}$'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, api_token_id)
    REFERENCES api_tokens(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX approval_web_sessions_expiry_idx ON approval_web_sessions (expires_at)
  WHERE revoked_at IS NULL;
`,
  },
  {
    version: 4,
    name: 'gateway_oauth_upstream_credential_vault',
    sql: `
-- Stage 4: gateway OAuth/OIDC (external resource-server + embedded
-- authorization server) and per-tenant/user upstream credential isolation.
-- All secret-bearing payloads are envelope-encrypted with the Stage 1 cipher
-- (key_id/wrapped_key/.../ciphertext/nonce/auth_tag column set); plaintext
-- OAuth tokens, client secrets and upstream credentials never touch disk.
DO $$
DECLARE c RECORD;
BEGIN
  FOR c IN
    SELECT conname FROM pg_constraint
    WHERE contype = 'c' AND conrelid = 'gateway_sessions'::regclass
      AND pg_get_constraintdef(oid) LIKE '%auth_method%'
  LOOP
    EXECUTE format('ALTER TABLE gateway_sessions DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;
ALTER TABLE gateway_sessions ADD CONSTRAINT gateway_sessions_auth_method_check
  CHECK (auth_method IN ('api_token','oauth','external_oidc'));

-- oidc-provider adapter storage (Session, Grant, AccessToken, RefreshToken,
-- AuthorizationCode, Interaction, Client, ...). Payload is encrypted JSON;
-- grant_id/uid/user_code are non-secret lookup indexes only.
CREATE TABLE oidc_models (
  model TEXT NOT NULL CHECK (char_length(model) BETWEEN 1 AND 64),
  id TEXT NOT NULL CHECK (char_length(id) BETWEEN 1 AND 512),
  grant_id TEXT CHECK (grant_id IS NULL OR char_length(grant_id) <= 512),
  uid TEXT CHECK (uid IS NULL OR char_length(uid) <= 512),
  user_code TEXT CHECK (user_code IS NULL OR char_length(user_code) <= 512),
  key_id TEXT NOT NULL CHECK (char_length(key_id) BETWEEN 1 AND 64),
  wrapped_key BYTEA NOT NULL,
  wrapped_key_nonce BYTEA NOT NULL CHECK (octet_length(wrapped_key_nonce) = 12),
  wrapped_key_tag BYTEA NOT NULL CHECK (octet_length(wrapped_key_tag) = 16),
  ciphertext BYTEA NOT NULL,
  nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
  auth_tag BYTEA NOT NULL CHECK (octet_length(auth_tag) = 16),
  expires_at TIMESTAMPTZ,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (model, id)
);
CREATE INDEX oidc_models_grant_idx ON oidc_models (grant_id) WHERE grant_id IS NOT NULL;
CREATE INDEX oidc_models_uid_idx ON oidc_models (uid) WHERE uid IS NOT NULL;
CREATE INDEX oidc_models_user_code_idx ON oidc_models (user_code) WHERE user_code IS NOT NULL;
CREATE INDEX oidc_models_expiry_idx ON oidc_models (expires_at) WHERE expires_at IS NOT NULL;

-- Embedded authorization-server state: signing keys and cookie secret,
-- envelope-encrypted. Generated on first boot when not supplied by env.
CREATE TABLE oauth_provider_state (
  key TEXT PRIMARY KEY CHECK (char_length(key) BETWEEN 1 AND 64),
  key_id TEXT NOT NULL CHECK (char_length(key_id) BETWEEN 1 AND 64),
  wrapped_key BYTEA NOT NULL,
  wrapped_key_nonce BYTEA NOT NULL CHECK (octet_length(wrapped_key_nonce) = 12),
  wrapped_key_tag BYTEA NOT NULL CHECK (octet_length(wrapped_key_tag) = 16),
  ciphertext BYTEA NOT NULL,
  nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
  auth_tag BYTEA NOT NULL CHECK (octet_length(auth_tag) = 16),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- External OIDC tenant/user mapping. An external subject has no gateway
-- authority until an admin maps (issuer, subject) to a tenant membership.
CREATE TABLE external_identities (
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  issuer TEXT NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 512),
  subject TEXT NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 512),
  user_id UUID NOT NULL,
  scopes JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(scopes) = 'array'),
  server_restrictions JSONB CHECK (server_restrictions IS NULL OR jsonb_typeof(server_restrictions) = 'array'),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, issuer, subject),
  FOREIGN KEY (tenant_id, user_id)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT
);
CREATE INDEX external_identities_issuer_subject_idx ON external_identities (issuer, subject, status);

-- Local revocation denylist for external JWTs (stateless tokens cannot be
-- un-issued; see docs/OAUTH.md revocation policy). Keyed by jti hash, or by
-- whole-token hash when the IdP omits jti.
CREATE TABLE oauth_revoked_tokens (
  issuer TEXT NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 512),
  token_hash TEXT NOT NULL CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  tenant_id UUID REFERENCES organizations(id) ON DELETE RESTRICT,
  reason TEXT CHECK (reason IS NULL OR char_length(reason) <= 128),
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer, token_hash)
);

-- Upstream credential vault. owner_type 'user' = that user's own upstream
-- account; 'service' = an explicit organization service account created by
-- an admin. There is no implicit shared credential in product mode.
CREATE TABLE upstream_credentials (
  id UUID NOT NULL,
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  server_id TEXT NOT NULL CHECK (server_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  owner_type TEXT NOT NULL CHECK (owner_type IN ('user','service')),
  owner_user_id UUID,
  name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
  kind TEXT NOT NULL CHECK (kind IN ('oauth','static')),
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active','needs_reauth','revoked','disabled')),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
  key_id TEXT CHECK (key_id IS NULL OR char_length(key_id) BETWEEN 1 AND 64),
  wrapped_key BYTEA,
  wrapped_key_nonce BYTEA CHECK (wrapped_key_nonce IS NULL OR octet_length(wrapped_key_nonce) = 12),
  wrapped_key_tag BYTEA CHECK (wrapped_key_tag IS NULL OR octet_length(wrapped_key_tag) = 16),
  ciphertext BYTEA,
  nonce BYTEA CHECK (nonce IS NULL OR octet_length(nonce) = 12),
  auth_tag BYTEA CHECK (auth_tag IS NULL OR octet_length(auth_tag) = 16),
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, owner_user_id)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT,
  CHECK ((owner_type = 'user') = (owner_user_id IS NOT NULL)),
  CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX upstream_credentials_user_active_idx ON upstream_credentials
  (tenant_id, server_id, owner_user_id)
  WHERE owner_type = 'user' AND status IN ('active','needs_reauth');
CREATE UNIQUE INDEX upstream_credentials_service_active_idx ON upstream_credentials
  (tenant_id, server_id)
  WHERE owner_type = 'service' AND status IN ('active','needs_reauth');
CREATE INDEX upstream_credentials_tenant_server_idx ON upstream_credentials (tenant_id, server_id, status);

-- Persistent upstream OAuth authorization flows. State/nonce/browser
-- binding are stored as hashes; the PKCE verifier is envelope-encrypted.
CREATE TABLE upstream_oauth_flows (
  id UUID NOT NULL,
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  credential_id UUID NOT NULL,
  user_id UUID NOT NULL,
  state_hash TEXT NOT NULL UNIQUE CHECK (state_hash ~ '^[0-9a-f]{64}$'),
  nonce_hash TEXT CHECK (nonce_hash IS NULL OR nonce_hash ~ '^[0-9a-f]{64}$'),
  browser_binding_hash TEXT CHECK (browser_binding_hash IS NULL OR browser_binding_hash ~ '^[0-9a-f]{64}$'),
  redirect_uri TEXT NOT NULL CHECK (char_length(redirect_uri) BETWEEN 1 AND 1024),
  key_id TEXT NOT NULL CHECK (char_length(key_id) BETWEEN 1 AND 64),
  wrapped_key BYTEA NOT NULL,
  wrapped_key_nonce BYTEA NOT NULL CHECK (octet_length(wrapped_key_nonce) = 12),
  wrapped_key_tag BYTEA NOT NULL CHECK (octet_length(wrapped_key_tag) = 16),
  ciphertext BYTEA NOT NULL,
  nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
  auth_tag BYTEA NOT NULL CHECK (octet_length(auth_tag) = 16),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, credential_id)
    REFERENCES upstream_credentials(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, user_id)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT
);
CREATE INDEX upstream_oauth_flows_expiry_idx ON upstream_oauth_flows (expires_at)
  WHERE consumed_at IS NULL;
`,
  },
  {
    version: 5,
    name: 'tenancy_quotas_egress_jobs_audit_checkpoints',
    sql: `
-- Stage 5: multi-tenancy hardening. Durable quota counters, per-tenant
-- quota/egress profiles, tenant-scoped background jobs, richer audit
-- checkpoints. Row-level security is deliberately NOT enabled here: the
-- application still connects as one owner role and runs system work
-- (global audit chain, job claiming, bootstrap) that has no single
-- tenant context, so RLS without separate DB roles and a per-transaction
-- tenant setting would be cosmetic or break system paths. Tenant
-- isolation remains structural (tenant_id on every row, composite keys,
-- tenant-prefixed scope/cache keys, scoped repository queries) until
-- Stage 6/8 introduces role separation; see docs/TENANCY.md.
CREATE TABLE tenant_quotas (
  tenant_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE RESTRICT,
  profile JSONB NOT NULL CHECK (jsonb_typeof(profile) = 'object'),
  updated_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, updated_by)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT
);
CREATE TABLE tenant_egress_profiles (
  tenant_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE RESTRICT,
  profile JSONB NOT NULL CHECK (jsonb_typeof(profile) = 'object'),
  updated_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, updated_by)
    REFERENCES organization_memberships(tenant_id, user_id) ON DELETE RESTRICT
);
-- Fixed-window counters. scope_key is tenant-prefixed by construction
-- (tenant:<uuid>, user:<tenant>:<user>, server:<tenant>:<server>); the
-- tenant_id column is a redundant FK-checked copy for scoped cleanup
-- and usage queries. Amounts only ever increase inside a window via
-- conditional upserts, so concurrent replicas cannot race past a limit.
CREATE TABLE quota_counters (
  scope_key TEXT NOT NULL CHECK (char_length(scope_key) BETWEEN 1 AND 256),
  tenant_id UUID REFERENCES organizations(id) ON DELETE RESTRICT,
  metric TEXT NOT NULL CHECK (metric IN ('requests','tool_calls',
    'catalog_refreshes','search_fanout','approvals','oauth_flows',
    'dynamic_servers','response_bytes','cost_units')),
  window_start TIMESTAMPTZ NOT NULL,
  amount BIGINT NOT NULL DEFAULT 0 CHECK (amount >= 0),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (scope_key, metric, window_start)
);
CREATE INDEX quota_counters_tenant_window_idx
  ON quota_counters (tenant_id, window_start);
CREATE INDEX quota_counters_window_idx ON quota_counters (window_start);
CREATE TABLE background_jobs (
  id UUID NOT NULL,
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  kind TEXT NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_.-]{1,63}$'),
  payload JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(payload) = 'object'),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','running','succeeded','failed')),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
  run_after TIMESTAMPTZ NOT NULL DEFAULT now(),
  locked_at TIMESTAMPTZ,
  last_error TEXT CHECK (last_error IS NULL OR char_length(last_error) <= 128),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, id)
);
CREATE INDEX background_jobs_due_idx
  ON background_jobs (status, run_after) WHERE status = 'pending';
CREATE INDEX background_jobs_tenant_idx
  ON background_jobs (tenant_id, status, created_at DESC);
-- Audit checkpoints gain the verified range so an exported checkpoint
-- proves exactly which prefix of the chain was verified and signed.
ALTER TABLE audit_checkpoints
  ADD COLUMN first_sequence BIGINT,
  ADD COLUMN event_count BIGINT CHECK (event_count IS NULL OR event_count >= 0),
  ADD COLUMN key_id TEXT CHECK (key_id IS NULL OR char_length(key_id) <= 64);
`,
  },
  {
    version: 6,
    name: 'admin_api_idempotency_keys',
    sql: `
-- Stage 7: Admin API idempotency. One row per (tenant, actor token, key)
-- for mutating /api/v1 calls that carry an Idempotency-Key header. The
-- stored response body is the exact JSON already returned to that actor;
-- secret-issuing endpoints (token create/rotate, OAuth client creation,
-- upstream credential creation, organization creation) refuse
-- Idempotency-Key instead of persisting a plaintext secret for replay.
CREATE TABLE admin_idempotency_keys (
  tenant_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  actor_key TEXT NOT NULL CHECK (char_length(actor_key) BETWEEN 1 AND 256),
  idempotency_key TEXT NOT NULL CHECK (char_length(idempotency_key) BETWEEN 1 AND 200),
  method TEXT NOT NULL CHECK (method IN ('POST','PUT','PATCH','DELETE')),
  path TEXT NOT NULL CHECK (char_length(path) BETWEEN 1 AND 512),
  request_digest TEXT NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
  status TEXT NOT NULL DEFAULT 'in_progress' CHECK (status IN ('in_progress','completed')),
  response_status INTEGER CHECK (response_status BETWEEN 100 AND 599),
  response_body JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL DEFAULT now() + interval '24 hours',
  PRIMARY KEY (tenant_id, actor_key, idempotency_key)
);
CREATE INDEX admin_idempotency_expiry_idx ON admin_idempotency_keys (expires_at);
`,
  },
];
for (const migration of MIGRATIONS) migration.checksum = sha256Hex(migration.sql.trim());
const LATEST_SCHEMA_VERSION = MIGRATIONS[MIGRATIONS.length - 1].version;

async function migrate(database) {
  return database.transaction(async (tx) => {
    await tx.query('SELECT pg_advisory_xact_lock($1)', [918273645]);
    await tx.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      checksum TEXT NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
      applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )`);
    const applied = new Map((await tx.query('SELECT version, checksum FROM schema_migrations ORDER BY version')).rows
      .map(row => [Number(row.version), row.checksum]));
    const newlyApplied = [];
    for (const migration of MIGRATIONS) {
      const checksum = applied.get(migration.version);
      if (checksum) {
        if (checksum !== migration.checksum) throw new Error(`Migration ${migration.version} checksum mismatch.`);
        continue;
      }
      await tx.exec(migration.sql);
      await tx.query('INSERT INTO schema_migrations (version, name, checksum) VALUES ($1,$2,$3)',
        [migration.version, migration.name, migration.checksum]);
      newlyApplied.push(migration.version);
    }
    return { version: LATEST_SCHEMA_VERSION, newlyApplied };
  });
}
async function schemaVersion(database) {
  try {
    const { rows } = await database.query('SELECT COALESCE(MAX(version),0)::int AS version FROM schema_migrations');
    return Number(rows[0]?.version || 0);
  } catch { return 0; }
}
module.exports = { MIGRATIONS, LATEST_SCHEMA_VERSION, migrate, schemaVersion };
