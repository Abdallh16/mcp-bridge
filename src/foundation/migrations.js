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
