'use strict';
const { Pool } = require('pg');
const { LATEST_SCHEMA_VERSION, schemaVersion } = require('./migrations');

function positiveInt(value, fallback, max) {
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? Math.min(parsed, max) : fallback;
}
function databaseConfigFromEnv(env = process.env) {
  const connectionString = env.DATABASE_URL || '';
  if (!connectionString) return null;
  let url;
  try { url = new URL(connectionString); } catch { throw new Error('DATABASE_URL is invalid.'); }
  if (!['postgres:', 'postgresql:'].includes(url.protocol)) throw new Error('DATABASE_URL must use postgres:// or postgresql://.');
  const sslMode = (env.MCP_BRIDGE_DATABASE_SSL || url.searchParams.get('sslmode') || 'prefer').toLowerCase();
  if (!['disable', 'prefer', 'require', 'verify-full'].includes(sslMode)) throw new Error('MCP_BRIDGE_DATABASE_SSL is invalid.');
  return {
    connectionString,
    max: positiveInt(env.MCP_BRIDGE_DATABASE_POOL_MAX, 10, 100),
    connectionTimeoutMillis: positiveInt(env.MCP_BRIDGE_DATABASE_CONNECT_TIMEOUT_MS, 5000, 60000),
    query_timeout: positiveInt(env.MCP_BRIDGE_DATABASE_QUERY_TIMEOUT_MS, 15000, 300000),
    statement_timeout: positiveInt(env.MCP_BRIDGE_DATABASE_QUERY_TIMEOUT_MS, 15000, 300000),
    idleTimeoutMillis: positiveInt(env.MCP_BRIDGE_DATABASE_IDLE_TIMEOUT_MS, 30000, 600000),
    ssl: sslMode === 'disable' ? false : { rejectUnauthorized: sslMode === 'verify-full' || sslMode === 'require' },
    application_name: 'mcp-bridge',
  };
}
class PgDatabase {
  constructor(config, PoolImpl = Pool) {
    this.pool = new PoolImpl(config);
    this.pool.on('error', () => { /* readiness reports failure; never log connection details */ });
  }
  async query(text, params = []) { return this.pool.query(text, params); }
  async exec(sql) { return this.pool.query(sql); }
  async transaction(callback) {
    const client = await this.pool.connect();
    const tx = {
      query: (text, params = []) => client.query(text, params),
      exec: (sql) => client.query(sql),
    };
    try {
      await client.query('BEGIN');
      const result = await callback(tx);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch { /* preserve original error */ }
      throw error;
    } finally { client.release(); }
  }
  async health() {
    const started = Date.now();
    await this.query('SELECT 1');
    const version = await schemaVersion(this);
    return { ok: version === LATEST_SCHEMA_VERSION, schemaVersion: version, expectedSchemaVersion: LATEST_SCHEMA_VERSION, latencyMs: Date.now() - started };
  }
  async close() { await this.pool.end(); }
}
module.exports = { PgDatabase, databaseConfigFromEnv };
