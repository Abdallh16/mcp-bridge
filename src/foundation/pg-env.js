'use strict';
// Convert DATABASE_URL to libpq environment variables so pg_dump/pg_restore
// never receive the password (or full URL) in argv, where it would be
// visible in process listings. Only the database name stays in argv.
function pgEnvFromDatabaseUrl(databaseUrl, baseEnv = process.env) {
  let url;
  try { url = new URL(databaseUrl); } catch { throw new Error('DATABASE_URL is invalid.'); }
  if (!['postgres:', 'postgresql:'].includes(url.protocol)) {
    throw new Error('DATABASE_URL must use postgres:// or postgresql://.');
  }
  const database = decodeURIComponent(url.pathname.replace(/^\//, ''));
  if (!database) throw new Error('DATABASE_URL must name a database.');
  const env = { ...baseEnv };
  // A stale PG* value must not override the explicit DATABASE_URL.
  for (const key of ['PGHOST','PGPORT','PGUSER','PGPASSWORD','PGDATABASE','PGSSLMODE','PGCONNECT_TIMEOUT','PGAPPNAME','PGOPTIONS']) delete env[key];
  if (url.hostname) env.PGHOST = decodeURIComponent(url.hostname);
  if (url.port) env.PGPORT = url.port;
  if (url.username) env.PGUSER = decodeURIComponent(url.username);
  if (url.password) env.PGPASSWORD = decodeURIComponent(url.password);
  env.PGDATABASE = database;
  const queryMap = { sslmode:'PGSSLMODE', connect_timeout:'PGCONNECT_TIMEOUT',
    application_name:'PGAPPNAME', options:'PGOPTIONS' };
  for (const [param, envName] of Object.entries(queryMap)) {
    const value = url.searchParams.get(param);
    if (value) env[envName] = value;
  }
  return { env, database };
}
module.exports = { pgEnvFromDatabaseUrl };
