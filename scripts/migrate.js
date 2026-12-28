'use strict';
const { foundationConfigFromEnv } = require('../src/foundation');
const { PgDatabase } = require('../src/foundation/database');
const { migrate } = require('../src/foundation/migrations');
async function main() {
  const config = foundationConfigFromEnv({ ...process.env, MCP_BRIDGE_MODE: 'product' });
  const database = new PgDatabase(config.database);
  try {
    const result = await migrate(database);
    console.log(JSON.stringify({ ok: true, schema_version: result.version, newly_applied: result.newlyApplied }));
  } finally { await database.close(); }
}
main().catch((error) => { console.error(error.message); process.exit(1); });
