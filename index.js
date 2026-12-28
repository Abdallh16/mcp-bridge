'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { configFromEnv, createGateway } = require('./src/server');
// Minimal .env.local loader for the one-command setup; real environment wins.
try {
  for (const line of fs.readFileSync(path.join(__dirname, '.env.local'), 'utf8').split(/\r?\n/)) {
    const match = /^([A-Z0-9_]+)=(.*)$/.exec(line.trim());
    if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2];
  }
} catch { /* optional */ }

function main() {
  const config = configFromEnv();
  const { server } = createGateway(config);

  server.listen(config.port, config.host, () => {
    const auth = (config.token || config.users.length) ? 'Bearer auth enabled' : 'WARNING: unauthenticated local mode';
    console.log(`mcp-bridge listening on http://${config.host}:${config.port} (${auth})`);
  });

  const shutdown = (signal) => {
    console.log(`Received ${signal}; shutting down.`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
