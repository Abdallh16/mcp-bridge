'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { configFromEnv, createGateway } = require('./src/server');
const { createFoundation } = require('./src/foundation');
// Minimal .env.local loader for the one-command setup; real environment wins.
try {
  for (const line of fs.readFileSync(path.join(__dirname, '.env.local'), 'utf8').split(/\r?\n/)) {
    const match = /^([A-Z0-9_]+)=(.*)$/.exec(line.trim());
    if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2];
  }
} catch { /* optional */ }

async function main() {
  const config = configFromEnv();
  const foundation = await createFoundation(config.foundation);
  const gateway = createGateway({ ...config, foundation });
  await gateway.ready();
  const { server } = gateway;

  server.listen(config.port, config.host, () => {
    const auth = foundation.mode === 'product' ? 'database API tokens enabled' : (config.token || config.users.length) ? 'Bearer token enabled' : 'WARNING: unauthenticated local mode';
    console.log(`mcp-bridge listening on http://${config.host}:${config.port} (${foundation.mode} mode, ${auth})`);
  });

  let closing = false;
  const shutdown = (signal) => {
    if (closing) return;
    closing = true;
    console.log(`Received ${signal}; draining.`);
    const drainMs = config.scaling?.drainTimeoutMs || 15_000;
    const force = setTimeout(() => process.exit(1), drainMs + 10_000);
    force.unref();
    (async () => {
      try {
        // Readiness flips first, in-flight HTTP/upstream/jobs drain,
        // Redis/tracer close, PostgreSQL closes last.
        await gateway.close({ timeoutMs: drainMs });
        await foundation.close();
        process.exit(0);
      } catch { process.exit(1); }
    })();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

if (require.main === module) {
  main().catch((error) => {
    console.error(error.message);
    process.exit(1);
  });
}
module.exports = { main };
