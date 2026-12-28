'use strict';

const { configFromEnv, createGateway } = require('./src/server');

function main() {
  const config = configFromEnv();
  const { server } = createGateway(config);

  server.listen(config.port, config.host, () => {
    const auth = config.token ? 'Bearer auth enabled' : 'WARNING: unauthenticated local mode';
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
