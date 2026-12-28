# mcp-bridge self-hosted image. Production dependencies only; the MCP SDK
# and PGlite are devDependencies and never ship in this image.
FROM node:22-bookworm-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

FROM node:22-bookworm-slim
ENV NODE_ENV=production HOST=0.0.0.0 PORT=10000
WORKDIR /app
RUN groupadd --system mcpbridge && useradd --system --gid mcpbridge --home /app mcpbridge
COPY --from=deps /app/node_modules ./node_modules
COPY package.json index.js ./
COPY src ./src
COPY scripts ./scripts
COPY docs ./docs
COPY mcp-bridge.config.example.json .env.example README.md LICENSE CHANGELOG.md ./
# Operator config is mounted at runtime (read-only), never baked in:
#   -v ./mcp-bridge.config.json:/app/mcp-bridge.config.json:ro
# Secrets come from the environment / secret manager, not the image.
USER mcpbridge
EXPOSE 10000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||10000)+'/health/live').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "index.js"]
