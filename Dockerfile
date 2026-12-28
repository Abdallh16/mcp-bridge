# mcp-bridge self-hosted image. Production dependencies only; the MCP SDK
# and PGlite are devDependencies and never ship in this image.
FROM node:22-bookworm-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

FROM node:22-bookworm-slim
ENV NODE_ENV=production HOST=0.0.0.0 PORT=10000
WORKDIR /app
# postgresql-client-16 (PGDG key fingerprint pinned above) so backup CLI works inside
# the shipped image against the Compose PostgreSQL 16 service.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gnupg \
 && install -d /usr/share/postgresql-common/pgdg \
 && curl -fsSL -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc \
      https://www.postgresql.org/media/keys/ACCC4CF8.asc \
 && test "$(gpg --show-keys --with-colons /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc | awk -F: '$1=="fpr"{print $10; exit}')" \
      = "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8" \
 && echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main" \
      > /etc/apt/sources.list.d/pgdg.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends postgresql-client-16 \
 && apt-get purge -y curl gnupg && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*
RUN groupadd --system mcpbridge && useradd --system --gid mcpbridge --home /app mcpbridge
COPY --from=deps /app/node_modules ./node_modules
COPY package.json index.js ./
COPY src ./src
COPY scripts ./scripts
COPY docs ./docs
COPY mcp-bridge.config.example.json .env.example README.md LICENSE CHANGELOG.md ./
# Operator config is supplied at runtime (MCP_BRIDGE_CONFIG_JSON or a
# read-only mount via MCP_BRIDGE_CONFIG), never baked into the image.
# Secrets come from the environment / secret manager, not the image.
USER mcpbridge
EXPOSE 10000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||10000)+'/health/live').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "index.js"]
