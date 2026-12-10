# segue-cloud Node + SQLite origin. Build context: services/cloud.
FROM node:24-bookworm-slim AS build
WORKDIR /app
RUN npm install -g pnpm@10 >/dev/null
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY tsconfig.json tsconfig.node.json ./
COPY src src
COPY server server
COPY scripts scripts
COPY migrations migrations
# scripts/export-contract-fixtures.ts imports a test helper; tsc needs it.
COPY test test
RUN pnpm build:node

FROM node:24-bookworm-slim
ARG BUILD_SHA=dev
ENV NODE_ENV=production \
    SEGUE_CLOUD_DIR=/app \
    HOST=0.0.0.0 \
    PORT=8787 \
    SQLITE_DB_PATH=/data/segue-cloud.db \
    BUILD_SHA=${BUILD_SHA}
WORKDIR /app
COPY --from=build /app/package.json ./
COPY --from=build /app/dist-node dist-node
COPY --from=build /app/migrations migrations
COPY --from=build /app/scripts/backup-sqlite.mjs scripts/backup-sqlite.mjs
COPY deploy/production/origin/backup-loop.sh /usr/local/bin/backup-loop.sh
RUN mkdir -p /data /backups && chown node:node /data /backups
USER node
EXPOSE 8787
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8787/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "dist-node/scripts/serve-node.js"]
