# segue-cloud Bun + SQLite origin. Build context: services/cloud.
# Bun runs the same node:http + node:sqlite code as the Node origin, with half
# the memory and twice the requests per second under the same load. The server
# has no runtime dependencies, so `bun build` bundles it without an install.
FROM oven/bun:1.4.4-alpine AS build
WORKDIR /app
COPY package.json ./
COPY src src
COPY server server
COPY scripts scripts
RUN bun build --target=bun --minify scripts/serve-node.ts scripts/backup-sqlite.ts \
      --outdir dist-node/scripts

FROM oven/bun:1.4.4-alpine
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
COPY migrations migrations
COPY scripts/backup-sqlite.mjs scripts/backup-sqlite.mjs
COPY deploy/production/origin/backup-loop.sh /usr/local/bin/backup-loop.sh
# `node` in this image is Bun's shim, so backup-loop.sh and `node -e` in
# exec sessions run on Bun. The bun user has uid 1000, like the old node user,
# so existing /data and /backups volumes keep their ownership.
RUN mkdir -p /data /backups && chown bun:bun /data /backups
USER bun
EXPOSE 8787
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8787/healthz"]
CMD ["bun", "dist-node/scripts/serve-node.js"]
