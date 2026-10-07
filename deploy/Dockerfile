# ExSIEM v0.7.1 — Production Dockerfile
# Multi-stage build for optimized production image

# ── Build Stage ───────────────────────────────────────────────────────────────
FROM node:22-alpine AS builder

RUN apk add --no-cache python3 make g++ libc6-compat

WORKDIR /app

COPY package*.json tsconfig.json ./
RUN npm ci

COPY client/ ./client/
COPY server/ ./server/
COPY shared/ ./shared/
COPY migrations/ ./migrations/
COPY scripts/ ./scripts/
# tools/ is REQUIRED in this stage, twice over, and was never copied:
#   - `npm run build` runs the package `prebuild` script first, which is
#     tools/fetch-world-atlas.cjs — so the RUN below failed with MODULE_NOT_FOUND
#     before Vite or esbuild was ever reached.
#   - deploy/docker-compose.yml builds THIS stage as its mandatory `migrate`
#     service and runs `node tools/db-push.cjs --force`, and the app service waits
#     on `service_completed_successfully`.
# Both are deterministic: the files exist in the repo and not in the image.
COPY tools/ ./tools/
COPY vite.config.ts tailwind.config.ts postcss.config.js components.json drizzle.config.ts VERSION ./

RUN npm run build

# ── Production Stage ──────────────────────────────────────────────────────────
FROM node:22-alpine AS production

RUN addgroup -g 1001 -S exsiem && adduser -S exsiem -u 1001 -G exsiem
RUN apk add --no-cache curl tini postgresql-client && rm -rf /var/cache/apk/*

WORKDIR /app

COPY package*.json ./
# Install production deps + drizzle-kit (needed for schema migration on startup)
RUN npm ci --only=production --ignore-scripts && \
    npm install drizzle-kit --save-optional 2>/dev/null || true && \
    npm cache clean --force

# The client bundle lives INSIDE dist/ (vite outDir is dist/public, which the
# server serves in production) — there is no client/dist, and copying one made
# the build fail the first time this Dockerfile was ever built in CI.
COPY --from=builder --chown=exsiem:exsiem /app/dist ./dist
# One directory per COPY, each to a SAME-NAMED destination. Docker's COPY
# flattens a directory source into the destination — the old combined form
# `COPY drizzle.config.ts shared/ migrations/ scripts/ ... ./` put
# schema.ts at /app/schema.ts, so drizzle.config's ./shared/schema.ts found
# nothing and the entrypoint's schema push looped "No schema files found"
# forever — the app container could never come up (proven on the first CI
# run that got this far).
COPY --chown=exsiem:exsiem drizzle.config.ts VERSION .env.example ./
COPY --chown=exsiem:exsiem shared/ ./shared/
# The endpoint agents the server installs, AND the proxy module the server's
# own egress goes through (server/lib/egressProxy.ts loads it at run time).
COPY --chown=exsiem:exsiem agent/ ./agent/
COPY --chown=exsiem:exsiem migrations/ ./migrations/
COPY --chown=exsiem:exsiem scripts/ ./scripts/
# deploy/entrypoint.sh prefers tools/db-push.cjs and only falls back to an
# opportunistic `npm install drizzle-kit` whose failure is swallowed at image
# build time. Ship the canonical migrator so startup never depends on that.
COPY --chown=exsiem:exsiem tools/ ./tools/
COPY --chown=exsiem:exsiem deploy/entrypoint.sh ./entrypoint.sh
RUN chmod +x ./entrypoint.sh

# /var/lib/exsiem/backups is BACKUP_DIR's default and /var/lib/exsiem/ingest-spool
# is where deploy/docker-compose.yml points INGEST_SPOOL_DIR; both are named
# volumes there. They have to exist in the image AND belong to the runtime user,
# because a fresh named volume copies the image directory's ownership on first
# mount — without this the backup preflight failed with EACCES/ENOENT as uid
# 1001 (audit M-08) and the spool fell back to a path inside the container's
# writable layer, lost on every recreate (audit M-09). 0700: a backup is the
# whole tenant and the spool holds acknowledged, not-yet-stored events.
RUN mkdir -p /app/uploads /var/log /app/cold-storage /app/frozen-storage \
             /var/lib/exsiem/backups /var/lib/exsiem/ingest-spool /var/lib/exsiem/osv-import && \
    chown -R exsiem:exsiem /app /var/log /var/lib/exsiem && \
    chmod 700 /var/lib/exsiem/backups /var/lib/exsiem/ingest-spool && \
    chmod 750 /var/lib/exsiem/osv-import && \
    chmod 700 /app/scripts/*.sh 2>/dev/null || true

USER exsiem

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:5000/api/health || exit 1

EXPOSE 5000 5514/udp 5514/tcp

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["./entrypoint.sh"]
