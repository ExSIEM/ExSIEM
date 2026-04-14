# ExSIEM v0.7.1 — Production Dockerfile
# Multi-stage build for optimized production image

# ── Build Stage ───────────────────────────────────────────────────────────────
FROM node:20-alpine AS builder

RUN apk add --no-cache python3 make g++ libc6-compat

WORKDIR /app

COPY package*.json tsconfig.json ./
RUN npm ci

COPY client/ ./client/
COPY server/ ./server/
COPY shared/ ./shared/
COPY migrations/ ./migrations/
COPY scripts/ ./scripts/
COPY vite.config.ts tailwind.config.ts postcss.config.js components.json drizzle.config.ts VERSION ./

RUN npm run build

# ── Production Stage ──────────────────────────────────────────────────────────
FROM node:20-alpine AS production

RUN addgroup -g 1001 -S exsiem && adduser -S exsiem -u 1001 -G exsiem
RUN apk add --no-cache curl tini postgresql-client && rm -rf /var/cache/apk/*

WORKDIR /app

COPY package*.json ./
# Install production deps + drizzle-kit (needed for schema migration on startup)
RUN npm ci --only=production --ignore-scripts && \
    npm install drizzle-kit --save-optional 2>/dev/null || true && \
    npm cache clean --force

COPY --from=builder --chown=exsiem:exsiem /app/dist ./dist
COPY --from=builder --chown=exsiem:exsiem /app/client/dist ./client/dist
COPY --chown=exsiem:exsiem drizzle.config.ts shared/ migrations/ scripts/ VERSION .env.example ./
COPY --chown=exsiem:exsiem deploy/entrypoint.sh ./entrypoint.sh
RUN chmod +x ./entrypoint.sh

RUN mkdir -p /app/uploads /var/log /app/cold-storage /app/frozen-storage && \
    chown -R exsiem:exsiem /app /var/log && \
    chmod 700 /app/scripts/*.sh 2>/dev/null || true

USER exsiem

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:5000/api/health || exit 1

EXPOSE 5000 5514/udp 5514/tcp

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["./entrypoint.sh"]
