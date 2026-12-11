# ExSIEM v0.7.1 — Production Dockerfile
# Multi-stage build for optimized production image

# ── osslsigncode, built from source ───────────────────────────────────────────
# Signs the Windows agent installers with the certificate set in System →
# Certificates (server/certificates.ts). Alpine Linux packages no osslsigncode,
# so it is compiled here from the upstream release tarball on every image build
# — nothing to do per ExSIEM release. Pinned: a new version is a deliberate
# change of OSSLSIGNCODE_VERSION *and* its SHA-256 (sha256sum the tarball from
# github.com/mtrojnar/osslsigncode/releases), identical in Dockerfile and
# deploy/Dockerfile — tests/certificates-sign-the-agent-installers.test.ts holds
# the two together. A tarball that does not match the checksum fails the build.
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS osslsigncode
ARG OSSLSIGNCODE_VERSION=2.11
ARG OSSLSIGNCODE_SHA256=3fea107e9e32a17fc0bb8af35805f5f4fcb1cc16416a61cd7ca5a14223473849
RUN apk add --no-cache build-base cmake openssl-dev zlib-dev curl \
 && curl -fsSL -o /tmp/osslsigncode.tar.gz \
      "https://github.com/mtrojnar/osslsigncode/releases/download/${OSSLSIGNCODE_VERSION}/osslsigncode-${OSSLSIGNCODE_VERSION}.tar.gz" \
 && echo "${OSSLSIGNCODE_SHA256}  /tmp/osslsigncode.tar.gz" | sha256sum -c - \
 && mkdir /tmp/src && tar -xzf /tmp/osslsigncode.tar.gz -C /tmp/src --strip-components=1 \
 && cmake -S /tmp/src -B /tmp/build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local \
 && cmake --build /tmp/build -j"$(nproc)" \
 && cmake --install /tmp/build --strip

# ── Build Stage ───────────────────────────────────────────────────────────────
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS builder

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
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS production

RUN addgroup -g 1001 -S exsiem && adduser -S exsiem -u 1001 -G exsiem
# git: the configuration backup to Git (Backup & Recovery) shells out to it.
# openssl + zlib: System → Certificates issues certificates with openssl, and
# osslsigncode (below) links both.
RUN apk add --no-cache curl tini postgresql-client git openssl zlib && rm -rf /var/cache/apk/*
# osslsigncode from the stage above. It links only OpenSSL and zlib (2.11
# timestamps through OpenSSL's own HTTP client, not libcurl); running it here
# fails the build if the binary does not load.
COPY --from=osslsigncode /usr/local/bin/osslsigncode /usr/local/bin/osslsigncode
RUN osslsigncode --version

WORKDIR /app

COPY package*.json ./
# Production dependencies, exactly as package-lock.json records them, and
# nothing else (2.1402.0 audit):
#   * RG-05 — a failing `npm ci` FAILS THE BUILD. It used to sit in
#     `npm ci && npm install drizzle-kit … || true && npm cache clean`, where
#     the `|| true` covered the whole AND-list before it: an image could build
#     "successfully" on a half-installed tree and fail at startup instead.
#   * RG-10 — no second, unversioned `npm install drizzle-kit`, which resolved
#     against the live registry at build time and mutated the locked tree.
#     tools/db-push.cjs (what entrypoint.sh runs) spawns drizzle-kit, so it is
#     a locked RUNTIME dependency in package.json and arrives with this
#     `npm ci --omit=dev` at the locked version, with its locked closure.
RUN npm ci --omit=dev --ignore-scripts && \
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
# deploy/entrypoint.sh runs tools/db-push.cjs (the canonical migrator, which
# drives the locked drizzle-kit installed above). Ship it.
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

# `docker compose exec exsiem exsiem-reset-password <email>`: back into a locked-out
# local account (server/resetPasswordCli.ts, built into dist). DATABASE_URL is
# already in the container's environment.
RUN printf '#!/bin/sh\nexec node /app/dist/exsiem-reset-password.js "$@"\n' > /usr/local/bin/exsiem-reset-password \
    && chmod 0755 /usr/local/bin/exsiem-reset-password

USER exsiem

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:5000/api/health || exit 1

EXPOSE 5000 5514/udp 5514/tcp

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["./entrypoint.sh"]
