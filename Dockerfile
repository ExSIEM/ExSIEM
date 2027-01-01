# ── osslsigncode, built from source ───────────────────────────────────────────
# Signs the Windows agent installers with the certificate set in System →
# Certificates (server/certificates.ts). Alpine Linux packages no osslsigncode,
# so it is compiled here from the upstream release tarball on every image build
# — nothing to do per ExSIEM release. Pinned: a new version is a deliberate
# change of OSSLSIGNCODE_VERSION *and* its SHA-256 (sha256sum the tarball from
# github.com/mtrojnar/osslsigncode/releases), identical in Dockerfile and
# deploy/Dockerfile — tests/certificates-sign-the-agent-installers.test.ts holds
# the two together. A tarball that does not match the checksum fails the build.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS osslsigncode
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

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --production=false
COPY . .
# The image build has no .git: name the commit to have it shown beside the
# version (--build-arg BUILD_COMMIT=$(git rev-parse HEAD)). Unset, the version
# is shown alone.
ARG BUILD_COMMIT=""
ENV BUILD_COMMIT=$BUILD_COMMIT
RUN npm run build

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS production
WORKDIR /app
# msitools: lets the server bake each agent's URL and key into the Windows MSI
# (server/agentMsi.ts). Without it the Agents page falls back to the PowerShell
# script for Windows, and says so. The MSI itself is fetched at deploy time by
# tools/fetch-agent-msi.sh into EXSIEM_AGENT_DIST_DIR (mount a volume there).
# git: the configuration backup to Git (Backup & Recovery) shells out to it.
# openssl + zlib: System → Certificates issues certificates with openssl, and
# osslsigncode (below) links both.
RUN apk add --no-cache dumb-init msitools git openssl zlib
# osslsigncode from the stage above. It links only OpenSSL and zlib (2.11
# timestamps through OpenSSL's own HTTP client, not libcurl); running it here
# fails the build if the binary does not load.
COPY --from=osslsigncode /usr/local/bin/osslsigncode /usr/local/bin/osslsigncode
RUN osslsigncode --version
COPY package*.json ./
RUN npm ci --production=true --ignore-scripts
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/client/public ./client/public
# The endpoint agents the server installs, AND the proxy module the server's
# own egress goes through (server/lib/egressProxy.ts loads it at run time).
COPY --from=builder /app/agent ./agent
# VERSION, or every runtime version read falls back to a literal.
# server/routes/health.ts reads cwd/VERSION and falls back to "2.0.0";
# server/updateService.ts and server/aiAgentIdentity.ts fall back to "unknown".
# An image built from this file therefore reported a version four hundred
# releases old in /api/health while signed agent provenance said "unknown".
COPY VERSION ./VERSION
# Everything above is root-owned and the process runs as `node`. Without these
# directories owned by that user, /var/log/exsiem (the compose log volume) and
# /app/logs (the logger's fallback) are both unwritable — the fallback error is
# swallowed, so the container boots with no log files at all — and the durable
# ingest spool at /app/.ingest-spool (on by default in production) cannot be
# written, so acked events are lost on SIGTERM: the exact loss the spool exists
# to prevent. deploy/Dockerfile already does this; the quick-start image did not.
# /var/lib/exsiem/backups and /var/lib/exsiem/ingest-spool are where the root
# docker-compose.yml points BACKUP_DIR and INGEST_SPOOL_DIR, each on its own
# named volume. They have to exist in THIS image and belong to the runtime user:
# Docker creates a missing mount point root-owned 0755, so a fresh volume would
# be unwritable for `node` and the backup preflight would fail with EACCES —
# swapping one half of audit M-08 for the other. A directory that exists here
# hands its ownership to the fresh volume on first mount instead. 0700 because
# a backup is an entire tenant in one file and the spool holds events this node
# has already ACKNOWLEDGED to their sender. deploy/Dockerfile does the same.
RUN mkdir -p /var/log/exsiem /app/logs /app/.ingest-spool /app/.exsiem-state /app/data /app/uploads \
             /var/lib/exsiem/backups /var/lib/exsiem/ingest-spool /var/lib/exsiem/osv-import \
    && chown -R node:node /app /var/log/exsiem /var/lib/exsiem \
    && chmod 700 /var/lib/exsiem/backups /var/lib/exsiem/ingest-spool \
    && chmod 750 /var/lib/exsiem/osv-import
# `docker compose exec exsiem exsiem-reset-password <email>`: back into a locked-out
# local account (server/resetPasswordCli.ts, built into dist). DATABASE_URL is
# already in the container's environment.
RUN printf '#!/bin/sh\nexec node /app/dist/exsiem-reset-password.js "$@"\n' > /usr/local/bin/exsiem-reset-password \
    && chmod 0755 /usr/local/bin/exsiem-reset-password
EXPOSE 5000 5514/udp 5514/tcp 2055/udp 4739/udp
USER node
ENTRYPOINT ["dumb-init", "--"]
# --import: a few lines that open the UDP syslog port before the server bundle's
# dependencies are read, so a container restart refuses fewer datagrams
# (server/syslogEarlyIntake.ts). The build always produces the file.
CMD ["node", "--import", "./dist/syslog-early.js", "dist/index.js"]
