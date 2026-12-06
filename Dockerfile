FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --production=false
COPY . .
RUN npm run build

FROM node:22-alpine AS production
WORKDIR /app
# msitools: lets the server bake each agent's URL and key into the Windows MSI
# (server/agentMsi.ts). Without it the Agents page falls back to the PowerShell
# script for Windows, and says so. The MSI itself is fetched at deploy time by
# tools/fetch-agent-msi.sh into EXSIEM_AGENT_DIST_DIR (mount a volume there).
# git: the configuration backup to Git (Backup & Recovery) shells out to it.
# openssl: System → Certificates issues certificates with it. osslsigncode
# (which signs the Windows installers) is NOT installed: Alpine has no package
# for it, so on this image the screen reports signing as unavailable.
RUN apk add --no-cache dumb-init msitools git openssl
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
EXPOSE 5000 5514/udp 5514/tcp 2055/udp 4739/udp
USER node
ENTRYPOINT ["dumb-init", "--"]
# --import: a few lines that open the UDP syslog port before the server bundle's
# dependencies are read, so a container restart refuses fewer datagrams
# (server/syslogEarlyIntake.ts). The build always produces the file.
CMD ["node", "--import", "./dist/syslog-early.js", "dist/index.js"]
