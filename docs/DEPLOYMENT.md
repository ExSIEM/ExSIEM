# ExSIEM Deployment Guide

> **The canonical deployment guide is [`../DEPLOYMENT.md`](../DEPLOYMENT.md)** at
> the repository root: it has the four deployment modes side by side (lab Docker,
> production Docker with TLS, VM/bare-metal, Kubernetes) and the persistence and
> proxy-trust settings each of them needs. This document is the long-form Ubuntu
> walkthrough — hardware sizing, the manual step-by-step install, nginx, backups
> — and it assumes you have already picked a mode there.

---

## Hardware Requirements

Choose the tier that matches your expected ingestion volume. All tiers require a 64-bit x86_64 (AMD64) or ARM64 CPU running Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS — the only releases the installer accepts.

### Quick Reference

> **Design targets, not measurements.** The EPS figure against each tier above the smallest is what the architecture is sized for; no published run has measured 100K, 500K or 1M EPS. The largest measured figures are 7,363 events/s on a 4-vCPU node sharing its box with PostgreSQL and 19,025 events/s on a dedicated 4-vCPU VM — see [BENCHMARKS.md](../BENCHMARKS.md), and [WHAT-TO-PROMISE.md](WHAT-TO-PROMISE.md) before quoting any number for hardware that has not been benchmarked.

| Tier | Tenants | Peak EPS | CPU | RAM | Storage | Network | GPU |
|---|---|---|---|---|---|---|---|
| Dev / Demo | 1 | ~1,000 | 2 cores | 4 GB | 20 GB SSD | any | not needed |
| Small MSSP | up to 5 | ~10,000 | 4 cores | 8 GB | 250 GB NVMe | 1 Gbps | optional |
| Medium MSSP | up to 25 | ~100,000 | 8 cores | 32 GB | 1 TB NVMe | 1 Gbps | recommended |
| Large MSSP | up to 100 | ~500,000 | 16+ cores | 64 GB | 4 TB NVMe | 10 Gbps | required |
| Enterprise | unlimited | 1M+ EPS | 32+ cores | 128 GB | 8 TB NVMe | 10 Gbps | required |

> **EPS = Events Per Second.** 500K EPS equates to approximately 40–50 GB of raw log data per hour. Ensure your storage I/O can sustain at least 200 MB/s sequential write throughput before deploying at that scale.

---

### Tier 1 — Development / Demo

Suitable for evaluation, local testing, and single-analyst use. Not recommended for production MSSP workloads.

| Component | Minimum |
|---|---|
| CPU | 2 cores (x86_64 or ARM64) |
| RAM | 4 GB |
| Storage | 20 GB (any disk type) |
| Network | Any — localhost or LAN only |
| OS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS |
| AI | Cloud models only (OpenAI / Anthropic) |

---

### Tier 2 — Small MSSP (up to 10K EPS)

Suitable for MSSPs with up to 5 clients and moderate log volumes. Covers typical SMB environments with ~50 devices per tenant.

| Component | Minimum | Recommended |
|---|---|---|
| CPU | 4 cores | 4 cores @ 3.5 GHz+ |
| RAM | 8 GB | 16 GB |
| Storage | 250 GB NVMe SSD | 500 GB NVMe SSD |
| Network | 1 Gbps | 1 Gbps |
| OS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS |
| AI | Cloud models (no GPU needed) | Ollama CPU (llama3.2:3b) |

**Storage estimate:** ~3–4 GB per day of raw logs at 10K EPS, approximately 120 GB/month before compression. PostgreSQL compresses well — expect 30–40% reduction.

---

### Tier 3 — Medium MSSP (up to 100K EPS)

Suitable for MSSPs with up to 25 clients. Covers enterprise networks with several hundred devices per tenant.

| Component | Minimum | Recommended |
|---|---|---|
| CPU | 8 cores | 8 cores @ 3.8 GHz+ (AMD EPYC or Intel Xeon) |
| RAM | 32 GB | 64 GB |
| Storage | 1 TB NVMe SSD | 2 TB NVMe SSD |
| Network | 1 Gbps | 10 Gbps |
| OS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS |
| AI | Cloud models | Ollama with NVIDIA GPU (8 GB+ VRAM) |

**Storage estimate:** ~30–40 GB per day at 100K EPS, approximately 1–1.2 TB/month. Plan for 3–6 months of hot storage.

**PostgreSQL:** Run PostgreSQL on the same server but apply the tuning in the [PostgreSQL Tuning](#postgresql-tuning-for-500k-eps) section. Set `shared_buffers = 8GB` and `work_mem = 128MB` for this tier.

---

### Tier 4 — Large MSSP / Enterprise (up to 500K EPS)

Suitable for MSSPs with up to 100 clients or enterprises with high-density log sources (network taps, EDR agents, cloud trail logs).

| Component | Minimum | Recommended |
|---|---|---|
| CPU | 16 cores | 32 cores (dual-socket AMD EPYC or Intel Xeon) |
| RAM | 64 GB | 128 GB |
| Storage (OS + app) | 200 GB NVMe | 500 GB NVMe (mirrored) |
| Storage (PostgreSQL data) | 4 TB NVMe | 8 TB NVMe RAID 0 (2×4 TB) |
| Network | 10 Gbps | 25 Gbps (dual NIC bonded) |
| OS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS |
| AI GPU | NVIDIA RTX 3090 (24 GB VRAM) | NVIDIA A100 40 GB or 2× RTX 4090 |

**Storage estimate:** ~150–200 GB per day at 500K EPS. Plan for dedicated fast NVMe RAID for PostgreSQL data directory. OS and application can share a separate smaller drive.

**Database:** At this tier, run PostgreSQL on a **dedicated server** or dedicated NVMe RAID volume with the full [PostgreSQL Tuning](#postgresql-tuning-for-500k-eps) applied. Set `shared_buffers = 16GB`, `max_connections = 300`, `effective_io_concurrency = 400`.

---

### GPU Requirements for Local AI Models

A GPU is required if you want on-premise AI analysis without cloud API calls. The AI Resource Manager will automatically escalate to GPU-preferred mode when EPS exceeds 50K or AI response latency exceeds 5 seconds.

| Model Size | Min VRAM | Recommended VRAM | Example GPUs | Use Case |
|---|---|---|---|---|
| 3B parameters | 4 GB | 6 GB | RTX 3060, T4, RTX 2060 | Fast classification, log scoring |
| 7B parameters | 8 GB | 12 GB | RTX 3080, RTX 4070, A10G | Balanced — threat analysis |
| 13B parameters | 16 GB | 24 GB | RTX 3090, RTX 4090, A30 | Accurate — IOC correlation |
| 70B parameters | 48 GB | 80 GB | 2× RTX 3090, A100 40 GB, H100 | Maximum accuracy, report generation |

> **Recommended starting point:** An NVIDIA RTX 3080 (10 GB VRAM) running `llama3.2:7b` via Ollama gives a good balance of speed (~25 tokens/sec) and accuracy for threat analysis at up to 100K EPS.

**NVIDIA driver version:** 525+ required. CUDA 11.8+ required for Ollama. CUDA 12.1+ required for vLLM.

**AMD GPU:** ROCm-based inference is supported by Ollama on select AMD cards (RX 6800 XT, RX 7900 XTX, MI100, MI250). Performance varies — NVIDIA is recommended for production.

**CPU-only AI:** Feasible at up to ~10K EPS using small models (llama3.2:3b). The AI Resource Manager will stay in CPU tier and cap throughput automatically. Expect 5–30 second analysis latency per AI call depending on hardware.

---

### Disk I/O Requirements

PostgreSQL is the bottleneck for high-EPS deployments, not CPU or RAM. Storage subsystem requirements by tier:

| Tier | Min Sequential Write | Min IOPS (4K random) | Recommended |
|---|---|---|---|
| Dev / Small | 100 MB/s | 5,000 | Any NVMe |
| Medium | 300 MB/s | 30,000 | Samsung 980 Pro / WD Black SN850 |
| Large | 1 GB/s | 100,000 | NVMe RAID 0 or enterprise NVMe (Optane P5800X) |
| Enterprise | 3 GB/s+ | 500,000+ | All-NVMe RAID 0, or dedicated SAN/NVMe-oF |

> **Do not use spinning HDD for PostgreSQL data at any EPS above 5K.** SATA SSD is acceptable up to ~50K EPS. NVMe is required above that.

---

### Network Requirements

| Traffic Type | Protocol | Port | Bandwidth per 100K EPS |
|---|---|---|---|
| Syslog ingest | UDP + TCP | 5514 | ~50 Mbps |
| Web UI + API | HTTPS | 443 | ~10 Mbps |
| WebSocket (real-time) | WSS | 443 | ~5 Mbps |
| PostgreSQL (separate server) | TCP | 5432 | ~200 Mbps at 500K EPS |

At 500K EPS syslog ingestion, expect approximately **250 Mbps** of sustained inbound UDP traffic. A 1 Gbps NIC is sufficient for up to ~250K EPS; a 10 Gbps NIC is required above that.

---

## Ubuntu 22.04 / 24.04 / 26.04 — Automated Install

```bash
# Clone the repository and run the installer from the clone (install.sh lives at the repo root)
git clone https://github.com/ExSIEM/ExSIEM.git && cd ExSIEM
sudo bash install.sh --tls-self-signed

# Or as one command — it clones main itself and installs from that clone:
#   curl -fsSL https://raw.githubusercontent.com/ExSIEM/ExSIEM/main/install.sh | sudo bash -s -- --tls-self-signed
```

The script performs the following steps automatically:
1. Installs Node.js 20, PostgreSQL, Nginx, UFW
2. Creates a dedicated `exsiem` system user
3. Clones the repository to `/opt/exsiem`
4. Generates a random `SESSION_SECRET` and PostgreSQL password
5. Runs `npm install` and `npm run db:push` to create the schema
6. Creates and enables `exsiem.service` (systemd)
7. Configures Nginx as a reverse proxy with WebSocket support and gzip
8. Opens firewall ports 80, 443, and 5514 (UDP + TCP)
9. Creates a daily backup cron job to `/opt/exsiem-backup/` with 14-day retention

**After the script completes:**
```bash
# Check service status
systemctl status exsiem

# View logs
journalctl -u exsiem -f

# Application URL — HTTPS, because --tls-self-signed was used above
https://YOUR_SERVER_IP

# First visit will prompt you to create an admin account
```

`--tls-self-signed` is a TLS install: nginx listens on 443, redirects port 80 to
it, and the app sets `COOKIE_SECURE=true`. **The address is `https://`** — this
guide used to send you to `http://YOUR_SERVER_IP` right after the command that
turned HTTPS on, which reads as "TLS did not work" and invites an operator to
turn it off (audit L-02). The installer prints the same `https://` URL when it
finishes; `tests/tls-guide-advertises-https.test.ts` now fails the build if any
installation guide advertises a plain-HTTP address after a TLS install command.

**The certificate is self-signed, so the first visit warns.** That warning is
expected exactly once per browser and it is not a reason to fall back to HTTP —
a self-signed certificate still encrypts the first admin's password; plain HTTP
does not. Check the fingerprint the installer printed before you accept it.

**Replace it with a real certificate when you have one.** Three ways, any time:

- **System → Certificates** in the UI — paste the new certificate and key, have
  your CA sign a request generated there, or issue one from ExSIEM's internal
  CA. One click if the installer ran with `--enable-cert-ui`; otherwise the page
  hands you a single root command to run.
- **Re-run the installer** with `--tls-cert <fullchain.pem> --tls-key <privkey.pem>`.
  Re-running is safe: it preserves the database and `.env`.
- **Let's Encrypt**, once DNS points at this host and port 80 is reachable:
  **System → Certificates → Let's Encrypt** gets a trusted certificate and renews
  it a third of the way before expiry (renewals install themselves with
  `--enable-cert-ui`). `certbot --nginx -d <fqdn>` also works on the nginx site the
  installer wrote, but moves the certificate to `/etc/letsencrypt`, outside what
  that screen manages, renews and watches.

**Endpoint agents verify the server certificate and will refuse a self-signed
one** until you either pin it (`SERVER_FINGERPRINT=<sha256>` in the agent's
environment, `serverFingerprint` in its config), install `/etc/exsiem/tls/server.crt`
in the endpoint's trust store, or replace the certificate. `install-agent.sh`
does not pin it for you.

Plain HTTP exists only as `--allow-plaintext`, and only for a lab: logins,
session cookies, API keys and every log record cross the network in clear. The
installer refuses to run a standalone or manager install without one of the
three transport flags.

---

## Manual Ubuntu Install

### 1. Install Prerequisites

```bash
# Node.js 20
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo bash -
sudo apt-get install -y nodejs

# PostgreSQL
sudo apt-get install -y postgresql postgresql-contrib

# Build tools
sudo apt-get install -y git build-essential nginx ufw
```

### 2. Create User and Directory

```bash
sudo useradd --system --shell /bin/bash --create-home --home-dir /opt/exsiem exsiem
sudo mkdir -p /opt/exsiem
sudo chown exsiem:exsiem /opt/exsiem
```

### 3. Clone and Configure

```bash
sudo -u exsiem git clone https://github.com/ExSIEM/ExSIEM.git /opt/exsiem
cd /opt/exsiem

# Create .env file
sudo -u exsiem bash -c 'cat > /opt/exsiem/.env << EOF
DATABASE_URL=postgresql://exsiem:CHANGE_ME@localhost/exsiem_db
SESSION_SECRET=$(openssl rand -hex 32)
NODE_ENV=production
PORT=5000
SYSLOG_PORT=5514
DB_POOL_MAX=50
EOF'

# Create database
sudo -u postgres psql << SQL
CREATE USER exsiem WITH PASSWORD 'CHANGE_ME';
CREATE DATABASE exsiem_db OWNER exsiem;
SQL
```

### 4. Install and Initialize

```bash
cd /opt/exsiem
sudo -u exsiem npm ci                 # the full install: `npm run build` needs the devDependencies (drizzle-kit, which db:push runs, is a runtime dependency)
sudo -u exsiem npm run db:push
sudo -u exsiem npm run build          # the unit below runs dist/index.js
```

### 5. Systemd Service

```bash
sudo tee /etc/systemd/system/exsiem.service << 'EOF'
[Unit]
Description=ExSIEM Security Platform
After=network.target postgresql.service
Requires=postgresql.service

[Service]
Type=simple
User=exsiem
WorkingDirectory=/opt/exsiem
EnvironmentFile=/opt/exsiem/.env
ExecStart=/usr/bin/node dist/index.js
Restart=always
RestartSec=10
LimitNOFILE=1000000
LimitNPROC=65536

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable exsiem
sudo systemctl start exsiem
```

`install.sh` writes a start line that also preloads `dist/syslog-early.js` when the build has it
(`node --import ./dist/syslog-early.js dist/index.js`). That file binds the UDP syslog port before
the server's dependencies are loaded, so a restart refuses about a second less of UDP syslog. The
plain line above works too; it only binds the port later.


### 6. Nginx Reverse Proxy

```bash
sudo tee /etc/nginx/sites-available/exsiem << 'EOF'
upstream exsiem_backend {
    server 127.0.0.1:5000;
    keepalive 64;
}

server {
    listen 80;
    server_name your-domain.com;

    client_max_body_size 100M;
    
    gzip on;
    gzip_types text/plain application/json application/javascript text/css;

    # WebSocket support
    location /ws {
        proxy_pass http://exsiem_backend;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 3600;
    }

    location / {
        proxy_pass http://exsiem_backend;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_connect_timeout 30;
        # 300 s, as install.sh writes it: a long-range Log Search or a
        # cross-tenant sweep (which answers by SWEEP_TIME_BUDGET_MS, 90 s by
        # default — docs/CONFIGURATION.md) must not be cut off with a 504 first.
        proxy_read_timeout 300;
    }
}
EOF

sudo ln -s /etc/nginx/sites-available/exsiem /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

### 7. TLS with Let's Encrypt

Easiest: **System → Certificates → Let's Encrypt** — it asks Let's Encrypt, installs
the certificate into nginx and renews it (see the README's Certificates section).
Or with certbot, which manages the certificate outside ExSIEM:

```bash
sudo apt-get install -y certbot python3-certbot-nginx
sudo certbot --nginx -d your-domain.com
```

### 8. Firewall

```bash
sudo ufw allow 22/tcp    # SSH
sudo ufw allow 80/tcp    # HTTP
sudo ufw allow 443/tcp   # HTTPS
sudo ufw allow 5514/udp  # Syslog UDP
sudo ufw allow 5514/tcp  # Syslog TCP
sudo ufw enable
```

---

## Docker

### Build

```bash
docker build -f deploy/Dockerfile -t exsiem:latest .
```

### Run (single container)

```bash
docker run -d \
  --name exsiem \
  --restart unless-stopped \
  -p 5000:5000 \
  -p 5514:5514/udp \
  -p 5514:5514/tcp \
  -e DATABASE_URL="postgresql://exsiem:password@postgres:5432/exsiem_db" \
  -e SESSION_SECRET="$(openssl rand -hex 32)" \
  -e NODE_ENV=production \
  -e DB_POOL_MAX=50 \
  exsiem:latest
```

### Docker Compose

```yaml
version: "3.9"

services:
  postgres:
    image: postgres:16
    restart: unless-stopped
    environment:
      POSTGRES_DB: exsiem_db
      POSTGRES_USER: exsiem
      POSTGRES_PASSWORD: strongpassword
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U exsiem"]
      interval: 5s
      timeout: 5s
      retries: 5

  exsiem:
    image: exsiem:latest
    restart: unless-stopped
    depends_on:
      postgres:
        condition: service_healthy
    ports:
      - "5000:5000"
      - "5514:5514/udp"
      - "5514:5514/tcp"
    environment:
      DATABASE_URL: postgresql://exsiem:strongpassword@postgres:5432/exsiem_db
      SESSION_SECRET: changeme_use_openssl_rand_hex_32
      NODE_ENV: production
      DB_POOL_MAX: "50"
      SYSLOG_PORT: "5514"

  # Optional: local GPU AI
  ollama:
    image: ollama/ollama
    restart: unless-stopped
    volumes:
      - ollama_data:/root/.ollama
    deploy:
      resources:
        reservations:
          devices:
            - capabilities: [gpu]

volumes:
  pgdata:
  ollama_data:
```

```bash
docker compose up -d

# Pull an AI model
docker compose exec ollama ollama pull llama3.2

# Open http://localhost:5000
```

---

## Updates

### Ubuntu (systemd)

Use the update helper the installer added. It takes a rollback point, copies the
new code in, reinstalls dependencies, rebuilds, migrates and restarts, keeping
`.env`, the database and your custom content. Start it from the install
directory; it clones `main` from GitHub:

```bash
cd /opt/exsiem && sudo exsiem-update
```

On a host that cannot reach GitHub, copy the new release over (a clone, or
**Code → Download ZIP**) and pass it with `--source`:

```bash
cd /opt/exsiem && sudo exsiem-update --source ~/ExSIEM-main
```

Details, including why it is started from the install directory and what a
rollback can restore, are in
[DEPLOYMENT.md → Updating ExSIEM itself](../DEPLOYMENT.md#updating-exsiem-itself).

### Docker

```bash
docker pull exsiem:latest
docker stop exsiem && docker rm exsiem
# Re-run the docker run command from above
```

---

## Build provenance and supply-chain pinning

What is content-locked and what is not (2.1402.0 audit, RG-11):

| Input | Today | Hardened |
|---|---|---|
| Node dependencies | `package-lock.json` / `pnpm-lock.yaml` (integrity hashes); images install with `npm ci` only | — |
| `deploy/ai-service/` Python | `requirements.lock`, every direct and transitive artifact by SHA-256, installed with `pip install --require-hashes --no-deps` | — |
| `Dockerfile.art-runner` Python | `art-runner/requirements.lock`, the same way | — |
| GitHub Actions | pinned to commit SHAs (`tests/workflow-actions-sha-pinned.test.ts`) | — |
| Dockerfile base images (`node:22-alpine`, `python:3.11-slim`, `ubuntu:22.04`, `golang:1.27-alpine3.24`, `alpine:3.24`) | tag **and** multi-arch digest: `FROM node:22-alpine@sha256:…` | — |
| Compose images (`postgres:16-alpine`, `redis:7-alpine`, `nginx:alpine`, `caddy:2-alpine`, `clickhouse/clickhouse-server:24.3-alpine`) | tag **and** multi-arch digest: `image: postgres:16-alpine@sha256:…` | — |

A tag is a mutable pointer. `redis:7-alpine` today and `redis:7-alpine` next
month can be different images with no change in this repository — which is
convenient for patching and fatal for reproducing a build, or for noticing that
an upstream release path was compromised. So every `FROM` and every compose
`image:` names both: the digest is what Docker pulls (it ignores the tag when
both are given), the tag is what a reader — and the updater — understands.

A pin nobody moves freezes a deployment on an unpatched base, so the pins and
their updater came in together. `.github/dependabot.yml` has `docker` and
`docker-compose` entries that propose a new digest for the same tag weekly,
after a seven-day cooldown, and never a new tag: major and minor tag changes
are ignored. For images a "minor" is a real version change — the first run
proposed ubuntu 22.04 → 22.10, python 3.11 → 3.13 and ClickHouse 24.3 → 24.12 —
and PostgreSQL 17 cannot open a PostgreSQL 16 data directory, so moving a tag
is a deliberate change, made by hand. A release therefore ships the base images it was tested on, and picks
up their security fixes through those reviewed bumps.

`tests/container-images-are-digest-pinned.test.ts` refuses a tag-only image in
any tracked Dockerfile or compose file, a name:tag pinned to two different
digests, and a directory Dependabot does not watch (`bench/pb-harness/`, the
benchmark harness, is exempt and says why).
`tests/container-build-inputs-are-content-locked.test.ts` keeps its tag-only
`FROM` list, now empty.

To check what a running deployment uses against what the release pinned:

```bash
docker image inspect postgres:16-alpine --format '{{index .RepoDigests 0}}'
grep -n 'postgres:16-alpine@' deploy/docker-compose.yml
```

and run something that raises a PR when a digest moves (Renovate and Dependabot
both understand digest pins and Action SHAs), so the pin is a decision you
review rather than a version you are stuck on.

The Python locks are regenerated with the `uv pip compile` command at the top
of each `requirements.lock`, under the same seven-day release-age window as the
Node lockfiles (`--exclude-newer`).

No malicious dependency or current CVE has been demonstrated in these inputs;
this is provenance hardening, not an incident response.

## Backup and Restore

### Automated Backups (Ubuntu)

The install script creates a daily cron job at `/etc/cron.d/exsiem-backup`
(the backup script itself is generated next to the install dir):
```
0 2 * * * root /opt/exsiem-backup/backup.sh
```

Backups are stored in `/opt/exsiem-backup/` and retained for 14 days.

### Manual Backup

```bash
# Database
pg_dump -U exsiem exsiem_db | gzip > exsiem_backup_$(date +%Y%m%d).sql.gz

# Application data (uploads, config)
tar czf exsiem_data_$(date +%Y%m%d).tar.gz /opt/exsiem/.env /opt/exsiem/uploads/
```

### Restore

```bash
# Database
gunzip -c exsiem_backup_20260101.sql.gz | psql -U exsiem exsiem_db

# Re-run schema sync
cd /opt/exsiem && npm run db:push
```

---

## PostgreSQL Tuning for 500K+ EPS

Edit `/etc/postgresql/16/main/postgresql.conf`:

```conf
# Memory (adjust to your server RAM)
shared_buffers = 4GB                # 25% of total RAM
effective_cache_size = 12GB         # 75% of total RAM
work_mem = 64MB
maintenance_work_mem = 1GB
wal_buffers = 256MB

# WAL and checkpoints
checkpoint_completion_target = 0.9
wal_level = minimal
max_wal_size = 4GB
min_wal_size = 1GB

# Connection
max_connections = 200               # Must be > DB_POOL_MAX × application nodes

# Multi-node deployments (B39-P1-01): when more than one application node
# shares this PostgreSQL server, set DB_CLUSTER_NODE_COUNT=<nodes> on EVERY
# node. Each node then sizes its pools inside usable_max_connections × 0.85 ÷
# nodes, so scaling out cannot exhaust connection slots ("sorry, too many
# clients already") mid-ingest. A declared topology that cannot fit the
# measured ceiling refuses to start in production instead of failing under
# load. Beyond ~4 nodes, run PgBouncer in transaction-pooling mode in front of
# PostgreSQL rather than slicing the ceiling thinner — app-side pools then
# consume PgBouncer client slots, not real server backends.

# Performance
# synchronous_commit: leave at the default (on). Setting it off here means
# PostgreSQL acknowledges commits before the WAL is on disk, so an unclean stop
# silently discards already-acknowledged alerts, audit and lockout rows as well
# as logs. Measured: 379 acknowledged events lost to one hard kill, with the
# application reporting zero drops. For faster bulk-log ingest use
# INGEST_FAST_COMMIT=true, which is scoped to the log COPY pool only.
# full_page_writes: leave at the default (on). Turning it off risks torn pages
# and an unrecoverable cluster after a crash; a RAID controller or BBU does not
# make it safe, because the tearing happens above the storage layer.
random_page_cost = 1.1              # SSD-optimized
effective_io_concurrency = 200      # SSD: set to 200; HDD: set to 2

# Autovacuum (important for high-insert workloads)
autovacuum_max_workers = 6
autovacuum_naptime = 10s
autovacuum_vacuum_scale_factor = 0.01
autovacuum_analyze_scale_factor = 0.005
```

```bash
sudo systemctl restart postgresql
```

---

## Syslog Ingestion Tuning

The two settings that move per-server EPS the most are kernel UDP buffers and
the in-process gate. Measured on a 4-core all-in-one (4 worker cluster,
PostgreSQL + ExSIEM + ingestion all colocated):

| Mode | Sustained EPS | When to use |
|---|---|---|
| Default (full gate: scoring + dedup + tenant rules) | ~3,200 EPS | Most installs. Drops obvious noise (`healthz ok`, NTP sync, kernel boot spam) before persistence. |
| `SYSLOG_FAST_LANE=true` (gate bypassed) | ~30,000 EPS | High-volume ingest from already-curated feeds (a network tap, Suricata, Zeek) where every line is worth storing. |

Scale roughly linearly with cores once the kernel buffer and Postgres write
path are sized. The installer applies the kernel side automatically; the
gate is on by default.

### Kernel UDP buffers (mandatory above ~5K EPS)

Linux's default `net.core.rmem_max = 4 MB` is too small — at burst rates
above a few thousand packets per second, the kernel drops UDP datagrams
before ExSIEM ever sees them (`netstat -us | grep "packet receive errors"`
will tell you). The installer drops a sysctl file with:

```
net.core.rmem_max           = 67108864
net.core.rmem_default       = 16777216
net.core.wmem_max           = 67108864
net.core.netdev_max_backlog = 5000
```

Reload with `sysctl --system`. If you skipped the installer, copy
`/etc/sysctl.d/99-exsiem.conf` from the repo or apply the four lines
above by hand.

### Gate behaviour (`LOG_GATE_*`)

Set in `/etc/exsiem/.env` (or the systemd `Environment=` overrides):

| Env | Default | Meaning |
|---|---|---|
| `LOG_GATE_ENABLED` | `true` | Master switch — `false` bypasses the gate and persists every parsed event. |
| `LOG_GATE_MIN_SCORE` | `1` | Drop events whose security-relevance score is below this. Auth events, error-level events, and known security categories all score ≥ 2. |
| `LOG_GATE_KEEP_RULE_MATCHES` | on | An event an enabled detection rule of the tenant matches is stored whatever its score. `off` returns to score-only gating (see `docs/CONFIGURATION.md`, *Log gate and the detection rules*). |
| `SYSLOG_FAST_LANE` | `false` | Merges all source-IP buffers into one parse call per drain and bypasses scoring + dedup. Gets ~10× the EPS at the cost of losing the noise filter and per-tenant gate rules. |

### Per-tenant cap (`TENANT_EPS_LIMIT`)

For MSSP deployments where one noisy tenant must not starve the others:

```
TENANT_EPS_LIMIT=2000   # per tenant, per second; 0 disables
```

Over-rate events are dropped at admission with one warn log per tenant per
second, so the noise never reaches the writer.

---

## High-Availability Architecture (Advanced)

For deployments requiring HA:

```
                    ┌───────────────────┐
                    │   Load Balancer   │
                    │   (HAProxy/nginx) │
                    └───────┬───────────┘
                            │
             ┌──────────────┴──────────────┐
             ▼                             ▼
    ┌─────────────────┐          ┌─────────────────┐
    │  ExSIEM Node 1  │          │  ExSIEM Node 2  │
    │  (Active)       │          │  (Active)       │
    └────────┬────────┘          └────────┬────────┘
             │                            │
             └──────────────┬─────────────┘
                            ▼
                  ┌──────────────────┐
                  │  PostgreSQL      │
                  │  Primary + HA    │
                  │  (Patroni/pgHA)  │
                  └──────────────────┘
```

Each ExSIEM node independently writes to PostgreSQL via the batch writer. No shared state is required between nodes — only the database is shared.

Syslog traffic can be load-balanced using anycast or DNS round-robin across multiple UDP/TCP listeners.
