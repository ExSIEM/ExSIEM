# Ubuntu Deployment Guide
## Production Deployment of ExSIEM on Ubuntu

This guide provides comprehensive instructions for deploying ExSIEM on Ubuntu servers for MSSP production environments.

## Table of Contents

1. [System Requirements](#system-requirements)
2. [Quick Deployment](#quick-deployment)
3. [Manual Installation](#manual-installation)
4. [Docker Deployment](#docker-deployment)
5. [SSL/TLS Configuration](#ssltls-configuration)
6. [Monitoring and Maintenance](#monitoring-and-maintenance)
7. [Scaling and Performance](#scaling-and-performance)
8. [Security Hardening](#security-hardening)
9. [Troubleshooting](#troubleshooting)

## System Requirements

### Hardware — Quick Reference

Choose the row that matches your expected peak ingestion volume.

| Tier | Tenants | Peak EPS | CPU | RAM | Storage | Network | GPU AI |
|---|---|---|---|---|---|---|---|
| Dev / Demo | 1 | ~1,000 | 2 cores | 4 GB | 20 GB SSD | any | not needed |
| Small MSSP | up to 5 | ~10,000 | 4 cores | 8 GB | 250 GB NVMe | 1 Gbps | optional |
| Medium MSSP | up to 25 | ~100,000 | 8 cores | 32 GB | 1 TB NVMe | 1 Gbps | recommended |
| Large MSSP | up to 100 | ~500,000 | 16+ cores | 64 GB | 4 TB NVMe | 10 Gbps | required |
| Enterprise | unlimited | 1M+ EPS | 32+ cores | 128 GB | 8 TB NVMe | 10 Gbps | required |

> **EPS = Events Per Second.** 500K EPS ≈ 40–50 GB of raw log data per hour.

---

### Minimum Requirements (Dev / Demo)

| Component | Requirement |
|---|---|
| OS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS, any point release (64-bit x86_64 or ARM64) |
| CPU | 2 cores |
| RAM | 4 GB |
| Storage | 20 GB (any disk type) |
| Network | Any |
| AI models | Cloud only (OpenAI / Anthropic — no GPU needed) |

---

### Small MSSP — up to 10K EPS

| Component | Minimum | Recommended |
|---|---|---|
| OS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS |
| CPU | 4 cores | 4 cores @ 3.5 GHz+ |
| RAM | 8 GB | 16 GB |
| Storage | 250 GB NVMe SSD | 500 GB NVMe SSD |
| Network | 1 Gbps | 1 Gbps |
| AI | Cloud models | Ollama CPU (llama3.2:3b) |

Storage estimate: ~3–4 GB/day, ~120 GB/month before compression.

---

### Medium MSSP — up to 100K EPS

| Component | Minimum | Recommended |
|---|---|---|
| OS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS |
| CPU | 8 cores | 8 cores @ 3.8 GHz+ |
| RAM | 32 GB | 64 GB |
| Storage | 1 TB NVMe SSD | 2 TB NVMe SSD |
| Network | 1 Gbps | 10 Gbps |
| AI GPU | None | NVIDIA 8 GB+ VRAM (RTX 3080 / A10G) |

Storage estimate: ~30–40 GB/day, ~1–1.2 TB/month.

---

### Large MSSP / Enterprise — up to 500K EPS

| Component | Minimum | Recommended |
|---|---|---|
| OS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS | Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS |
| CPU | 16 cores | 32 cores (AMD EPYC or Intel Xeon) |
| RAM | 64 GB | 128 GB |
| Storage — OS + app | 200 GB NVMe | 500 GB NVMe (mirrored) |
| Storage — DB data | 4 TB NVMe | 8 TB NVMe RAID 0 |
| Network | 10 Gbps | 25 Gbps bonded |
| AI GPU | NVIDIA 24 GB VRAM (RTX 3090) | NVIDIA A100 40 GB or 2× RTX 4090 |

Storage estimate: ~150–200 GB/day. Run PostgreSQL on a dedicated server or dedicated NVMe RAID volume.

At 500K EPS syslog ingestion the server will receive roughly 250 Mbps of sustained inbound UDP traffic — a 1 Gbps NIC is sufficient up to ~250K EPS; a 10 Gbps NIC is required above that.

---

### GPU Sizing for Local AI Models (Ollama / vLLM)

A GPU is **not required** to run ExSIEM, but is necessary for on-premise AI analysis at medium-to-high EPS without cloud API costs. The AI Resource Manager auto-escalates to GPU-preferred mode when EPS exceeds 50K or AI latency exceeds 5 seconds.

| Model Size | Min VRAM | Recommended VRAM | Example GPUs |
|---|---|---|---|
| 3B (fast) | 4 GB | 6 GB | RTX 3060, T4, RTX 2060 |
| 7B (balanced) | 8 GB | 12 GB | RTX 3080, RTX 4070, A10G |
| 13B (accurate) | 16 GB | 24 GB | RTX 3090, RTX 4090, A30 |
| 70B (maximum) | 48 GB | 80 GB | 2× RTX 3090, A100 40 GB, H100 |

**Recommended starting point:** RTX 3080 (10 GB VRAM) running `llama3.2:7b` — delivers ~25 tokens/sec, suitable for real-time threat analysis at up to 100K EPS.

**Driver requirements:** NVIDIA driver 525+, CUDA 11.8+ (Ollama), CUDA 12.1+ (vLLM). AMD ROCm is supported by Ollama on select cards (RX 6800 XT, RX 7900 XTX, MI100/MI250) but NVIDIA is recommended for production.

---

### Disk I/O Requirements

PostgreSQL write throughput is the primary bottleneck at high EPS — not CPU or RAM.

| Tier | Min Sequential Write | Min IOPS (4K random) |
|---|---|---|
| Dev / Small | 100 MB/s | 5,000 |
| Medium | 300 MB/s | 30,000 |
| Large / Enterprise | 1 GB/s+ | 100,000+ |

Do not use spinning HDDs for the PostgreSQL data directory above 5K EPS. SATA SSDs are acceptable to ~50K EPS; NVMe is required above that.

---

### Software Prerequisites

> **Single source of truth:** the platform baseline (OS / Node.js / PostgreSQL major versions)
> is enforced by [`install.sh`](../install.sh) — `check_os()` accepts **Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS** — an
> explicit list, not a floor — and the Node.js APT repo is pinned to **`node_22.x`**. The values below mirror that
> installer; if they ever diverge, the installer is authoritative.

All software is installed automatically by the deployment scripts:
- Node.js 22 (application runtime)
- PostgreSQL 16 on 24.04 / PostgreSQL 18 on 26.04 (database — whatever the release's own apt repository ships)
- Nginx (reverse proxy)
- UFW (firewall)
- Certbot / Let's Encrypt (TLS certificates)
- Docker and Docker Compose (optional containerised deployment)

## Quick Deployment

### Production Deployment

For MSSP production deployments on Ubuntu:

```bash
# Get the installer (install.sh is the canonical installer; it lives at the repo root).
# Clone the repository (or fetch the script alone with
#   curl -fsSL https://raw.githubusercontent.com/ExSIEM/ExSIEM-fixed/main/install.sh -o install.sh
# — run on its own, it clones main into the install directory itself):
git clone https://github.com/ExSIEM/ExSIEM-fixed.git && cd ExSIEM-fixed

# Deploy with HTTPS (bring your own PEM cert + key — e.g. obtained via certbot)
sudo bash install.sh --tls-cert /etc/ssl/exsiem/fullchain.pem --tls-key /etc/ssl/exsiem/privkey.pem --tls-server-name exsiem.yourdomain.com

# Deploy for development/testing (HTTP only)
sudo bash install.sh --yes --allow-plaintext
```

### What the Quick Deploy Script Does

1. **System Preparation**:
   - Updates Ubuntu packages
   - Installs Docker and Docker Compose
   - Configures firewall (UFW)
   - Sets up system users and permissions

2. **Application Setup**:
   - Downloads ExSIEM
   - Builds Docker containers
   - Configures environment variables
   - Initializes PostgreSQL database

3. **Reverse Proxy Configuration**:
   - Installs and configures Nginx
   - Sets up SSL/TLS with Let's Encrypt (production mode)
   - Configures rate limiting and security headers

4. **Production Hardening**:
   - Configures automated backups
   - Sets up log rotation
   - Installs monitoring tools
   - Creates maintenance scripts

5. **Service Management**:
   - Creates systemd service files
   - Enables automatic startup
   - Configures health checks

## Manual Installation

For more control over the installation process:

### Step 1: System Preparation

```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install essential packages
sudo apt install -y curl wget git unzip software-properties-common apt-transport-https ca-certificates gnupg lsb-release

# Create application user
sudo useradd -m -s /bin/bash exsiem
sudo usermod -aG sudo exsiem
```

### Step 2: Install Docker

```bash
# Add Docker GPG key
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg

# Add Docker repository
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(lsb_release -cs) stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

# Install Docker
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# Start Docker service
sudo systemctl start docker
sudo systemctl enable docker

# Add user to docker group
sudo usermod -aG docker exsiem
```

### Step 3: Clone and Configure Application

```bash
# Switch to application user
sudo su - exsiem

# Clone repository
git clone https://github.com/ExSIEM/ExSIEM-fixed.git
cd ExSIEM-fixed

# Copy the environment template to deploy/.env — Compose reads .env from the
# directory of the compose file it is given (deploy/), not from the repo root
cp deploy/.env.production deploy/.env

# Generate secure passwords and keys
DB_PASSWORD=$(openssl rand -base64 32 | tr -d '/')
SESSION_SECRET=$(openssl rand -base64 64 | tr -d '/')
FIELD_ENCRYPTION_KEY=$(openssl rand -base64 32 | tr -d '/')
REDIS_PASSWORD=$(openssl rand -base64 32 | tr -d '/')
CLICKHOUSE_PASSWORD=$(openssl rand -base64 32 | tr -d '/')

# Replace every placeholder — one left in place is refused at boot
sed -i "s/YOUR_DB_PASSWORD/$DB_PASSWORD/g" deploy/.env
sed -i "s/YOUR_SUPER_SECURE_SESSION_SECRET_HERE/$SESSION_SECRET/g" deploy/.env
sed -i "s/YOUR_FIELD_ENCRYPTION_KEY_HERE/$FIELD_ENCRYPTION_KEY/g" deploy/.env
sed -i "s/YOUR_REDIS_PASSWORD/$REDIS_PASSWORD/g" deploy/.env
sed -i "s/change_me_clickhouse/$CLICKHOUSE_PASSWORD/g" deploy/.env
```

### Step 4: Deploy with Docker Compose (with TLS)

**Always include the TLS overlay.** The base compose file's bundled nginx is
HTTP-only — it listens on port 80, its TLS listener is commented out, and so is
its HTTP→HTTPS redirect. Starting the base file alone therefore serves logins,
session cookies and every API call in plaintext. The overlay adds Caddy, which
terminates TLS on 80/443 and proxies to the app over the internal Docker
network, and releases the base nginx's public ports so exactly one process owns
them.

```bash
# Build and start services — base + TLS overlay
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.tls.yml up -d --build

# Wait for services to start
sleep 30

# Check service status
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.tls.yml ps
```

TLS is turnkey. With nothing configured, Caddy serves a locally-trusted
self-signed certificate — good for a lab or an internal host. For a public
deployment, set these in `deploy/.env` **before** the command above, point DNS
at this host, and Caddy provisions and renews a real certificate automatically:

```bash
EXSIEM_DOMAIN=siem.example.com
EXSIEM_TLS_MODE=you@example.com     # any email address enables Let's Encrypt
```

Verify you have exactly one TLS terminator and no plaintext path:

```bash
# Port 443 answers with TLS, and 80 redirects to it
curl -skI https://localhost/api/health | head -1
curl -sI  http://localhost/api/health  | head -1     # expect a 3xx redirect

# Exactly one container publishes 80/443 — Caddy
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.tls.yml ps --format '{{.Service}} {{.Ports}}'
```

### Step 5: Choose ONE reverse proxy

The Compose stack above already runs its own reverse proxy and publishes ports
80 and 443. **Do not also install a host nginx** — a previous version of this
guide told you to `apt install nginx` and copy `deploy/nginx.conf` to
`/etc/nginx/nginx.conf`, which cannot work: the host nginx competes with the
container for port 80, and the copied config proxies to `exsiem` and
`ai-service`, names that resolve only inside the Compose network.

If you *want* to terminate TLS at the host instead — because you already run
nginx there, or you need a config the overlay does not cover — then run the
base stack **without** the TLS overlay and take the container proxy out of the
way first:

```bash
# 1. Stop the bundled proxy so it does not hold 80/443
docker compose -f deploy/docker-compose.yml stop nginx

# 2. Publish the app on loopback only, then point your host proxy at
#    127.0.0.1:5000. deploy/nginx.conf is written for the Docker network and is
#    NOT a drop-in for /etc/nginx/nginx.conf — write your own server block, or
#    copy deploy/nginx.conf and replace every `exsiem`/`ai-service` upstream
#    with the loopback address.
```

Whichever you choose, the invariant is the same: **one** process terminates TLS,
**one** process owns 80/443, and no path serves the application over plaintext
HTTP to an untrusted network.

## Docker Deployment

### Using Docker Compose (Recommended)

The application includes a comprehensive Docker Compose configuration for production deployment:

```bash
# Navigate to deployment directory
cd exsiem

# Start all services. The TLS overlay is part of the production command, not an
# optional extra: without it the bundled nginx serves plaintext HTTP on port 80.
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.tls.yml up -d

# View logs
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.tls.yml logs -f

# Stop services
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.tls.yml down

# Update and restart
git pull origin main
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.tls.yml up -d --build
```

> The base `deploy/docker-compose.yml` on its own is a **development/lab**
> topology: HTTP only, and the app reachable without TLS. It is not a production
> deployment and this guide no longer presents it as one.

### Individual Container Management

```bash
# Build main application
docker build -f deploy/Dockerfile -t exsiem-app .

# Build AI service
docker build -f deploy/Dockerfile.ai-service -t exsiem-ai .

# Run with custom configuration
docker run -d --name exsiem-app -p 5000:5000 -v ./data:/app/data exsiem-app
```

### Container Health Checks

All containers include built-in health checks:

```bash
# Check container health
docker ps --format "table {{.Names}}\t{{.Status}}"

# View health check logs
docker inspect --format='{{json .State.Health}}' exsiem-app
```

## SSL/TLS Configuration

### SSL with Let's Encrypt

`install.sh` configures HTTPS from a PEM cert + key you provide (`--tls-cert` /
`--tls-key`); it does not run certbot for you. Obtain a certificate first, then
point the installer at it:

```bash
# 1) Obtain a cert with certbot (standalone, port 80 free)
sudo certbot certonly --standalone -d your-domain.com -m admin@your-domain.com --agree-tos

# 2) Install with HTTPS using that cert
sudo bash install.sh \
  --tls-cert /etc/letsencrypt/live/your-domain.com/fullchain.pem \
  --tls-key  /etc/letsencrypt/live/your-domain.com/privkey.pem \
  --tls-server-name your-domain.com
```

### Certificates

**With the documented deployment (base + TLS overlay), there is nothing to do.**
Caddy obtains and renews the certificate itself — set `EXSIEM_DOMAIN` to your
FQDN and `EXSIEM_TLS_MODE` to an email address in `deploy/.env`, point DNS at
this host, and open 80/443. No certbot, no cron renewal, no nginx plugin.

```bash
# deploy/.env
EXSIEM_DOMAIN=siem.example.com
EXSIEM_TLS_MODE=you@example.com
```

Leave `EXSIEM_TLS_MODE` at its `internal` default for a lab or internal host and
Caddy serves a locally-trusted self-signed certificate immediately.

<details>
<summary>Only if you chose the host-proxy alternative in Step 5</summary>

Certbot's nginx plugin edits a **host** nginx, so it applies only when you have
deliberately taken the container proxy out of the way (see Step 5) and are
terminating TLS on the host yourself. It is not part of the documented
deployment, and running it alongside the Caddy overlay gives you two processes
competing for port 80 and for the ACME challenge.

```bash
sudo apt install -y certbot python3-certbot-nginx
sudo certbot --nginx -d your-domain.com -d www.your-domain.com
sudo certbot renew --dry-run
echo "0 12 * * * /usr/bin/certbot renew --quiet" | sudo crontab -
```

</details>

### Custom SSL Certificates

For enterprise SSL certificates:

```bash
# Create SSL directory
sudo mkdir -p /etc/nginx/ssl

# Copy your certificates
sudo cp your-certificate.crt /etc/nginx/ssl/
sudo cp your-private-key.key /etc/nginx/ssl/

# Set proper permissions
sudo chmod 600 /etc/nginx/ssl/*
sudo chown root:root /etc/nginx/ssl/*

# Update Nginx configuration
sudo nano /etc/nginx/sites-available/exsiem
# Update SSL certificate paths in the configuration
```

## Monitoring and Maintenance

### System Monitoring

The deployment includes comprehensive monitoring tools:

```bash
# Check system health
system-health-check

# View system metrics
htop              # Process monitor
iotop             # I/O monitor
nethogs           # Network monitor

# Check service status
systemctl status docker
systemctl status nginx
docker compose -f deploy/docker-compose.yml ps
```

### Application Monitoring

```bash
# View application logs
docker compose -f deploy/docker-compose.yml logs -f exsiem

# Monitor AI service
docker compose -f deploy/docker-compose.yml logs -f ai-service

# Check database performance
docker compose -f deploy/docker-compose.yml exec postgres pg_stat_activity
```

### Automated Maintenance

The system includes automated maintenance scripts:

```bash
# Manual backup
exsiem-backup

# Manual update — from the install directory, pointing at the downloaded release
cd /opt/exsiem && sudo exsiem-update --source ~/ExSIEM-fixed-main

# View backup status
ls -la /opt/exsiem-backups/

# Check cron jobs
sudo crontab -l
```

### Log Management

Logs are automatically rotated and managed:

```bash
# View application logs
tail -f /var/log/exsiem/app.log

# View Nginx logs
tail -f /var/log/nginx/access.log
tail -f /var/log/nginx/error.log

# View system logs
journalctl -u exsiem -f
journalctl -u docker -f
```

## Scaling and Performance

### Vertical Scaling (Single Server)

For increased performance on a single server:

```bash
# Update Docker Compose with more resources
# Edit deploy/docker-compose.yml:
services:
  exsiem:
    deploy:
      resources:
        limits:
          cpus: '4.0'
          memory: 8G
        reservations:
          cpus: '2.0'
          memory: 4G
```

### Horizontal Scaling (Multiple Servers)

For multi-server deployments:

1. **Load Balancer Setup**: Use Nginx or HAProxy to distribute traffic
2. **Database Separation**: Run PostgreSQL on dedicated server
3. **AI Service Scaling**: Deploy AI service on GPU-enabled instances
4. **Session Storage**: Use Redis cluster for session management

### Performance Optimization

```bash
# Optimize system for high performance
sudo bash scripts/ubuntu-optimization.sh

# Monitor resource usage
docker stats

# Database performance tuning
docker compose -f deploy/docker-compose.yml exec postgres psql -U exsiem -c "SELECT * FROM pg_stat_activity;"
```

## Security Hardening

### Automated Security Setup

```bash
# Run security hardening script
sudo bash scripts/ubuntu-optimization.sh
```

### Manual Security Configuration

```bash
# Configure UFW firewall
sudo ufw --force reset
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow ssh
sudo ufw allow 80
sudo ufw allow 443
sudo ufw enable

# Install and configure fail2ban
sudo apt install -y fail2ban
sudo cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local

# Update SSH configuration
sudo nano /etc/ssh/sshd_config
# Recommended settings:
# Port 2222 (change from default)
# PermitRootLogin no
# PasswordAuthentication no
# PubkeyAuthentication yes
```

### Regular Security Updates

```bash
# Configure automatic security updates
sudo apt install -y unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades

# Manual security scan
sudo apt install -y lynis
sudo lynis audit system
```

## Troubleshooting

### Common Issues and Solutions

#### Service Won't Start

```bash
# Check Docker status
sudo systemctl status docker

# Check container logs
docker compose -f deploy/docker-compose.yml logs

# Verify ports are available
sudo netstat -tulpn | grep :5000
```

#### Database Connection Issues

```bash
# Check PostgreSQL container
docker compose -f deploy/docker-compose.yml exec postgres pg_isready

# View database logs
docker compose -f deploy/docker-compose.yml logs postgres

# Test database connection
docker compose -f deploy/docker-compose.yml exec postgres psql -U exsiem -d exsiem_db -c "SELECT 1;"
```

#### SSL Certificate Problems

```bash
# Check certificate status
sudo certbot certificates

# Test certificate renewal
sudo certbot renew --dry-run

# Check Nginx configuration
sudo nginx -t
```

#### High Resource Usage

```bash
# Check resource consumption
docker stats
free -h
df -h

# Optimize Docker
docker system prune -f
docker volume prune -f
```

### Getting Help

#### Log Collection for Support

```bash
# Collect system information
uname -a > debug-info.txt
docker version >> debug-info.txt
docker compose version >> debug-info.txt

# Collect application logs
docker compose -f deploy/docker-compose.yml logs > app-logs.txt

# Collect system logs
journalctl -u docker --since "1 hour ago" > system-logs.txt
```

#### Health Check Commands

```bash
# Comprehensive health check
curl -f http://localhost:5000/api/health
docker compose -f deploy/docker-compose.yml exec exsiem curl -f http://localhost:5000/api/health

# Database health
docker compose -f deploy/docker-compose.yml exec postgres pg_isready -U exsiem

# AI service health
curl -f http://localhost:8000/health
```

### Performance Monitoring

```bash
# Application metrics
curl http://localhost:5000/api/metrics

# System metrics
curl http://localhost:9100/metrics (if node_exporter is enabled)

# Container metrics
docker compose -f deploy/docker-compose.yml exec exsiem curl http://localhost:5000/api/health
```

## Next Steps

After successful deployment:

1. **Configure Authentication**: Set up your OAuth provider
2. **Add AI Models**: Configure OpenAI or custom AI endpoints
3. **Import Client Data**: Begin onboarding your first clients
4. **Set Up Monitoring**: Configure external monitoring and alerting
5. **Business Integration**: Connect billing and client management systems

For ongoing operation, see:
- [MSSP Business Guide](MSSP_BUSINESS_GUIDE.md) for business operations
- [API Documentation](API_DOCUMENTATION.md) for integrations
- [Contributing Guide](../CONTRIBUTING.md) for development

## Support

For deployment support:
- Check the [Issues](https://github.com/ExSIEM/ExSIEM-fixed/issues) page
- Review [troubleshooting](#troubleshooting) section above
- Join the community discussions