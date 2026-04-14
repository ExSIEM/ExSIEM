# ExSIEM — Open Source SIEM Platform

**Version 0.6.1** | Free & Open Source | Enterprise-Grade Security

ExSIEM is a fully open-source Security Information and Event Management platform that rivals commercial SIEMs like Splunk, QRadar, and Palo Alto XSIAM. It runs on anything from a single laptop with CPU-only AI to massive GPU farms processing millions of events per second.

---

## What Makes ExSIEM Different

- **100% Free** — no license fees, no EPS caps, no feature gates
- **AI-Native** — MITRE ATT&CK threat detection built into the ingestion pipeline, not bolted on
- **Works Day One** — 22 out-of-box correlation rules, 78 log parsers, 60 MITRE technique detectors, all pre-loaded on first boot
- **Any AI Model** — OpenAI, Anthropic, Google Gemini, Ollama (local CPU), vLLM, llamafile, LM Studio, or any OpenAI-compatible API
- **Splunk-Style Storage** — hot/warm/cold/frozen tiering with automatic data lifecycle management
- **XSIAM-Style Intelligence** — alert stitching, SmartScore risk prioritization, cross-case artifact correlation, agentic AI investigation

---

## Architecture

```
                    ┌─────────────────────────────────────────────┐
  Syslog UDP/TCP    │              ExSIEM Server                  │
  ──────────────────►  Syslog Parser → Batch Writer (priority lanes)
                    │       │                                     │
  HTTP API Ingest   │       ▼                                     │
  ──────────────────►  Real-Time Pipeline                         │
                    │    ├─ Correlation Engine (22 rules)          │
  File Upload       │    ├─ AI Sampler → AI Models                │
  ──────────────────►    ├─ MITRE Pattern Matcher (60 techniques) │
                    │    ├─ Alert → SOAR Auto-Trigger             │
                    │    ├─ Alert → Notification Dispatch          │
                    │    └─ WebSocket → Real-Time UI               │
                    │                                             │
                    │  Background Engines (10):                   │
                    │    ├─ Alert Stitching + SmartScore (60s)    │
                    │    ├─ Artifact Lifecycle (5min/hourly)      │
                    │    ├─ BLADE Anomaly Detection (5min)         │
                    │    ├─ Dark Web Monitor (15min)              │
                    │    ├─ Storage Tiering (hourly)              │
                    │    ├─ Retention Enforcement (hourly)        │
                    │    ├─ SOAR Playbook Execution (on trigger)  │
                    │    ├─ DB Auto-Optimization (startup)        │
                    │    └─ AI Resource Manager (adaptive)        │
                    │                                             │
                    │  Storage:                                   │
                    │    ├─ PostgreSQL (hot + warm)                │
                    │    ├─ S3 / GCS / MinIO (cold)               │
                    │    └─ S3 / GCS / local (frozen archive)     │
                    └─────────────────────────────────────────────┘
```

---

## Quick Start

### Docker (Easiest — 2 minutes)

```bash
bash setup.sh
```

Open **http://localhost:5000** → create your admin account → done.

> `setup.sh` generates secure secrets, starts PostgreSQL + ExSIEM via Docker Compose, and waits for everything to be healthy. No config files needed.

### Ubuntu Server (Production)

```bash
sudo ./exsiem-installer
sudo bash /opt/exsiem/scripts/create-admin.sh
```

Installs PostgreSQL, Node.js 20, Nginx, SSL, firewall, and systemd service automatically.

### Development

```bash
npm install
cp .env.example .env    # Edit with your DATABASE_URL
npm run db:push
npm run dev
```

**→ See [GETTING_STARTED.md](GETTING_STARTED.md) for sending your first logs, connecting sources, and using ExQL.**

---

## 15 Background Engines

| Engine | Cycle | Purpose |
|--------|-------|---------|
| **Real-Time Pipeline** | Every log batch | Correlation + AI sampling + MITRE matching |
| **Alert Stitching** | 60 seconds | Groups related alerts into offenses by IP/technique/rule/category |
| **SmartScore** | With stitching | Risk scoring (0-100) using MITRE progression, IOC density, burst detection |
| **Artifact Lifecycle** | 5min / hourly | Cross-case correlation, relevance decay, 1-year max retention |
| **BLADE** | 5 minutes | 16 detectors across 8 MITRE tactics: port scan, network sweep, beaconing, credential dumping, brute force, lateral movement, exfiltration, log clearing, persistence, suspicious execution |
| **Dark Web Monitor** | 15 minutes | HaveIBeenPwned + breach databases |
| **Storage Tiering** | Hourly | Hot 24h → Warm 7d → Cold 6mo → Frozen unlimited |
| **Retention** | Hourly | Deletes expired data per tenant policy |
| **SOAR** | On trigger | Executes playbooks on alert/offense creation |
| **DB Optimize** | Startup | Performance indexes, pg_trgm, autovacuum |

---

## Storage Tiering (Splunk-Style)

| Tier | Duration | Location | What Happens |
|------|----------|----------|-------------|
| **Hot** | 24 hours | PostgreSQL, full indexes | All new data. Fastest queries. Raw payload retained. |
| **Warm** | 7 days | PostgreSQL, stripped | Raw payload removed (~40% savings). Still SQL-queryable. |
| **Cold** | 6 months | S3 / GCS / MinIO / local | Compressed NDJSON export. Deleted from PostgreSQL. |
| **Frozen** | Unlimited | Cheapest storage class | Max compression. `frozenRetentionDays=0` keeps data forever. |

---

## Artifact Lifecycle & Cross-Case Correlation

Artifacts (IPs, domains, hashes, emails, URLs) have 1-year max retention with relevance decay:

| Age | Score | Analyst Meaning |
|-----|-------|-----------------|
| 0-24h | 100 | Active threat — investigate now |
| 1-7 days | 90→70 | Hot — still actionable |
| 7-30 days | 70→40 | Cooling — lower priority |
| 30-90 days | 40→15 | Cold — historical context |
| 90-365 days | 15→1 | Frozen — compliance |
| 365+ days | Deleted | Max retention |

Malicious artifacts decay 30% slower. Cross-case artifacts get a log2 boost per linked offense.

**Cross-case correlation** runs every 5 minutes: same artifact across offenses → offenses auto-linked, analyst notified, relevance boosted.

---

## Agentic AI Investigation (XSIAM-Style)

14 actions via natural language:

| Action | Type | Example |
|--------|------|---------|
| Enrich IP | script | "Investigate 10.0.0.1" |
| Enrich Domain | script | "Check evil.com" |
| Enrich User | script | "Look up user admin" |
| Enrich CVE | script | "Search for CVE-2024-1234" |
| Query Logs | query | "Search logs for brute force" |
| List Assets | query | "Show all network assets" |
| List Alerts | query | "Recent critical alerts" |
| Block IP | command | "Block 192.168.1.100" |
| Isolate Host | command | "Isolate host db-server-01" |
| Create Ticket | command | "Create offense for this" |
| Send Notification | command | "Alert the team" |
| Run Playbook | command | "Execute IR playbook" |
| Extract Indicators | script | "Extract IOCs from this text" |
| Summarize Offense | query | "Summarize offense #abc123" |

Enrichment includes cross-case artifact lookup — shows which other offenses share the same indicator.

---

## Alert Stitching & SmartScore

Alerts auto-group into offenses by: same source IP, MITRE technique, correlation rule, or category (30-min window).

**SmartScore** (0-100): severity (30pts), alert volume (15pts), MITRE kill chain depth (20pts), multi-source correlation (10pts), IOC density (10pts), burst detection (5pts), +5 credential access, +5 lateral movement, +10 exfiltration.

---

## Out-of-Box Detection

**22 Correlation Rules**: brute force, password spray, lockout, sudo abuse, admin group add, SQLi, web shells, CVE exploits, encoded PowerShell, reverse shells, log clearing, AV disabled, credential dumping, shadow file access, PsExec, pass-the-hash, ransomware, shadow copy deletion, data exfil, DNS tunneling, port scanning.

**60 MITRE Techniques** across all 14 tactics. **78 Log Parsers**: see [Supported Log Sources](docs/SUPPORTED_LOG_SOURCES.md) for the full list covering CEF, LEEF, Palo Alto, Cisco, Fortinet, Juniper, SonicWall, pfSense, Sophos, WatchGuard, F5, Suricata, Zeek, Snort, CloudTrail, VPC Flow, Azure, GCP, Cloudflare, CrowdStrike, Defender, SentinelOne, Carbon Black, Okta, Duo, Zscaler, Office 365, Proofpoint, Docker/K8s, and more.

---

## AI Model Support

| Provider | GPU Required |
|----------|-------------|
| Ollama | No (CPU) / Optional |
| vLLM | Yes |
| llamafile / LM Studio | No / Optional |
| OpenAI / Anthropic / Gemini / Azure OpenAI | No (cloud) |
| Any OpenAI-compatible endpoint | Varies |

---

## Scaling

| Deployment | EPS | Config |
|-----------|-----|--------|
| Laptop | ~1K | Single process |
| Small team | ~10K | Single server + Ollama |
| Medium MSSP | ~100K | `CLUSTER_WORKERS=8`, NVMe |
| Large MSSP | ~500K | Multi-worker + `pg-tune.sh` |
| Enterprise | ~1M+ | Horizontal scaling, read replicas |

---

## Database Performance

Auto-optimized on every startup: GIN trigram index for ILIKE search, composite indexes for all query patterns, partial indexes for hot paths, aggressive autovacuum on high-write tables. `scripts/pg-tune.sh` auto-configures PostgreSQL based on available RAM.

---

## Version History

| Version | Date | Highlights |
|---------|------|-----------|
| **0.7.1** | 2026-03-28 | Security hardening: 7-layer middleware (headers, sanitizeBody, SQL injection detection, path traversal, error sanitization), auth on ALL routes (6 files fixed), authRateLimiter on login/register/MFA, enforceStartupSecurity, request size limits |
| **0.7.0** | 2026-03-27 | SOC Operations API (17 endpoints: bulk ops, response actions, REST log ingest, IOC import/export/STIX, engine stats), saved search scheduler, 480+ API endpoints, SOC_API_REFERENCE.md with curl examples |
| **0.6.1** | 2026-03-27 | ExQL search page, Threat Intel Hub page, saved searches (scheduled ExQL), 74-path OpenAPI spec, ARCHITECTURE.md, 171-assertion smoke tests (9 suites), 15 background engines |
| **0.6.0** | 2026-03-27 | ExQL query language (pipes, shortcuts, 6 data sources), Threat Intelligence Hub (STIX/TAXII, abuse.ch, OTX, IOC→log correlation), 20 agentic AI actions, 14 background engines |
| **0.5.3** | 2026-03-26 | Zero console pollution (145→0), dead code cleanup, 8 disconnected endpoints wired to frontend (BLADE tab, causality analyze, attack chain view, AI actions, custom parsers tab) |
| **0.5.2** | 2026-03-25 | Causality engine (attack chain discovery), 4 broken WebSocket fixes, AI parsing hardened, buildSecurityPrompt rewritten, 13 background engines, 18 agentic actions |
| **0.5.1** | 2026-03-25 | LLM fully wired: 17-action agentic investigation (plan→execute→synthesize), BLADE+MITRE+IOC+SOAR all connected, works with or without LLM |
| **0.5.0** | 2026-03-25 | BLADE engine (16 detectors, 8 MITRE tactics, behavioral profiling for users/endpoints/networks), query invalidation fixes |
| **0.4.3** | 2026-03-24 | Logging to /var/log/ExSIEM.log + .error, 270 console.error→Winston, custom_parsers migration, graceful shutdown fix, logrotate config |
| **0.4.2** | 2026-03-24 | Backend-frontend full alignment, deep feature audit (all 48 pages + all mutations verified), 53-case smoke tests, OpenAPI custom parser docs, McAfee/Trellix + Fortinet expanded docs |
| **0.4.1** | 2026-03-24 | Frontend audit (all 48 pages verified), custom parser editor (QRadar DSM equiv), Fortinet all products, McAfee/Trellix all products, 3 new backend endpoints |
| **0.4.0** | 2026-03-23 | 78 security log parsers: +Sysmon, Azure AD, GuardDuty, AWS WAF/S3, Google Workspace, Meraki, UniFi, Citrix ADC, RADIUS, OpenVPN, WireGuard, ModSecurity, Imperva, Akamai, VMware, Elasticsearch Audit, Trend Micro, ESET, Symantec, Sophos Central, CyberArk, OneLogin, Mimecast, Barracuda |
| **0.3.1** | 2026-03-23 | M365 Message Trace parser (JSON + CSV), 50 total parsers |
| **0.3.0** | 2026-03-23 | 50-format log parser library: CEF, LEEF, Palo Alto, Cisco, Fortinet, Suricata, Zeek, CloudTrail, VPC Flow, Azure, GCP, Cloudflare, CrowdStrike, Defender, Docker/K8s, auditd, DNS, DHCP, PostgreSQL |
| **0.2.3** | 2026-03-21 | 48-path OpenAPI spec, smoke tests, sample data, Ollama auto-discovery, structured logging, WebSocket pushes |
| **0.2.2** | 2026-03-21 | Critical runtime bug fixes: 12 wrong column names across 5 engine files |
| **0.2.1** | 2026-03-20 | Graceful shutdown, Dockerfile rewrite, Docker Compose hardened, input validation, dead code cleanup |
| **0.2.0** | 2026-03-20 | Alert stitching, SmartScore, agentic AI (14 actions), Splunk-style storage tiering, artifact lifecycle with cross-case correlation, XSIAM-style intelligent incident management |
| **0.1.0** | 2026-03-17 | Initial: real-time pipeline, MITRE library, 22 rules, SOAR, UEBA, dark web monitor, all engines wired |

See [CHANGELOG.md](CHANGELOG.md) for full details.

---

## License

Open source. See [LICENSE](LICENSE).

---

## Distribution Packages

ExSIEM ships as **source code** (4 MB). For production deployment, build a full offline package:

```bash
# Build all distribution packages
./scripts/build-dist.sh

# Output:
#   dist/exsiem-X.Y.Z-src.tar.gz          ~4 MB    Source only (requires npm install + build)
#   dist/exsiem-X.Y.Z-linux-x64.tar.gz    ~100 MB  Full offline (includes node_modules + built assets)
#   dist/exsiem-X.Y.Z-docker.tar.gz       ~300 MB  Docker image export
```

### Why is the source download so small?

| What's Included | What's NOT Included (installed on deploy) |
|----------------|------------------------------------------|
| All TypeScript source | node_modules (~300 MB, 1,200+ packages) |
| 78 log parsers | Pre-compiled JavaScript |
| 16 BLADE detectors | PostgreSQL database engine |
| 22 correlation rules | Node.js runtime |
| 60 MITRE patterns | Built React frontend |
| 12 background engines | OS-level dependencies |
| Docker + installer scripts | |

The full deployed footprint is **~830 MB** (comparable to Splunk). The source zip is small because it's *code*, not *compiled binaries + bundled runtimes*.

### Comparison

| Product | Download | Installed | Requires Internet |
|---------|----------|-----------|-------------------|
| **ExSIEM** (source) | 4 MB | ~830 MB | Yes (npm install) |
| **ExSIEM** (full tarball) | ~100 MB | ~830 MB | No |
| **ExSIEM** (Docker) | ~300 MB | ~500 MB | No |
| Wazuh | ~5 GB | ~15 GB | Partial |
| QRadar CE | ~25 GB | ~60 GB | No |
| Splunk Enterprise | ~800 MB | ~2 GB | No |
| Elastic SIEM | ~1.5 GB | ~8 GB | Partial |
