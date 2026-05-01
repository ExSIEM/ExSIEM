# ExSIEM — Open Source SIEM Platform

**Version 0.8.2** | Free & Open Source | Enterprise-Grade Security | **1,200+ Log Parsers**

ExSIEM is a fully open-source Security Information and Event Management platform that rivals commercial SIEMs like Splunk, QRadar, and Palo Alto XSIAM. It runs on anything from a single laptop with CPU-only AI to massive GPU farms processing millions of events per second.

---

## Install on Ubuntu

**Ubuntu 22.04 or 24.04 LTS — one command, fully automated:**

```bash
curl -fsSL https://raw.githubusercontent.com/Arkus626/ExSIEM-fixed/main/install.sh | sudo bash
```

Or if you downloaded the ZIP:
```bash
cd ExSIEM-fixed-main
sudo bash install.sh
```

Installs everything automatically: Node.js 22, PostgreSQL, Nginx, systemd service. Takes ~5 minutes. When done, the installer prints your server's IP address — open it in a browser and register your admin account.

**To uninstall:**
```bash
sudo bash uninstall.sh
```

---

## Development Setup

```bash
git clone https://github.com/Arkus626/ExSIEM-fixed.git
cd ExSIEM-fixed
cp .env.example .env   # fill in DATABASE_URL + SESSION_SECRET
npm install
npm run db:push        # creates all tables
npm run dev            # hot-reload on http://localhost:5000
```

---

## First Steps After Install

### 1. Register your admin account

On first visit to `http://localhost:5000` you'll be taken to the registration page. Create your account — it becomes the system admin.

### 2. Load demo data (recommended for pilots)

After logging in, seed realistic demo security events:

```bash
curl -X POST http://localhost:5000/api/demo/seed \
  -H "Content-Type: application/json" \
  -H "Cookie: <your-session-cookie>" \
  -d '{"scenario": "all"}'
```

Or from the browser console (after logging in):
```js
fetch('/api/demo/seed', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({scenario:'all'})})
```

This generates SSH brute force, ransomware, insider threat, and data exfiltration scenarios that flow through the full engine pipeline — producing logs, alerts, offenses, BLADE anomalies, and IOCs.

**Scenarios:** `ssh_brute_force` | `ransomware` | `insider_threat` | `data_exfil` | `all`

### 3. Connect a log source

**Syslog (any device that supports syslog):**
```bash
# Send a test log
echo '<134>Mar 28 10:15:22 server sshd[1234]: Failed password for root from 192.0.2.45 port 22' \
  | nc -u localhost 5514
```

**REST API ingest:**
```bash
curl -X POST http://localhost:5000/api/logs/ingest \
  -H "Content-Type: application/json" \
  -H "Cookie: <your-session-cookie>" \
  -d '{"raw": "Mar 28 10:15:22 server sshd[1234]: Failed password for root from 192.0.2.45"}'
```

**File upload:** Use the web UI → Log Sources → Upload File (CSV, JSON, plain text).

### 4. Configure an AI model (optional but recommended)

Go to **Settings → AI Models** and add one of:

| Provider | What you need |
|----------|--------------|
| **Anthropic Claude** | `ANTHROPIC_API_KEY` in `.env` |
| **OpenAI** | `OPENAI_API_KEY` in `.env` |
| **Ollama** (free, local) | `docker run -d -p 11434:11434 ollama/ollama` |
| Any OpenAI-compatible | Endpoint URL + API key |

Without an AI model, ExSIEM still works fully — correlation rules, BLADE detection, alert stitching, and SOAR all run without AI. AI adds: agentic investigation, AI file analysis, and natural language dashboard generation.

### 5. Use the AI Analyst

Navigate to **AI Analyst** and type a natural language query:
- *"Investigate the SSH brute force from 192.0.2.45"*
- *"Show me all critical alerts from the last 24 hours"*
- *"What accounts were targeted in the ransomware scenario?"*

---

## What Makes ExSIEM Different

- **100% Free** — no license fees, no EPS caps, no feature gates
- **AI-Native** — MITRE ATT&CK threat detection built into the ingestion pipeline
- **Works Day One** — 22 out-of-box correlation rules, 1,200+ log parsers, 60 MITRE technique detectors
- **Any AI Model** — OpenAI, Anthropic, Ollama (local CPU), vLLM, llamafile, or any OpenAI-compatible API
- **Splunk-Style Storage** — hot/warm/cold/frozen tiering with automatic data lifecycle
- **XSIAM-Style Intelligence** — alert stitching, SmartScore risk prioritization, agentic AI investigation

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
                    │  Background Engines:                        │
                    │    ├─ Alert Stitching + SmartScore (60s)    │
                    │    ├─ Artifact Lifecycle (5min/hourly)      │
                    │    ├─ BLADE Anomaly Detection (5min)         │
                    │    ├─ Dark Web Monitor (15min)              │
                    │    ├─ Storage Tiering (hourly)              │
                    │    ├─ Retention Enforcement (hourly)        │
                    │    ├─ SOAR Playbook Execution (on trigger)  │
                    │    └─ AI Resource Manager (adaptive)        │
                    │                                             │
                    │  Storage:                                   │
                    │    ├─ PostgreSQL (hot + warm)                │
                    │    ├─ S3 / GCS / MinIO (cold)               │
                    │    └─ S3 / GCS / local (frozen archive)     │
                    └─────────────────────────────────────────────┘
```

---

## Key Features by Page

| Page | What It Does |
|------|-------------|
| **Dashboard** | Live alert counts, event timeline, threat map |
| **SIEM Alerts** | Alert triage, bulk acknowledge/close/escalate |
| **Offenses** | Grouped incidents with timeline, notes, artifacts |
| **AI Analyst** | Agentic natural language investigation |
| **Log Search (ExQL)** | Splunk-style query language |
| **Threat Intel** | IOC management, STIX/TAXII feeds |
| **BLADE / UEBA** | Behavioral anomaly detection |
| **Network Hierarchy** | Asset and segment management |
| **SOAR** | Playbook automation |
| **Reports** | Compliance and executive reports |
| **Settings** | AI models, notification channels, retention |

---

## Out-of-Box Detection

**22 Correlation Rules**: brute force, password spray, lockout, sudo abuse, admin group add, SQLi, web shells, CVE exploits, encoded PowerShell, reverse shells, log clearing, AV disabled, credential dumping, shadow file access, PsExec, pass-the-hash, ransomware, shadow copy deletion, data exfil, DNS tunneling, port scanning.

**60 MITRE Techniques** across all 14 tactics.

**1,200+ Log Parsers** across 112 parser batches covering every major platform category. All input formats — syslog, JSON, CEF, LEEF — are normalized to a unified JSON schema on ingest.

Parser coverage includes: Firewalls & Network (Palo Alto, Cisco ASA/FTD/IOS, Fortinet, Juniper, SonicWall, pfSense, Sophos, WatchGuard, F5, Barracuda, Netgate, OPNsense), IDS/IPS (Suricata, Zeek, Snort), Cloud (AWS CloudTrail/VPC Flow/GuardDuty/WAF, Azure AD/Sentinel/Defender, GCP Audit/VPC, Cloudflare, Fastly, Akamai), EDR/AV (CrowdStrike Falcon, Microsoft Defender, SentinelOne, Carbon Black, Cylance, Symantec, Trend Micro, ESET, Malwarebytes, Trellix), Identity (Okta, Duo, Azure AD, Ping Identity, OneLogin, JumpCloud, Auth0, Sailpoint, CyberArk, BeyondTrust, Delinea), Email/Web (Proofpoint, Mimecast, Barracuda Email, Microsoft 365, Google Workspace, Zscaler, Netskope, Symantec Web, Blue Coat), SIEM/Logging (Splunk, IBM QRadar, LogRhythm, Elastic, Graylog, Datadog, New Relic, Dynatrace, Grafana), DevOps/Cloud-Native (Docker, Kubernetes, AWS ECS, GitLab, GitHub Actions, Jenkins, Terraform, Vault, Consul), Databases (PostgreSQL, MySQL, MongoDB, Redis, Elasticsearch, Cassandra, Oracle, MSSQL, Snowflake, BigQuery), Application Security (OWASP ZAP, Burp Suite, Veracode, Checkmarx, SonarQube, Snyk, Qualys, Rapid7, Tenable, OpenVAS), Industrial/OT (Claroty, Dragos, Nozomi, Armis, Radiflow, Siemens, Rockwell, Honeywell), Compliance/DLP (Forcepoint, Digital Guardian, Varonis, Spirion, BigID, OneTrust), Fraud/Risk (Featurespace ARIC, NICE Actimize, Jumio, Sumsub, DataDome), and many more.

---

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DATABASE_URL` | **Yes** | — | PostgreSQL connection string |
| `SESSION_SECRET` | **Yes** | — | Min 32 chars, random string |
| `NODE_ENV` | No | `development` | Set to `production` in prod |
| `PORT` | No | `5000` | HTTP port |
| `ANTHROPIC_API_KEY` | No | — | Enables Claude AI features |
| `OPENAI_API_KEY` | No | — | Enables OpenAI AI features |
| `OLLAMA_BASE_URL` | No | `http://localhost:11434` | Local Ollama endpoint |
| `SENDGRID_API_KEY` | No | — | Email alert notifications |
| `MINIO_ENDPOINT` | No | `http://localhost:9000` | Cold storage (S3-compatible) |

See `.env.example` for the full list.

---

## Scaling

| Deployment | EPS | Config |
|-----------|-----|--------|
| Laptop | ~1K | Single process |
| Small team | ~10K | Single server + Ollama |
| Medium MSSP | ~100K | `CLUSTER_WORKERS=8` |
| Large MSSP | ~500K | Multi-worker + NVMe |

---

## Troubleshooting

**"Cannot connect to database"**
- Check `DATABASE_URL` in `.env`
- Ensure PostgreSQL is running: `sudo systemctl status postgresql`
- Run `npm run db:push` to create tables

**"Session secret too short"**
- Generate: `openssl rand -hex 32`
- Set in `.env`: `SESSION_SECRET=<output>`

**AI features not working**
- Add an API key to `.env` (Anthropic or OpenAI) **or** run Ollama locally
- Go to Settings → AI Models → Add Model

**Empty dashboard after install**
- Run the demo seeder: `POST /api/demo/seed` with `{"scenario":"all"}`

**Docker logs**
```bash
docker compose logs -f exsiem
docker compose logs -f db
```

---

## License

Open source. See [LICENSE](LICENSE).

---

## Log Parser Coverage

ExSIEM ships with **1,200+ log parsers** built across 112 parser batches in `server/logParsers.ts`. Every parser normalizes its input — whether syslog RFC 3164/5424, structured JSON, CEF (ArcSight Common Event Format), or LEEF (IBM Log Event Extended Format) — into a unified `NormalizedLog` schema for downstream correlation, AI analysis, and storage.

| Format | Handled By |
|--------|-----------|
| Syslog (RFC 3164 / RFC 5424) | `parseLogLine()` dispatch |
| JSON / NDJSON | `parseJSON()` dispatch |
| CEF (ArcSight) | CEF parser → `NormalizedLog` |
| LEEF (IBM QRadar) | LEEF parser → `NormalizedLog` |

**Parser batch summary (batches 1–112):**

| Batch Range | Platform Categories |
|-------------|-------------------|
| 1–10 | Network/Firewall, IDS/IPS, Cloud (AWS/Azure/GCP) |
| 11–20 | EDR/AV, Identity & Access Management |
| 21–30 | Email Security, Web Proxy, CASB |
| 31–40 | SIEM/Logging platforms, observability |
| 41–50 | DevOps, CI/CD, container platforms |
| 51–60 | Databases, middleware, messaging |
| 61–70 | Application security, DAST/SAST/SCA |
| 71–80 | Vulnerability management, compliance |
| 81–90 | Industrial/OT, IoT, physical security |
| 91–100 | DLP, PAM, fraud detection, API security |
| 101–112 | Risk analytics, identity fraud, behavioral security |

---

## Version

0.8.2 — See [CHANGELOG.md](CHANGELOG.md) for full history.
