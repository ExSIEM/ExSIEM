# ExSIEM — Open Source SIEM Platform

> **[ALPHA — INTERNAL]** Support / developer key for full UI access: `EXSIEM-SUPPORT-ARKUS626`
> Enter this key on the `/license` page after install, or set `EXSIEM_LICENSE_KEY=EXSIEM-SUPPORT-ARKUS626` in `.env`.
> Remove this notice before public release.

**Version 0.8.4** | Free & Open Source | Enterprise-Grade Security | **3,869 Log Parsers · 1,802 Detection Rules · 400+ SOAR Playbooks**

ExSIEM is a fully open-source Security Information and Event Management platform built to rival commercial SIEMs like Splunk, QRadar, and Palo Alto XSIAM. It runs on anything from a single laptop to a multi-worker cluster processing millions of events per second.

---

## Install on Ubuntu

**Ubuntu 22.04 or 24.04 LTS — one command, fully automated:**

```bash
curl -fsSL https://raw.githubusercontent.com/Arkus626/ExSIEM-fixed/main/install.sh | sudo bash
```

Or from a downloaded copy:
```bash
cd ExSIEM-fixed-main
sudo bash install.sh
```

The installer automatically sets up everything: **Node.js 22**, **PostgreSQL 16** (+ optional TimescaleDB), **Nginx** reverse proxy, **PM2** process manager, and a **systemd** service. It takes ~5 minutes on a clean server. When done, open your server's IP in a browser and register your admin account.

The installer is **safe to re-run** — it detects an existing install, preserves the database and all secrets (`SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, `EXSIEM_INSTALL_ID`), and only updates the application code.

---

### Install Modes

ExSIEM supports four deployment modes selectable with `--mode`. The installer will prompt interactively if `--mode` is not provided.

| Mode | What it installs | When to use |
|------|-----------------|-------------|
| `standalone` | Full stack: app + PostgreSQL + Nginx on one server | Default — single-server deployments, home labs, pilots |
| `manager` | App + PostgreSQL + Nginx; accepts connections from ingest nodes | Head node in a multi-server cluster |
| `ingest` | App only (no database, no Nginx); forwards logs to the manager | High-throughput edge nodes / log collectors |
| `database` | PostgreSQL only with ExSIEM tuning; no app process | Dedicated DB server for large deployments |

```bash
# Standalone (default — prompts interactively if --mode omitted)
sudo bash install.sh --mode standalone

# Manager node
sudo bash install.sh --mode manager

# Ingest node (must have manager running first)
sudo bash install.sh --mode ingest \
  --manager-ip 10.0.0.1 \
  --cluster-key YOUR_CLUSTER_KEY \
  --node-name ingest-dc1

# Dedicated database server
sudo bash install.sh --mode database

# Air-gapped / no-internet (disables all outbound phone-home)
sudo bash install.sh --offline
```

---

### All Install Flags

```
sudo bash install.sh [OPTIONS]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--mode <mode>` | `standalone` | Deployment mode: `standalone`, `manager`, `ingest`, `database` |
| `--offline` | `false` | Disable phone-home / registration ping (air-gapped installs) |
| `--dir <path>` | `/opt/exsiem` | Installation directory |
| `--port <n>` | `5000` | App port (Nginx proxies to this) |
| `--service-user <u>` | `exsiem` | System service account name |
| `--db-name <name>` | `exsiem_db` | PostgreSQL database name |
| `--db-user <user>` | `exsiem_user` | PostgreSQL user name |
| `--db-host <host>` | `localhost` | Remote database host (for `ingest` connecting to `database` node) |
| `--manager-ip <ip>` | — | Manager node IP address (required for `ingest` mode) |
| `--manager-port <port>` | `5000` | Manager node port (for `ingest` mode) |
| `--node-name <name>` | `ingest-<hostname>` | Ingest node name shown in cluster view |
| `--cluster-key <key>` | — | Shared cluster secret from manager's `.env` (required for `ingest` mode) |

**Examples:**

```bash
# Custom directory and port
sudo bash install.sh --dir /srv/exsiem --port 8080

# Ingest node with all flags specified (fully non-interactive)
sudo bash install.sh --mode ingest \
  --manager-ip 10.0.1.50 \
  --manager-port 5000 \
  --cluster-key abc123secret \
  --node-name ingest-eu-west-1 \
  --dir /opt/exsiem

# Dedicated DB node for a large deployment
sudo bash install.sh --mode database \
  --db-name exsiem_prod \
  --db-user exsiem_svc
```

---

### What the Installer Does

1. Checks Ubuntu version (22.04 or 24.04 required) and root access
2. Installs system packages: `curl`, `git`, `jq`, `ufw`, `certbot`, `nginx`
3. Installs **Node.js 22** via NodeSource APT, falls back to Snap, then binary download for air-gapped
4. Installs **PM2** globally for process management
5. Installs **PostgreSQL 16** and attempts **TimescaleDB** (non-fatal if unavailable)
6. Creates PostgreSQL user and database; applies performance tuning to `postgresql.conf`
7. Creates a dedicated `exsiem` system user and sets up `/opt/exsiem`
8. Copies app files, runs `npm install --production`, runs `npm run db:push`
9. Writes `.env` with generated secrets (`SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, `EXSIEM_INSTALL_ID`)
10. Configures **Nginx** reverse proxy on port 80
11. Configures **UFW** firewall (opens ports 22, 80, 443, 5514)
12. Creates and enables a **systemd** service (`exsiem.service`)
13. Sets kernel parameters (`sysctl`) for high-throughput log ingestion
14. Seeds out-of-box detection rules and SOAR playbooks

**On reinstall:** Steps 8–14 update the app; steps 3–7 are skipped if already done. Database and secrets are preserved.

**Install log:** `/var/log/exsiem-installer/install.log`

---

### Updating ExSIEM

Run the installer again — it detects the existing installation, preserves all data and secrets, and updates only the app:

```bash
sudo bash install.sh
```

Or update from the UI: **Settings → System → Check for Updates**.

For a cluster, update the manager first, then each ingest node:

```bash
# On manager
sudo bash install.sh --mode manager

# On each ingest node
sudo bash install.sh --mode ingest --manager-ip 10.0.0.1 --cluster-key YOUR_KEY
```

---

### Uninstalling ExSIEM

```bash
sudo bash uninstall.sh
```

The uninstaller auto-detects your installation settings from the existing `.env` file. It will prompt for confirmation before removing anything.

**What gets removed:**
- ExSIEM application files and directory (`/opt/exsiem`)
- systemd service and PM2 process
- Nginx site configuration
- PostgreSQL database and user (unless `--keep-data`)
- UFW firewall rules added by the installer
- `sysctl.conf` kernel tuning entries
- `/etc/security/limits.conf` entries
- `/var/log/exsiem*` log directories
- SysV init scripts (for old-version compatibility)

**Uninstall flags:**

```
sudo bash uninstall.sh [OPTIONS]
```

| Flag | Description |
|------|-------------|
| `--keep-data` / `-d` | Keep the PostgreSQL database and all data — only removes app files and services |
| `--force` / `-f` | Skip interactive confirmation prompts |
| `--remove-deps` | Also remove Node.js, PM2, PostgreSQL, and Nginx packages from the system |
| `--remove-backups` | Also delete any ExSIEM backups found on disk |
| `--dir <path>` | Override install directory if it differs from `/opt/exsiem` |

```bash
# Interactive uninstall (recommended — prompts before each step)
sudo bash uninstall.sh

# Remove everything including the database (no prompts)
sudo bash uninstall.sh --force

# Keep the database, remove everything else
sudo bash uninstall.sh --force --keep-data

# Remove app files and all system packages (Node.js, PostgreSQL, Nginx)
sudo bash uninstall.sh --force --remove-deps

# Non-standard install location
sudo bash uninstall.sh --dir /srv/exsiem --force
```

The uninstaller creates a final database backup before removing data (unless `--force` is used without confirmation). It is compatible with both current and older ExSIEM versions.

---

## AI Harness — Hardware-Aware Adaptive Model Routing

ExSIEM v0.8.3 ships a full AI control plane that detects your hardware at startup, selects the smallest capable model for each security task, escalates automatically when confidence is too low, and learns from analyst corrections over time.

### Hardware Tier Classification

The harness reads CPU, RAM, GPU vendor, VRAM (via `nvidia-smi`/`rocm-smi`), and multi-GPU topology to assign one of six tiers:

| Tier | Condition | Typical Hardware |
|---|---|---|
| `cpu_small` | No GPU detected | Cloud VMs, containers, laptops |
| `gpu_small` | GPU with 6–12 GB VRAM | RTX 3060/3070, GTX 1080 Ti |
| `gpu_medium` | GPU with 13–24 GB VRAM | RTX 4080/4090, Intel Arc A770 |
| `gpu_large` | GPU with 25–55 GB VRAM | A100 40 GB, L40 48 GB |
| `enterprise_large` | GPU >55 GB VRAM or multi-GPU | H100 80 GB, dual A100, NVLink |
| `remote_managed` | Cloud API only (no local model) | Always reachable regardless of local tier |

### Small-First Routing

Every AI task (log parsing, severity scoring, MITRE mapping, attack-chain reasoning, executive summary, …) has a routing policy with a minimum tier, preferred tier, confidence threshold, and escalation rules. The router:

1. Selects the **smallest compatible model** on the current hardware
2. Validates output (JSON schema + confidence score extraction)
3. If confidence < threshold or output is invalid → retries once with a stricter schema prompt
4. If still insufficient → escalates to the next tier model
5. Writes a full audit row to `ai_inference_events` (escalation chain, latency, confidence)

### Dashboard

Navigate to `/ai-harness` in the UI to see:
- Detected hardware profile and tier badge
- Per-task routing policy table (strategy, min/max tier, confidence threshold)
- 24h performance metrics (total inferences, escalation rate, avg confidence/latency)
- Analyst feedback stats and pending improvement recommendations

### Mock Hardware (Testing & CI)

Override detected hardware without touching nvidia-smi:

```bash
# Simulate an enterprise H100 80 GB server
EXSIEM_HARDWARE_TIER_OVERRIDE=enterprise_large npm run dev

# Simulate a specific GPU by VRAM
EXSIEM_MOCK_GPU_VRAM_GB=40 npm run dev          # → gpu_large (A100 40 GB)
EXSIEM_MOCK_GPU_VRAM_GB=16 npm run dev          # → gpu_medium (RTX 4080)

# Simulate multi-GPU (always → enterprise_large)
EXSIEM_MOCK_GPU_COUNT=2 EXSIEM_MOCK_GPU_VRAM_GB=40 npm run dev

# Run hardware simulation test suite (94 assertions, no DB needed)
npx tsx tests/harness-hardware.test.ts
```

### Analyst Feedback Loop

After any AI-assisted analysis, analysts can rate results (correct / partial / incorrect) via `POST /api/ai/harness/feedback`. The system accumulates feedback and automatically generates improvement recommendations:

| Pattern | Recommendation | Threshold |
|---|---|---|
| >30% incorrect for a model+task | Use stronger model | 10 events |
| >50% false positives for a task | Add context (known-benign patterns) | 10 events |
| Small model achieves ≥95% correct | Use weaker model (save compute) | 20 events |
| Repeated invalid JSON from a model | Revise prompt for that task | 5 health events |

View and approve/reject recommendations at `/ai-harness` or via `GET /api/ai/harness/recommendations`.

---

## Development Setup

```bash
git clone https://github.com/Arkus626/ExSIEM-fixed.git
cd ExSIEM-fixed
cp .env.example .env   # fill in DATABASE_URL + SESSION_SECRET
npm install
npm run db:push        # creates all tables
npm run dev            # hot-reload dev server on http://localhost:5000
```

---

## First Steps After Install

### 1. Register your admin account

On first visit to `http://localhost:5000` you'll be taken to the registration page. Create your account — it becomes the system admin.

After registering, visit **Support** (`/support`) to see your installation ID, support tier, and optionally register the installation with your company name for priority support contact.

### 2. Load demo data (recommended for pilots)

After logging in, seed realistic demo security events:

```bash
curl -X POST http://localhost:5000/api/demo/seed \
  -H "Content-Type: application/json" \
  -b "<your-session-cookie>" \
  -d '{"scenario": "all"}'
```

Or from the browser console after logging in:
```js
fetch('/api/demo/seed', {
  method: 'POST',
  credentials: 'include',
  headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({scenario: 'all'})
})
```

Scenarios: `ssh_brute_force` | `ransomware` | `insider_threat` | `data_exfil` | `all`

### 3. Connect a log source

**Syslog (UDP, any device):**
```bash
echo '<134>Mar 28 10:15:22 server sshd[1234]: Failed password for root from 192.0.2.45 port 22' \
  | nc -u localhost 5514
```

**REST API — single log (session auth):**
```bash
curl -X POST http://localhost:5000/api/logs/ingest \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_API_KEY" \
  -d '{"message": "Failed password for root from 192.0.2.45", "source": "sshd", "level": "error", "category": "authentication"}'
```

**REST API — batch ingest (API key):**
```bash
curl -X POST http://localhost:5000/api/logs/ingest/batch \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_API_KEY" \
  -d '{
    "logs": [
      {"message": "Blocked SYN flood from 185.220.101.42", "source": "pf-firewall", "level": "error", "category": "firewall"},
      {"message": "Failed password for root from 203.0.113.5", "source": "sshd", "level": "error", "category": "authentication"}
    ]
  }'
```

Create an API key in **Settings → API Keys**.

**CEF (ArcSight format):**
```bash
echo 'CEF:0|Palo Alto Networks|PAN-OS|10.1|threat|Threat Detected|7|src=10.1.2.3 dst=203.0.113.45 act=block' \
  | nc -u localhost 5514
```

**LEEF (IBM QRadar format):**
```bash
echo 'LEEF:2.0|Cisco|ASA|9.14|106023|src=10.1.2.3	dst=203.0.113.45	proto=TCP	spt=45231	dpt=443' \
  | nc -u localhost 5514
```

**File upload:** Web UI → Log Sources → Upload File (CSV, JSON, NDJSON, CEF, LEEF, plain text).

### 4. Configure an AI model (optional but recommended)

Go to **Settings → AI Models** and add one of:

| Provider | What you need |
|----------|---------------|
| **Anthropic Claude** | `ANTHROPIC_API_KEY` in `.env` |
| **OpenAI** | `OPENAI_API_KEY` in `.env` |
| **Ollama** (free, local) | `docker run -d -p 11434:11434 ollama/ollama` |
| Any OpenAI-compatible | Endpoint URL + API key |

Without an AI model, ExSIEM works fully — correlation rules, BLADE detection, alert stitching, and SOAR all run without AI. AI adds agentic investigation, file analysis, and natural language dashboard generation.

### 5. Use the AI Analyst

Navigate to **AI Analyst** and type a natural language query:
- *"Investigate the SSH brute force from 192.0.2.45"*
- *"Show me all critical alerts from the last 24 hours"*
- *"What accounts were targeted in the ransomware scenario?"*

---

## What Makes ExSIEM Different

- **100% Free** — no license fees, no EPS caps, no feature gates
- **AI-Native** — MITRE ATT&CK threat detection built into the ingestion pipeline
- **Works Day One** — 1,802 out-of-box correlation rules, 3,869 log parsers, 60 MITRE technique detectors
- **Any AI Model** — OpenAI, Anthropic, Ollama (local CPU), vLLM, llamafile, or any OpenAI-compatible API
- **Universal Log Ingestion** — syslog (RFC 3164/5424), JSON/NDJSON, CEF, LEEF, file upload, REST API — all normalized to the same schema
- **Splunk-Style Storage** — hot/warm/cold/frozen tiering with automatic data lifecycle
- **XSIAM-Style Intelligence** — alert stitching, SmartScore risk prioritization, agentic AI investigation
- **SOAR Built-In** — 16 action types, 400+ playbooks, variable interpolation, real async execution engine with per-step retry and on-failure branching

---

## Architecture

```
                    ┌─────────────────────────────────────────────┐
  Syslog UDP/TCP    │              ExSIEM Server                  │
  ──────────────────►  Log Parser (3,869 parsers, all formats)    │
                    │       │                                     │
  HTTP API Ingest   │       ▼  NormalizedLog schema               │
  ──────────────────►  Real-Time Pipeline                         │
                    │    ├─ Correlation Engine (1,802 rules)      │
  CEF / LEEF        │    ├─ AI Sampler → AI Models                │
  ──────────────────►    ├─ MITRE Pattern Matcher (60 techniques) │
                    │    ├─ Alert → SOAR Auto-Trigger             │
  File Upload       │    ├─ Alert → Notification Dispatch         │
  ──────────────────►    └─ WebSocket → Real-Time UI              │
                    │                                             │
                    │  Background Engines:                        │
                    │    ├─ Alert Stitching + SmartScore (60s)    │
                    │    ├─ UEBA / BLADE Anomaly Detection (5min) │
                    │    ├─ Causality + Attack Chain Analyzer      │
                    │    ├─ Artifact Lifecycle (5min / hourly)     │
                    │    ├─ Dark Web Monitor (15min)              │
                    │    ├─ Threat Intel Hub (feed polling)        │
                    │    ├─ Community Sync Cycle                   │
                    │    ├─ Storage Tiering (hourly)              │
                    │    ├─ Retention Enforcement (hourly)        │
                    │    ├─ SOAR Playbook Execution (on trigger)  │
                    │    ├─ AI Resource Manager (adaptive)        │
                    │    ├─ Source Health Monitor (continuous)     │
                    │    ├─ Asset Discovery + Fleet Monitor        │
                    │    ├─ Supply Chain + Zero Trust Scheduler    │
                    │    ├─ Saved Search + Custom Parser Refresh   │
                    │    └─ DB Partition Scheduler                 │
                    │                                             │
                    │  Storage:                                   │
                    │    ├─ PostgreSQL (hot + warm)               │
                    │    ├─ S3 / GCS / MinIO (cold)               │
                    │    └─ S3 / GCS / local (frozen archive)     │
                    └─────────────────────────────────────────────┘
```

---

## Key Features by Page

| Page | What It Does |
|------|-------------|
| **Dashboard** | Live alert counts, event timeline, threat heatmap, EPS gauge |
| **SIEM Alerts** | Alert triage, SLA tracking, bulk acknowledge/close/escalate |
| **Offenses** | Grouped incidents with SmartScore risk ranking, timeline, notes, AI summary |
| **AI Analyst** | Agentic natural language investigation — ask questions, get structured findings |
| **Log Search (ExQL)** | ExQL query language (similar to Splunk SPL / QRadar AQL), saved searches |
| **Threat Intel** | IOC management, STIX/TAXII feeds, MISP integration |
| **BLADE / UEBA** | 22 behavioral anomaly detectors: Z-score baselines, impossible travel, lateral hopping, data staging, off-hours privileged access, mass file access |
| **Threat Hunting** | Hypothesis-driven hunt management, query tracking, AI-assisted analysis, escalation |
| **MITRE ATT&CK** | Live coverage heatmap across all 14 tactics, gap analysis, recommended rules |
| **Cases** | Full incident management: evidence upload, activity timeline, offense linking |
| **Network Hierarchy** | Asset and network segment management, attack path visualization |
| **NetFlow** | Layer-3 flow analysis, top talkers, traffic timeline (NetFlow v5/v9/IPFIX) |
| **Deception** | Honeypot deployment, honey token management, attacker intelligence |
| **Entity Profiling** | Behavioral profiles for hosts, users, and IPs; sighting history |
| **SOAR** | Playbook automation, 16 action types, 400+ templates, import/export, real async execution engine |
| **Community Threat Network** | Anonymized threat sharing, community IOC feed, trending threats |
| **Compliance** | SOC 2, PCI-DSS, HIPAA, ISO 27001 framework tracking and report generation |
| **Executive & Risk** | Risk score summary, breach impact assessments, board-ready reports |
| **Zero Trust** | Posture assessment, gap identification, remediation roadmap |
| **Supply Chain** | Software dependency risk scanning, allowlist management |
| **SOC Gamification** | Analyst performance scoring, achievements, leaderboard |
| **Federated Search** | Cross-instance search across multiple ExSIEM deployments |
| **Fleet** | Multi-node health monitoring, EPS trends, storage status |
| **Reports** | Scheduled and on-demand reporting (PDF, CSV, JSON) |
| **Settings** | AI models, notification channels, API keys, retention policies, branding |
| **Support** | Installation ID, registration status, support tier |

---

## Out-of-Box Detection

**1,802 Correlation Rules** covering MITRE ATT&CK tactics including: brute force (threshold + spray), account lockout, sudo/su abuse, admin group changes, SQLi, web shells, CVE exploits, encoded PowerShell, reverse shells, log clearing, AV disabled, credential dumping, shadow file access, PsExec, pass-the-hash, ransomware indicators, shadow copy deletion, data exfiltration, DNS tunneling, port scans, Kerberos attacks, DCOM lateral movement, SMB admin share abuse, LSASS dump, scheduled task persistence, registry run key persistence, new service installation, AMSI/ETW bypass, UAC bypass, Cobalt Strike beacon, C2 beaconing, VPN brute force, phishing, Active Directory enumeration, cloud storage exposure, cloud IAM privilege escalation, container escape, and more.

**60 MITRE Techniques** across all 14 tactics.

**3,869 Log Parsers** covering every major vendor and format — see [Log Parser Coverage](#log-parser-coverage) below.

**400+ SOAR Playbooks** including incident response templates for ransomware, brute force, data exfiltration, insider threat, cloud compromise, and more.

---

## Log Parser Coverage

ExSIEM ships with **3,869 log parsers** in `server/logParsers.ts`. Every parser normalizes its input into a unified `NormalizedLog` schema for downstream correlation, AI analysis, and storage.

### Supported Input Formats

| Format | Description |
|--------|-------------|
| **Syslog RFC 3164** | Traditional BSD syslog |
| **Syslog RFC 5424** | Structured syslog with MSGID |
| **JSON / NDJSON** | Native JSON events from APIs, agents, cloud services |
| **CEF** | ArcSight Common Event Format |
| **LEEF** | IBM QRadar Log Event Extended Format |
| **Key-Value (KV)** | Space-separated `key=value` pairs (Palo Alto, Fortinet, etc.) |
| **CSV / TSV** | Delimited log exports via file upload |

Normalized output schema:
```json
{
  "timestamp": "2026-05-07T10:23:44.000Z",
  "source": "palo-alto-firewall",
  "level": "error",
  "category": "firewall",
  "message": "Traffic blocked: src=10.1.2.3 dst=203.0.113.45 port=443 action=deny",
  "sourceIp": "10.1.2.3",
  "destinationIp": "203.0.113.45",
  "user": null,
  "hostname": "fw-edge-01",
  "rawLine": "<original log line preserved>",
  "parserUsed": "parsePaloAltoSyslog"
}
```

### Platform Coverage

**Firewalls & Network Security**
Palo Alto Networks (PAN-OS), Cisco ASA/FTD/IOS/Meraki, Fortinet FortiGate, Juniper SRX, SonicWall, pfSense/OPNsense, Sophos XG/UTM, WatchGuard, F5 BIG-IP, Barracuda CloudGen, Check Point, VMware NSX

**IDS / IPS / NDR**
Suricata, Snort, Zeek (Bro), Darktrace, ExtraHop Reveal(x), Vectra AI, Corelight, Stamus Networks

**Cloud Platforms**
AWS (CloudTrail, VPC Flow Logs, GuardDuty, WAF, Security Hub, Config, Inspector), Azure (AD/Entra ID, Sentinel, Defender, Activity Log, NSG Flow), GCP (Audit Logs, VPC Flow, Security Command Center, Cloud Armor), Cloudflare, Akamai, Oracle Cloud

**EDR / AV / XDR**
CrowdStrike Falcon, Microsoft Defender (Endpoint/Identity/Office), SentinelOne, Carbon Black, Cylance, Symantec Endpoint, Trend Micro XDR, Trellix (FireEye/McAfee), Cortex XDR, Tanium, Cybereason, Bitdefender

**Identity & Access Management**
Okta, Duo Security, Azure AD/Entra ID, Ping Identity, OneLogin, JumpCloud, Auth0, SailPoint, CyberArk, BeyondTrust, Delinea, RSA SecurID

**Email & Web Security**
Proofpoint, Mimecast, Barracuda Email, Microsoft 365/Defender for Office, Google Workspace, Zscaler, Netskope, Cisco Email Security, Abnormal Security

**SIEM / Logging / Observability**
Splunk, IBM QRadar, LogRhythm, Elastic SIEM, Graylog, Datadog, New Relic, Dynatrace, Grafana/Loki, Sumo Logic, Microsoft Sentinel, Exabeam

**Databases**
PostgreSQL, MySQL, MongoDB, Redis, Elasticsearch, Oracle DB, Microsoft SQL Server, Snowflake, ClickHouse, CockroachDB

**Vulnerability Management**
Tenable (Nessus/Tenable.io), Qualys VMDR, Rapid7 InsightVM, OpenVAS/Greenbone, Microsoft Defender Vulnerability Management, Wiz, Orca, Prisma Cloud

**Industrial / OT / ICS**
Claroty, Dragos, Nozomi Networks, Armis, Siemens SINEMA, Honeywell Forge, CyberX (Microsoft Defender for IoT), Medigate

**PAM / Privileged Access**
CyberArk, BeyondTrust, Delinea (Thycotic), Centrify, Wallix, HashiCorp Vault, Senhasegura

**DevOps / CI/CD / Cloud-Native**
Docker, Kubernetes (API server/audit), AWS ECS, GitLab, GitHub Actions, Jenkins, Terraform Cloud, HashiCorp Vault/Consul, ArgoCD, Ansible Tower

---

## SOAR Actions

| Action | Description |
|--------|-------------|
| `block_ip` | Add IP to firewall blocklist |
| `isolate_host` | Request host network isolation |
| `disable_user` | Disable user account |
| `rate_limit` | Record rate-limit action for an IP |
| `add_to_watchlist` | Add IOC to monitoring watchlist |
| `collect_evidence` | Gather log evidence for a host/IP |
| `tag_entity` | Tag an alert or offense |
| `set_variable` | Set a named context variable |
| `run_script` | Execute a pre-approved named script |
| `api_call` | HTTP request to an external service |
| `query_logs` | Search security logs for context |
| `enrichment` | Look up IOC in threat intel feeds |
| `send_notification` | Send via Slack/Discord/Teams/webhook |
| `create_ticket` | Create an offense or ticket |
| `condition` | Evaluate condition and branch execution |
| `wait` | Pause execution for a specified duration |

Variable interpolation: use `{{triggerData.sourceIp}}`, `{{step_1_output.userId}}` in any config field.

---

## Notification Channels

ExSIEM can send alerts to:

| Channel | Config |
|---------|--------|
| **Email** | SendGrid API key + recipient address |
| **Slack** | Incoming webhook URL |
| **Microsoft Teams** | Incoming webhook URL |
| **Discord** | Incoming webhook URL |
| **Telegram** | Bot token + chat ID |
| **PagerDuty** | Integration key |
| **OpsGenie** | API key |
| **ServiceNow** | Instance URL + credentials |
| **Jira** | Instance URL + API token |
| **Custom Webhook** | Any HTTPS endpoint |

Configure in **Settings → Notification Channels**. All outbound webhooks enforce SSRF protection — private/loopback addresses are blocked.

---

## API Reference

ExSIEM exposes a comprehensive REST API covering every function available in the UI. All responses are JSON. The API is rate-limited and fully audited.

### Authentication

Every endpoint (except health probes and the initial register/login calls) requires one of:

| Method | How to use |
|--------|-----------|
| **Session cookie** | POST to `/api/auth/login`, then send the returned `connect.sid` cookie on all subsequent requests |
| **API key** | Add `X-API-Key: YOUR_KEY` header. Create keys in **Settings → API Keys**. |

```bash
# Example: session-based auth
TOKEN=$(curl -s -c cookies.txt -X POST https://exsiem.example.com/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"yourpassword"}' | jq -r '.token')

# Example: API key auth (stateless, ideal for automation)
curl -H "X-API-Key: exs_xxxxxxxxxxxxxxxx" https://exsiem.example.com/api/offenses
```

---

### Quick Reference — Most Used Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/auth/login` | Login — returns session cookie |
| `GET` | `/api/auth/user` | Get current authenticated user |
| `GET` | `/api/security-logs` | Search & filter log events |
| `POST` | `/api/siem/logs/ingest` | Ingest a single log event |
| `POST` | `/api/siem/logs/ingest/batch` | Ingest batch of logs (`{"logs":[...]}`) |
| `GET` | `/api/offenses` | List security offenses |
| `GET` | `/api/siem/alerts` | List correlated alerts |
| `POST` | `/api/exql/execute` | Run an ExQL query |
| `POST` | `/api/soar/playbooks/:id/execute` | Execute a SOAR playbook |
| `GET` | `/api/siem/system-health` | System health + resource usage |
| `GET` | `/api/health` | Liveness probe (no auth) |

---

### Authentication & Users

#### Auth (`/api/auth/...`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/auth/setup-status` | Public | Check if admin account has been created yet |
| `POST` | `/api/auth/register` | Public | Create the first admin account |
| `POST` | `/api/auth/login` | Public | Login with `{"email","password"}` |
| `POST` | `/api/auth/mfa-login-verify` | Public | Complete MFA/TOTP second-factor `{"tempToken","totp"}` |
| `GET` | `/api/auth/user` | Session | Get current user profile |
| `GET` | `/api/auth/me` | Session | Alias for `/api/auth/user` |
| `POST` | `/api/auth/change-password` | Session | Change own password `{"currentPassword","newPassword"}` |
| `POST` | `/api/auth/logout` | Session | Invalidate session |

**Login example:**
```bash
curl -X POST /api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@corp.com","password":"S3cret!"}'
# Returns: {"user":{...},"message":"Login successful"}
```

#### Role-Based Access Control (RBAC)

ExSIEM enforces a four-tier role hierarchy on both the backend (Express middleware) and frontend (React `RoleGuard` component):

| Role | Access level |
|---|---|
| `analyst` | Read, investigate, triage. Can upload evidence/screenshots to cases. |
| `content_developer` | Analyst + create/edit detection rules, playbooks, IOCs, reports. |
| `admin` | Content developer + system config, users, billing, storage, audit logs. |
| `superadmin` | Admin + cross-tenant operations and platform management. |

**Backend enforcement** — `server/rbac.ts`:
- `requireAdmin` — admin and superadmin only
- `requireContentDev` — content_developer, admin, superadmin

**Frontend enforcement** — `RoleGuard` component:
```tsx
<RoleGuard minimum="admin">           {/* full-page access denied for non-admins */}
<AdminOnly>                           {/* renders null when access denied */}
<ContentDevOnly>                      {/* hides UI elements below content_developer */}
```

**Sidebar navigation** is automatically filtered by role — analysts see only operational pages; the `PLATFORM` section (users, tenants, billing, audit) is hidden from analysts and content developers.

#### Users (`/api/users/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/users` | List all users in tenant |
| `POST` | `/api/users` | Create user `{"email","firstName","lastName","role":"analyst\|content_developer\|admin\|superadmin"}` |
| `PATCH` | `/api/users/:id` | Update user profile or role |
| `POST` | `/api/users/:id/reset-password` | Admin reset of user password `{"newPassword"}` |
| `DELETE` | `/api/users/:id` | Delete user |

#### Tenants (`/api/tenants/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/tenants` | List tenants |
| `POST` | `/api/tenants` | Create tenant `{"name","contactEmail","alertThreshold"}` |
| `PATCH` | `/api/tenants/:id` | Update tenant settings |
| `GET` | `/api/tenants/:id` | Get tenant details |
| `GET` | `/api/tenants/health` | Tenant health and ingestion metrics |

---

### Log Ingestion

#### Ingest API (`/api/siem/logs/...`, `/api/logs/...`)

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/siem/logs/ingest` | Ingest a single structured log event |
| `POST` | `/api/siem/logs/ingest/batch` | Ingest batch `{"logs":[...]}` (up to 10 MB) |
| `POST` | `/api/fluentbit/logs/:agentId` | Receive FluentBit JSON log stream |
| `POST` | `/api/bindplane/logs/:agentId` | Receive BindPlane log file upload |
| `POST` | `/api/agents/logs` | Generic agent log push |
| `GET` | `/api/siem/logs` | List logs (params: `level`, `source`, `startDate`, `endDate`, `limit`, `offset`) |
| `GET` | `/api/security-logs` | Search security logs with filtering |
| `GET` | `/api/logs/management` | Log source management overview |
| `GET` | `/api/logs/analytics` | Volume, category, and source analytics |
| `GET` | `/api/logs/statistics` | Ingestion rate and health statistics |
| `GET` | `/api/logs/health` | Log pipeline health status |
| `GET` | `/api/logs/disk-usage` | Current log disk usage |
| `GET` | `/api/logs/export` | Export logs as CSV or JSON (params: `format`, `startDate`, `endDate`) |
| `POST` | `/api/logs/archive` | Archive logs older than cutoff to cold storage |
| `POST` | `/api/logs/cleanup` | Emergency cleanup — delete oldest logs to free space |
| `POST` | `/api/logs/verify-integrity` | Verify log integrity hashes |
| `POST` | `/api/logs/ai-search` | Natural language log search `{"query":"failed logins last hour"}` |

**Single log ingest example:**
```bash
curl -X POST /api/siem/logs/ingest \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{
    "source": "firewall-01",
    "message": "Blocked connection from 1.2.3.4 to port 22",
    "level": "warning",
    "category": "network",
    "timestamp": "2026-05-11T12:00:00Z",
    "sourceIp": "1.2.3.4",
    "destPort": 22
  }'
```

**Batch ingest example:**
```bash
curl -X POST /api/siem/logs/ingest/batch \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"logs":[
    {"source":"web-01","message":"GET /admin HTTP/1.1 401","level":"warning"},
    {"source":"web-01","message":"GET /admin HTTP/1.1 401","level":"warning"},
    {"source":"web-01","message":"GET /admin HTTP/1.1 401","level":"warning"}
  ]}'
```

#### ExQL — ExSIEM Query Language v2.0 (`/api/exql/...`)

ExQL is ExSIEM's security-optimized query language — similar to Splunk SPL, IBM QRadar AQL, or Microsoft Sentinel KQL. It compiles to SQL with full tenant isolation and a whitelist-only field policy to prevent injection.

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/exql/execute` | Execute an ExQL query |
| `GET`  | `/api/exql/syntax`  | Get ExQL syntax reference, examples, and pipe docs |
| `POST` | `/api/logs/exql`    | Run ExQL in log context (alias) |

##### Sources (queryable tables)

| Source keyword | Table | Notes |
|---|---|---|
| *(default)* | `security_logs` | All ingested log events |
| `alerts` | `alerts` | SIEM alert records |
| `offenses` | `offenses` | Offense / case records |
| `blade:anomalies` | `ueba_anomalies` | UEBA behavioral anomalies |
| `blade:profiles` | `ueba_user_profiles` | UEBA user risk profiles |
| `iocs` | `ioc_entries` | IOC / threat intelligence |
| `assets` / `network` | `network_assets` | Asset inventory |
| `rules` / `correlations` | `correlation_rules` | Detection rules |
| `users` | `users` | User accounts (credentials never returned) |
| `playbooks` | `soar_playbooks` | SOAR automation playbooks |
| `agents` | `agents` | Log collection agents |

##### Pipes

| Pipe | Syntax | Description |
|---|---|---|
| `where` | `where field op value` | Filter — ops: `=` `!=` `>` `<` `>=` `<=` `contains` `not_contains` `regex` `in` |
| `top` | `top N field` | Most frequent N values for a field |
| `rare` | `rare N field` | Least frequent N values (opposite of top) |
| `count` | `count by field` | Count grouped by field |
| `stats` | `stats fn(field) by group` | Aggregate: `count` `avg` `sum` `min` `max` `distinct` `dc` |
| `sort` | `sort field [asc\|desc]` | Order results |
| `head` / `tail` / `limit` | `head N` | First / last N results |
| `sample` | `sample N` | Random sample of N rows |
| `timeline` | `timeline` | Sort chronologically (timestamp desc) |
| `timechart` | `timechart span=1h count [by field]` | Time-bucketed histogram |
| `dedup` | `dedup field` | Remove duplicate rows by field |
| `table` | `table f1,f2,f3` | Select only specified fields |
| `fields` | `fields f1,f2` or `fields - f1 f2` | Include or exclude specific fields |
| `eval` | `eval newField=expr` | Compute or copy a field value |
| `rename` | `rename old as new` | Rename output column |
| `fillnull` | `fillnull value=X` | Replace null/undefined with X |
| `extract` | `extract "regex" from field as name` | Regex capture group → new field |
| `search` | `search "keyword"` | Global keyword search on message |
| `enrich` | `enrich` | Enrich IPs/users via BLADE + IOC DB |
| `format` | `format json\|csv\|table` | Output format hint |

##### Shortcuts

```
ip:X.X.X.X        — match sourceIp OR destinationIp (any direction)
net:10.0.0.0/24   — CIDR filter on source or destination IP
user:name         — filter by user/username
hostname:name     — filter by hostname (partial)
port:N            — filter by destination port
proto:tcp         — filter by protocol
hash:MD5orSHA256  — search file hash in log messages
cve:CVE-2024-XXX  — search CVE identifier in messages
severity:critical — filter by severity level
category:malware  — filter by event category
action:block      — filter by firewall/policy action
app:nginx         — filter by application in source field
mitre:T1059       — filter by MITRE ATT&CK technique
A OR B            — OR keyword search in messages
A AND B           — AND keyword search (both required)
last Nh/Nd/Nw/Nm  — relative time range
today / yesterday — named day range
this week / this month — named period range
after/before YYYY-MM-DD — absolute date boundary
between DATE and DATE   — absolute date range
```

##### ExQL examples

```bash
# Threat Hunting
source=firewall action=block last 1h | count by sourceIp | head 20
cve:CVE-2024 last 7d | count by sourceIp | head 10
port:22 last 24h | where level = error | count by sourceIp | head 10
net:10.0.0.0/8 | where level = critical last 4h | timeline
hash:e99a18c428cb38d5f260853678922e03 last 30d | timeline

# Incident Response
offenses status=open | sort riskScore desc | head 20
ip:192.168.1.100 last 4h | sort timestamp desc | table timestamp,source,level,message
mitre:T1059 last 7d | count by user

# User Behavior
blade:profiles | where riskLevel = critical | sort riskScore desc | head 10
users | where mfaEnabled = false | table email,role,lastLoginAt
users | where status = locked | table email,loginAttempts

# Network & Assets
assets | where criticality = high | sort lastSeen desc
assets | where status = inactive | sort lastSeen asc | head 20

# Detection Engineering
rules | where isEnabled = true | sort triggerCount desc | head 20
rules | where triggerCount = 0 | table name,ruleType,outputSeverity
playbooks | where failureCount >= 5 | table name,executionCount,successCount,failureCount

# Advanced pipes
source=auth last 24h | where level = error | extract "user=(\w+)" from message as username | count by username
last 7d | timechart span=1h count
source=firewall last 1h | stats avg(threatScore) by source | sort avg_threatScore desc
ssh OR rdp last 24h | dedup sourceIp | sample 20 | table sourceIp,user,timestamp
level=error | where message regex "CVE-\d{4}-\d+" | timeline
```

**API request:**
```bash
curl -X POST /api/exql/execute \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"query": "source=firewall action=block last 1h | count by sourceIp | head 20"}'
```

---

### Alerts & Offenses

#### Alerts (`/api/siem/alerts/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/siem/alerts` | List alerts (params: `status`, `severity`, `assignee`, `page`, `limit`) |
| `GET` | `/api/siem/alerts/stats/summary` | Alert count breakdown by severity and status |
| `GET` | `/api/siem/alerts/sla/metrics` | SLA compliance metrics |
| `GET` | `/api/siem/alerts/sla/breaches` | Alerts that have breached SLA thresholds |
| `GET` | `/api/siem/alerts/:id` | Get alert details |
| `PATCH` | `/api/siem/alerts/:id` | Update alert (status, assignee, notes) |
| `POST` | `/api/siem/alerts/:id/acknowledge` | Acknowledge alert |
| `POST` | `/api/siem/alerts/:id/resolve` | Resolve alert `{"resolution":"notes"}` |
| `POST` | `/api/siem/alerts/:id/escalate` | Escalate alert to a full offense |
| `GET` | `/api/siem/alerts/:id/notes` | Get alert notes |
| `POST` | `/api/alerts/bulk/acknowledge` | Bulk acknowledge `{"ids":[...]}` |
| `POST` | `/api/alerts/bulk/close` | Bulk close alerts `{"ids":[...]}` |
| `POST` | `/api/alerts/bulk/escalate` | Bulk escalate alerts to offenses |

#### Offenses (`/api/offenses/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/offenses` | List offenses (params: `status`, `severity`, `assignee`, `page`, `limit`) |
| `POST` | `/api/offenses` | Manually create offense `{"title","severity","description"}` |
| `GET` | `/api/offenses/:id` | Get full offense details |
| `PATCH` | `/api/offenses/:id` | Update offense status, assignee, or priority |
| `GET` | `/api/offenses/:id/logs` | Correlated log events for this offense |
| `GET` | `/api/offenses/:offenseId/notes` | Notes on offense |
| `POST` | `/api/offenses/:offenseId/notes` | Add note `{"content","isInternal"}` |
| `GET` | `/api/offenses/:offenseId/activities` | Full activity timeline |
| `GET` | `/api/offenses/:offenseId/artifacts` | Artifacts (IOCs, files) linked to offense |
| `GET` | `/api/offenses/:offenseId/attachments` | File attachments |
| `GET` | `/api/offenses/:offenseId/ai-summary` | AI-generated offense summary and recommendations |
| `GET` | `/api/offenses/:id/timeline` | Chronological event timeline |
| `GET` | `/api/offenses/:id/export` | Export offense as PDF or JSON |
| `POST` | `/api/offenses/bulk/close` | Bulk close offenses `{"ids":[...],"reason":"..."}` |
| `POST` | `/api/offenses/bulk/update` | Bulk update status or assignee |

**Get open critical offenses:**
```bash
curl "/api/offenses?status=open&severity=critical&limit=25" \
  -H "X-API-Key: exs_xxx"
```

---

### Indicators of Compromise (IOCs)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/iocs` | List IOCs (params: `type`, `severity`, `search`, `page`, `limit`) |
| `POST` | `/api/iocs` | Create IOC `{"value","type":"ip\|domain\|hash\|url","severity","description"}` |
| `GET` | `/api/iocs/:id` | Get IOC details |
| `PATCH` | `/api/iocs/:id` | Update IOC |
| `DELETE` | `/api/iocs/:id` | Delete IOC |
| `POST` | `/api/iocs/:iocId/enrich-misp` | Enrich IOC via connected MISP instance |
| `POST` | `/api/iocs/bulk/import` | Bulk import IOCs `{"iocs":[...]}` |
| `POST` | `/api/iocs/quick-import` | Quick import from plain text (IPs, domains, SHA256 hashes) |
| `GET` | `/api/iocs/export` | Export IOCs as CSV or STIX 2.1 (param: `format=stix`) |

**Quick import example — paste a list of IPs:**
```bash
curl -X POST /api/iocs/quick-import \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"text":"1.2.3.4\n5.6.7.8\nevil.example.com","severity":"high","source":"threat-intel-feed"}'
```

---

### AI Analyst & Insights

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/insights` | List AI-generated security insights |
| `POST` | `/api/ai-analyst/investigate` | Ask AI to investigate an offense, IOC, or log pattern `{"type","id","question"}` |
| `GET` | `/api/ai-analyst/actions` | List available AI analyst actions |
| `GET` | `/api/ai-models` | List configured AI model endpoints |
| `POST` | `/api/ai-models` | Add AI model `{"name","provider","baseUrl","apiKey","model"}` |
| `GET` | `/api/ai-models/:id` | Get AI model config |
| `PATCH` | `/api/ai-models/:id` | Update AI model configuration |
| `DELETE` | `/api/ai-models/:id` | Remove AI model |
| `POST` | `/api/ai-models/:id/test` | Test AI model connectivity and response |
| `GET` | `/api/ai-model-status` | Health status of all configured AI models |
| `GET` | `/api/ai-cache-stats` | AI response cache hit/miss statistics |
| `GET` | `/api/ai/stats` | Token usage, cost, and request statistics |
| `POST` | `/api/ai/discover-local` | Auto-discover local Ollama models |
| `POST` | `/api/ai/probe-endpoint` | Manually probe an AI endpoint `{"url","apiKey","model"}` |
| `GET` | `/api/ai/network-hierarchy` | AI endpoint routing hierarchy |
| `GET` | `/api/offenses/:offenseId/ai-summary` | AI-generated offense summary |
| `GET` | `/api/logs/ai-search` | Natural language log search |

**Investigate an offense with AI:**
```bash
curl -X POST /api/ai-analyst/investigate \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"type":"offense","id":"off_123","question":"What is the likely attack vector and recommended remediation?"}'
```

---

### SOAR — Security Orchestration, Automation & Response

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/soar/playbooks` | List all SOAR playbooks |
| `POST` | `/api/soar/playbooks` | Create playbook (JSON workflow definition) |
| `GET` | `/api/soar/playbooks/:id` | Get playbook definition |
| `PATCH` | `/api/soar/playbooks/:id` | Update playbook |
| `DELETE` | `/api/soar/playbooks/:id` | Delete playbook |
| `POST` | `/api/soar/playbooks/:id/execute` | Execute playbook `{"offenseId":"...","context":{}}` |
| `GET` | `/api/soar/playbooks/:id/export` | Export playbook as portable JSON |
| `POST` | `/api/soar/playbooks/import` | Import playbook from JSON |
| `GET` | `/api/soar/templates` | List built-in playbook templates |
| `GET` | `/api/soar/executions` | List playbook execution history |
| `GET` | `/api/soar/executions/:id` | Get step-by-step execution details |
| `GET` | `/api/soar/metrics` | Playbook performance and success rate metrics |
| `POST` | `/api/soar/check-triggers` | Manually trigger rule-based auto-execution check |

**Execute a playbook against an offense:**
```bash
curl -X POST /api/soar/playbooks/pb_456/execute \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"offenseId":"off_123","context":{"analyst":"john@corp.com","priority":"high"}}'
```

---

### UEBA — User & Entity Behavior Analytics

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ueba/user-profiles` | List all user behavioral profiles |
| `GET` | `/api/ueba/user-profiles/:id` | Get user behavioral baseline and risk score |
| `GET` | `/api/ueba/anomalies` | List detected behavioral anomalies |
| `PATCH` | `/api/ueba/anomalies/:id` | Update anomaly status (investigate, dismiss, escalate) |
| `GET` | `/api/ueba/risk-rules` | List UEBA scoring rules |
| `PATCH` | `/api/ueba/risk-rules/:id` | Update risk rule weight or threshold |
| `POST` | `/api/ueba/analyze` | Trigger on-demand UEBA analysis for a user `{"userId"}` |

---

### Cases — Incident Management

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/cases/stats/summary` | Case statistics (open, in-progress, closed) |
| `GET` | `/api/cases` | List cases (params: `status`, `priority`, `assignee`) |
| `POST` | `/api/cases` | Create case `{"title","description","priority","assigneeId"}` |
| `GET` | `/api/cases/:id` | Get case details |
| `PATCH` | `/api/cases/:id` | Update case status, priority, or assignee |
| `DELETE` | `/api/cases/:id` | Delete case |
| `GET` | `/api/cases/:id/activities` | Case activity timeline |
| `POST` | `/api/cases/:id/activities` | Add comment or activity `{"type","content"}` |
| `GET` | `/api/cases/:id/evidence` | List case evidence |
| `POST` | `/api/cases/:id/evidence` | Upload evidence file (multipart/form-data) |
| `DELETE` | `/api/cases/:id/evidence/:evidenceId` | Remove evidence |
| `POST` | `/api/cases/:id/assign` | Assign case `{"assigneeId"}` |
| `POST` | `/api/cases/:id/link-offense` | Link an offense to this case `{"offenseId"}` |

---

### Threat Intelligence

#### MISP Integration (`/api/misp-configs/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/misp-configs` | List configured MISP servers |
| `POST` | `/api/misp-configs` | Add MISP server `{"name","url","apiKey","enabled"}` |
| `GET` | `/api/misp-configs/:id` | Get MISP configuration |
| `PATCH` | `/api/misp-configs/:id` | Update MISP config |
| `DELETE` | `/api/misp-configs/:id` | Remove MISP server |
| `POST` | `/api/misp-configs/:id/test` | Test MISP connectivity |
| `POST` | `/api/misp-configs/:id/sync` | Pull and sync MISP events |
| `GET` | `/api/misp-configs/:id/browse-events` | Browse MISP events |
| `GET` | `/api/misp-configs/:id/events/:eventId` | Get MISP event detail |
| `POST` | `/api/misp-configs/:id/search-attributes` | Search MISP attributes `{"value","type"}` |
| `POST` | `/api/misp-configs/:id/import-attributes` | Import MISP attributes as ExSIEM IOCs |

#### Threat Intel Feeds (`/api/threat-intel/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-intel/feeds` | List configured threat intel feeds |
| `POST` | `/api/threat-intel/feeds` | Add feed (TAXII, STIX, CSV, JSON) |
| `GET` | `/api/threat-intel/feeds/:id` | Get feed configuration and status |
| `POST` | `/api/threat-intel/poll` | Manually poll a feed for new indicators |

#### Dark Web & Credential Monitoring

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dark-web-mentions` | List dark web mentions of your organization |
| `GET` | `/api/dark-web-mentions/:id` | Get dark web mention details |
| `GET` | `/api/credential-breaches` | List credential breach findings |
| `GET` | `/api/credential-breaches/:id` | Get breach details |
| `GET` | `/api/credential-monitoring/domains` | List monitored domains |

#### Community Threat Network (`/api/community/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/community/config` | Community sharing configuration |
| `POST` | `/api/community/opt-in` | Opt in to anonymized threat sharing |
| `POST` | `/api/community/opt-out` | Opt out of community sharing |
| `GET` | `/api/community/feed` | Community threat intelligence feed |
| `GET` | `/api/community/trending` | Trending threats across the community |
| `GET` | `/api/community/enrichment/:iocValue` | Look up community data on an IOC |
| `GET` | `/api/community/stats` | Sharing and contribution statistics |
| `GET` | `/api/community/contributions` | Your organization's shared indicators |
| `POST` | `/api/community/share` | Share an IOC with the community `{"iocId","anonymize"}` |
| `POST` | `/api/community/sync` | Sync latest community data |

---

### Detection Engineering

#### Detection Rules (`/api/detection-rules/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/detection-rules` | List all detection rules |
| `POST` | `/api/detection-rules` | Create rule `{"name","logic","severity","category"}` |
| `GET` | `/api/detection-rules/:id` | Get rule definition |
| `PATCH` | `/api/detection-rules/:id` | Update rule logic or thresholds |
| `DELETE` | `/api/detection-rules/:id` | Delete rule |

#### Log Gate Rules (`/api/gate-rules/...`)

Gate rules filter/drop logs before they hit the database — used to reduce noise and control storage costs.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/gate-rules` | List log gate rules |
| `POST` | `/api/gate-rules` | Create gate rule `{"name","conditions","action":"drop\|tag\|escalate"}` |
| `GET` | `/api/gate-rules/:id` | Get gate rule |
| `PATCH` | `/api/gate-rules/:id` | Update gate rule |
| `DELETE` | `/api/gate-rules/:id` | Delete gate rule |
| `GET` | `/api/system/gate-stats` | Gate rule match statistics |

#### Custom Log Parsers (`/api/custom-parsers/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/parsers` | List all parsers (built-in + custom) |
| `GET` | `/api/custom-parsers` | List custom parsers only |
| `POST` | `/api/custom-parsers` | Create parser `{"name","pattern","fields","testInput"}` |
| `GET` | `/api/custom-parsers/stats` | Parser match statistics |
| `GET` | `/api/custom-parsers/:id` | Get parser definition |
| `PATCH` | `/api/custom-parsers/:id` | Update parser |
| `DELETE` | `/api/custom-parsers/:id` | Delete parser |
| `POST` | `/api/custom-parsers/test` | Test parser against sample log `{"parserId","input"}` |

---

### Threat Hunting

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-hunts` | List all threat hunts |
| `POST` | `/api/threat-hunts` | Create threat hunt `{"title","hypothesis","scope"}` |
| `GET` | `/api/threat-hunts/:id` | Get threat hunt |
| `POST` | `/api/threat-hunts/:id/queries` | Add hunt query |
| `GET` | `/api/threat-hunts/:id/evidence` | List collected evidence |
| `POST` | `/api/threat-hunts/:id/analyze` | Run AI analysis on hunt findings |
| `POST` | `/api/threat-hunts/:id/conclude` | Mark hunt complete `{"outcome","findings"}` |
| `POST` | `/api/threat-hunts/:id/escalate` | Escalate to case or offense |

---

### MITRE ATT&CK Coverage

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/mitre-coverage` | MITRE ATT&CK technique coverage matrix |
| `GET` | `/api/mitre-coverage/gaps` | Uncovered techniques and recommended rules |
| `GET` | `/api/mitre-coverage/export` | Export coverage map as JSON or CSV |

---

### Network Analysis

#### NetFlow (`/api/netflow/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/netflow/flows` | List flow records (params: `srcIp`, `dstIp`, `protocol`, `startTime`, `endTime`) |
| `GET` | `/api/netflow/stats` | NetFlow ingestion and volume statistics |
| `GET` | `/api/netflow/timeline` | Flow traffic timeline |
| `GET` | `/api/netflow/top-conversations` | Top talker pairs by bytes |
| `GET` | `/api/netflow/collectors` | List NetFlow collectors and their status |
| `DELETE` | `/api/netflow/flows` | Purge flow records older than cutoff |

#### Attack Paths

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/attack-paths` | List predicted attack paths |
| `GET` | `/api/attack-paths/:id` | Get attack path details |

---

### Entity Profiling

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/entity-profiles` | List entity (host/user/IP) profiles |
| `GET` | `/api/entity-profiles/:id` | Get entity profile |
| `GET` | `/api/entity-profiles/:id/sightings` | Entity sighting history |
| `PATCH` | `/api/entity-profiles/:id` | Update entity profile |
| `DELETE` | `/api/entity-profiles/:id` | Remove entity profile |
| `GET` | `/api/entity-profiling-configs` | List entity profiling configs |
| `POST` | `/api/entity-profiling-configs` | Create config |
| `PATCH` | `/api/entity-profiling-configs/:id` | Update config |
| `DELETE` | `/api/entity-profiling-configs/:id` | Remove config |
| `POST` | `/api/entity-profiling/aggregate` | Aggregate data for entity `{"entityId"}` |
| `GET` | `/api/entity-profiling/stats` | Entity profiling statistics |

---

### Deception Technology

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/deception/honeypots` | List deployed honeypots |
| `POST` | `/api/deception/honeypots` | Deploy honeypot `{"name","type","listenPorts","ip"}` |
| `PATCH` | `/api/deception/honeypots/:id` | Update honeypot configuration |
| `DELETE` | `/api/deception/honeypots/:id` | Remove honeypot |
| `GET` | `/api/deception/events` | Honeypot interaction events |
| `GET` | `/api/deception/stats` | Deception statistics and attacker activity |
| `POST` | `/api/deception/test/:id` | Trigger a test interaction against honeypot |
| `GET` | `/api/deception/honey-tokens` | List honey tokens (canary files/credentials) |
| `POST` | `/api/deception/honey-tokens` | Create honey token `{"type","name","location"}` |
| `GET` | `/api/deception/attacker-intel` | Attacker intel gathered from honeypots |

---

### Compliance

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/compliance/frameworks` | List compliance frameworks (SOC2, PCI-DSS, HIPAA, ISO 27001) |
| `POST` | `/api/compliance/frameworks` | Enable a compliance framework |
| `GET` | `/api/compliance/reports` | List generated compliance reports |
| `POST` | `/api/compliance/reports/generate` | Generate compliance report `{"frameworkId","period"}` |

---

### Executive & Risk

#### Executive Risk Reports

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/executive/risk-summary` | Executive risk summary (scores, trends, top threats) |
| `GET` | `/api/executive/report` | Full executive risk report |

#### Breach Assessments

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/breach-assessments` | List breach impact assessments |
| `POST` | `/api/breach-assessments` | Create breach assessment |
| `GET` | `/api/breach-assessments/:id` | Get assessment details and score |
| `PATCH` | `/api/breach-assessments/:id` | Update assessment |
| `POST` | `/api/breach-assessments/:id/recalculate` | Recalculate breach impact score |
| `POST` | `/api/breach-assessments/auto-detect/:offenseId` | Auto-detect breach parameters from offense |

#### Zero Trust Assessment

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/zero-trust/assessment` | Current zero-trust posture score |
| `POST` | `/api/zero-trust/assess` | Run a fresh zero-trust assessment |
| `GET` | `/api/zero-trust/gaps` | Identified security gaps |
| `GET` | `/api/zero-trust/history` | Assessment score history |
| `GET` | `/api/zero-trust/roadmap` | Remediation roadmap |

#### Supply Chain Risk

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/supply-chain/risks` | List supply chain risks |
| `GET` | `/api/supply-chain/risks/:id` | Get risk details |
| `POST` | `/api/supply-chain/scan` | Trigger a supply chain scan |
| `GET` | `/api/supply-chain/scan-history` | Scan history |
| `GET` | `/api/supply-chain/stats` | Supply chain risk statistics |
| `GET` | `/api/supply-chain/allowlist` | Software allowlist |
| `POST` | `/api/supply-chain/allowlist` | Add software to allowlist |
| `DELETE` | `/api/supply-chain/allowlist/:id` | Remove from allowlist |

---

### Reporting

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/report-templates` | List report templates |
| `POST` | `/api/report-templates` | Create report template |
| `GET` | `/api/report-templates/:id` | Get template |
| `PATCH` | `/api/report-templates/:id` | Update template |
| `DELETE` | `/api/report-templates/:id` | Delete template |
| `GET` | `/api/reports` | List generated reports |
| `POST` | `/api/reports/generate` | Generate report `{"templateId","startDate","endDate","format":"pdf\|json\|csv"}` |
| `GET` | `/api/reports/download/:filename` | Download generated report file |
| `GET` | `/api/logs/export` | Export raw logs (CSV / JSON) |

---

### Saved Searches

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/saved-searches` | List saved searches |
| `POST` | `/api/saved-searches` | Save a search `{"name","query","filters"}` |
| `GET` | `/api/saved-searches/:id` | Get saved search |
| `PATCH` | `/api/saved-searches/:id` | Update saved search |
| `DELETE` | `/api/saved-searches/:id` | Delete saved search |
| `POST` | `/api/saved-searches/:id/run` | Execute a saved search |
| `GET` | `/api/saved-searches/:id/history` | Previous run history |

---

### Notification Channels

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/notification-channels` | List all configured notification channels |
| `POST` | `/api/notification-channels` | Create channel `{"type":"slack\|teams\|discord\|pagerduty\|webhook\|email","name","config":{...}}` |
| `PATCH` | `/api/notification-channels/:id` | Update channel configuration |
| `DELETE` | `/api/notification-channels/:id` | Delete channel |
| `POST` | `/api/notification-channels/:id/test` | Send a test notification through the channel |

Configure in **Settings → Notification Channels**. All outbound webhook targets enforce SSRF protection.

---

### Integrations & Webhooks

#### Integrations (`/api/integrations/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/integrations` | List configured integrations |
| `POST` | `/api/integrations` | Create integration (Slack, Teams, PagerDuty, Jira, etc.) |
| `GET` | `/api/integrations/:id` | Get integration |
| `PATCH` | `/api/integrations/:id` | Update integration settings |
| `DELETE` | `/api/integrations/:id` | Delete integration |
| `POST` | `/api/integrations/:id/test` | Send test notification |
| `POST` | `/api/integrations/:id/toggle` | Enable or disable integration |
| `POST` | `/api/integrations/broadcast` | Broadcast alert to all enabled integrations |
| `GET` | `/api/integrations/providers/available` | List available integration providers |

#### Webhooks (`/api/webhooks/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/webhooks` | List outbound webhooks |
| `POST` | `/api/webhooks` | Create webhook `{"name","url","secret","events":["offense.created",...]}` |
| `GET` | `/api/webhooks/:id` | Get webhook |
| `PATCH` | `/api/webhooks/:id` | Update webhook |
| `DELETE` | `/api/webhooks/:id` | Delete webhook |
| `GET` | `/api/webhooks/:id/logs` | Webhook delivery logs (success/failure history) |

**Create a webhook for offense alerts:**
```bash
curl -X POST /api/webhooks \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "PagerDuty escalation",
    "url": "https://events.pagerduty.com/v2/enqueue",
    "secret": "whsec_xxxxx",
    "events": ["offense.created", "offense.severity_changed"]
  }'
```

---

### API Keys & Access Control

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/api-keys` | List API keys |
| `POST` | `/api/api-keys` | Create API key `{"name","expiresIn":30,"permissions":["read","write"]}` |
| `DELETE` | `/api/api-keys/:id` | Revoke API key |
| `GET` | `/api/ip-access-rules` | List IP allow/blocklist rules |
| `POST` | `/api/ip-access-rules` | Add rule `{"cidr":"10.0.0.0/8","action":"allow","description"}` |
| `PATCH` | `/api/ip-access-rules/:id` | Update rule |
| `DELETE` | `/api/ip-access-rules/:id` | Delete rule |

**Create API key example:**
```bash
curl -X POST /api/api-keys \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"name":"ci-pipeline","expiresIn":90}'
# Returns: {"key":"exs_newkeyvalue...","id":"..."}  — save the key, it is only shown once
```

---

### Agents & Log Shippers

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/agents` | List registered agents |
| `POST` | `/api/agents` | Register agent `{"name","type":"fluentbit\|bindplane\|generic"}` |
| `GET` | `/api/agents/:id` | Get agent details and last-seen status |
| `POST` | `/api/agents/:id/revoke` | Revoke agent token |
| `POST` | `/api/agents/logs` | Generic agent log push |
| `POST` | `/api/fluentbit/logs/:agentId` | FluentBit log stream endpoint |
| `POST` | `/api/bindplane/logs/:agentId` | BindPlane log upload endpoint |

**FluentBit output configuration:**
```ini
[OUTPUT]
    Name          http
    Match         *
    Host          exsiem.example.com
    Port          443
    URI           /api/fluentbit/logs/AGENT_ID
    Header        X-API-Key exs_yourkey
    Format        json
    tls           On
```

---

### Cluster & Fleet

#### Cluster Management (`/api/cluster/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/cluster/status` | Cluster health and node list |
| `GET` | `/api/cluster/nodes` | List all cluster nodes |
| `POST` | `/api/cluster/nodes/register` | Register a new ingest or manager node |
| `POST` | `/api/cluster/nodes/heartbeat` | Node heartbeat (called by nodes automatically) |
| `DELETE` | `/api/cluster/nodes/:id` | Remove node from cluster |
| `POST` | `/api/cluster/logs/forward` | Forward logs from ingest node to manager |
| `GET` | `/api/cluster/ai-pool` | AI endpoint pool load balancer status |

#### Fleet Monitoring (`/api/fleet/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/fleet/overview` | Fleet-wide health overview |
| `GET` | `/api/fleet/nodes/:nodeId/history` | Node health metric history |
| `GET` | `/api/fleet/eps-trend` | Events-per-second trend across fleet |
| `GET` | `/api/fleet/alerts` | Fleet-wide alerts and anomalies |
| `GET` | `/api/fleet/storage` | Fleet storage usage |
| `POST` | `/api/fleet/nodes/:nodeId/ping` | Ping a specific fleet node |

---

### Storage Management

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/storage/config` | Current warm/cold storage configuration |
| `POST` | `/api/storage/config` | Update storage tiering config |
| `POST` | `/api/storage/test` | Test storage backend connection |
| `GET` | `/api/storage/usage` | Storage usage by tier (hot/warm/cold) |
| `GET` | `/api/storage/buckets` | List configured S3/GCS/Azure buckets |
| `GET` | `/api/storage/buckets/:id` | Get bucket details |
| `POST` | `/api/storage/buckets` | Add bucket `{"name","provider":"s3\|gcs\|azure","config":{...}}` |
| `PATCH` | `/api/storage/buckets/:id` | Update bucket configuration |
| `DELETE` | `/api/storage/buckets/:id` | Remove bucket |
| `POST` | `/api/storage/buckets/:id/test` | Test bucket connectivity and permissions |
| `GET` | `/api/storage-info` | Storage info summary for backups |

#### Retention Policies (`/api/retention-policies/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/retention-policies` | List retention policies |
| `POST` | `/api/retention-policies` | Create policy `{"name","retentionDays":90,"tables":[...]}` |
| `GET` | `/api/retention-policies/default` | Get the default retention policy |
| `GET` | `/api/retention-policies/tenant/:tenantId` | Get tenant-specific policy |
| `GET` | `/api/retention-policies/:id` | Get policy |
| `PATCH` | `/api/retention-policies/:id` | Update policy |
| `DELETE` | `/api/retention-policies/:id` | Delete policy |

#### Backup & Export

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/backups` | List backups |
| `POST` | `/api/backups` | Trigger manual backup |
| `GET` | `/api/backups/:id/download` | Download backup archive |
| `GET` | `/api/exports/:tableName` | Export table as CSV (e.g. `/api/exports/security_logs`) |

---

### Enterprise Operations

#### Enterprise API (`/api/enterprise/...`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/enterprise/ai/stats` | User | AI usage across tenant |
| `GET` | `/api/enterprise/ai/health` | User | AI model health status |
| `GET` | `/api/enterprise/ai/budget` | User | Current AI token budget usage |
| `POST` | `/api/enterprise/ai/budget` | User | Set AI budget limits |
| `GET` | `/api/enterprise/ai/budgets` | Admin | All tenant AI budgets |
| `GET` | `/api/enterprise/observability` | User | Full observability dashboard data |
| `GET` | `/api/enterprise/cache/stats` | User | Cache hit/miss statistics |
| `POST` | `/api/enterprise/cache/clear` | Admin | Clear all in-memory caches |
| `GET` | `/api/enterprise/database/status` | Admin | DB connection pool and query stats |
| `GET` | `/api/enterprise/queue/stats` | User | Job queue depths and throughput |
| `POST` | `/api/enterprise/queue/enqueue` | Admin | Manually enqueue a background job |
| `GET` | `/api/enterprise/queue/dead-letter` | Admin | Dead-letter (failed) jobs |
| `POST` | `/api/enterprise/queue/dead-letter/retry` | Admin | Retry dead-letter jobs |
| `GET` | `/api/enterprise/ai-resource` | User | AI resource allocation status |
| `POST` | `/api/enterprise/ai-resource/mode` | User | Set AI resource mode (balanced/performance/economy) |
| `GET` | `/api/enterprise/ai-resource/alerts` | User | AI resource usage alerts |

#### SOC Gamification (`/api/soc-metrics/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/soc-metrics/me` | My SOC performance metrics and score |
| `GET` | `/api/soc-metrics/analyst/:userId` | Analyst performance profile |
| `GET` | `/api/soc-metrics/leaderboard` | SOC analyst leaderboard |
| `GET` | `/api/soc-metrics/team-summary` | Team performance summary |
| `GET` | `/api/soc-metrics/achievements` | All available achievements |
| `GET` | `/api/soc-metrics/achievements/earned` | My earned achievements |
| `POST` | `/api/soc-metrics/record` | Record a SOC action (internal use) |

---

### System & Health

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/health` | Public | Liveness probe — returns `{"status":"ok"}` |
| `GET` | `/api/readiness` | Public | Readiness probe — checks DB connectivity |
| `GET` | `/api/liveness` | Public | Liveness probe (alias) |
| `GET` | `/api/siem/system-health` | User | Full system health: CPU, RAM, disk, EPS |
| `GET` | `/api/siem/system/performance` | User | System performance metrics |
| `GET` | `/api/system-status` | User | System status overview |
| `GET` | `/api/metrics` | User | Prometheus-compatible metrics endpoint |
| `GET` | `/api/system/hardware` | User | Hardware detection results |
| `GET` | `/api/system/gate-stats` | User | Log gate rule match statistics |
| `GET` | `/api/system/version` | User | Current ExSIEM version info |
| `GET` | `/api/system/update` | Admin | Check for available updates |
| `GET` | `/api/system/update-status` | Admin | Current update status |
| `POST` | `/api/system/update` | Admin | Apply available update |
| `GET` | `/api/system/update/history` | Admin | Update history |
| `GET` | `/api/system/update/stream` | Admin | SSE stream of live update progress |
| `POST` | `/api/system/cluster-update` | Admin | Trigger cluster-wide update |

**Monitoring/Prometheus scrape config:**
```yaml
scrape_configs:
  - job_name: exsiem
    static_configs:
      - targets: ['exsiem.example.com:443']
    scheme: https
    authorization:
      credentials: exs_yourkey
    metrics_path: /api/metrics
```

---

### Mobile API (`/api/mobile/...`)

All mobile endpoints require session auth and are optimized for low-bandwidth responses.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/mobile/dashboard` | Mobile dashboard summary |
| `GET` | `/api/mobile/offenses` | Offense list (trimmed for mobile) |
| `GET` | `/api/mobile/offenses/:id` | Offense detail |
| `PATCH` | `/api/mobile/offenses/:id/status` | Update offense status |
| `GET` | `/api/mobile/alerts` | Alert list |
| `PATCH` | `/api/mobile/alerts/:id/acknowledge` | Acknowledge alert |
| `GET` | `/api/mobile/ueba-anomalies` | UEBA anomalies |
| `GET` | `/api/mobile/playbooks` | Playbook list |
| `POST` | `/api/mobile/playbooks/:id/execute` | Execute playbook from mobile |
| `GET` | `/api/mobile/quick-stats` | Quick stats widget data |
| `POST` | `/api/mobile/device-register` | Register device for push notifications `{"token","platform":"ios\|android"}` |

---

### Federated Search (`/api/federated/...`)

Search across multiple ExSIEM instances from one query.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/federated/instances` | List connected ExSIEM instances |
| `POST` | `/api/federated/instances` | Add instance `{"name","url","apiKey"}` |
| `PATCH` | `/api/federated/instances/:id` | Update instance |
| `DELETE` | `/api/federated/instances/:id` | Remove instance |
| `POST` | `/api/federated/instances/:id/ping` | Ping instance for connectivity check |
| `POST` | `/api/federated/search` | Execute federated search `{"query","instances":["all"\|id]}` |
| `GET` | `/api/federated/search/history` | Federated search history |

---

### Performance & Dashboards

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/performance/dashboard` | Performance overview |
| `GET` | `/api/performance/api` | API endpoint latency percentiles |
| `GET` | `/api/performance/system` | System resource metrics |
| `GET` | `/api/performance/alerts` | Performance degradation alerts |
| `GET` | `/api/performance/regressions` | Detected performance regressions |
| `GET` | `/api/performance/analytics` | Performance analytics and trends |
| `GET` | `/api/dashboard-stats` | Main dashboard statistics and heatmap |
| `GET` | `/api/dashboard/metrics` | Dashboard metric widgets |
| `GET` | `/api/custom-dashboards` | List custom dashboards |
| `POST` | `/api/custom-dashboards` | Create dashboard |
| `GET` | `/api/custom-dashboards/:id` | Get dashboard layout |
| `PATCH` | `/api/custom-dashboards/:id` | Update dashboard |
| `DELETE` | `/api/custom-dashboards/:id` | Delete dashboard |
| `POST` | `/api/custom-dashboards/ai-generate` | AI-generate dashboard from natural language description |
| `POST` | `/api/custom-dashboards/:id/ai-regenerate` | Regenerate dashboard widgets with AI |
| `POST` | `/api/custom-dashboards/:dashboardId/share` | Create share link |

---

### Push Notifications

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/push/vapid-public-key` | Public | VAPID public key for web push setup |
| `POST` | `/api/push/subscribe` | User | Subscribe to web push notifications |
| `DELETE` | `/api/push/unsubscribe` | User | Unsubscribe |
| `GET` | `/api/push/status` | User | Current push subscription status |

---

### Support & Registration

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/support/status` | User | Registration status, install ID, and support tier |
| `POST` | `/api/support/register` | User | Register installation `{"companyName"}` |

---

### Common Query Parameters

Most list endpoints support these standard parameters:

| Parameter | Type | Description |
|-----------|------|-------------|
| `page` | integer | Page number (default: 1) |
| `limit` | integer | Items per page (default: 25, max: 500) |
| `offset` | integer | Offset for manual pagination |
| `search` | string | Full-text search |
| `startDate` | ISO 8601 | Filter from date |
| `endDate` | ISO 8601 | Filter to date |
| `severity` | string | `critical`, `high`, `medium`, `low`, `info` |
| `status` | string | Entity-specific status values |
| `sortBy` | string | Field to sort by |
| `sortOrder` | string | `asc` or `desc` |

### Standard Response Format

```json
{
  "data": [...],
  "pagination": {
    "page": 1,
    "limit": 25,
    "total": 842,
    "pages": 34
  }
}
```

Error responses:
```json
{
  "error": "Unauthorized",
  "message": "Invalid API key",
  "statusCode": 401
}
```

### Rate Limits

| Tier | Limit |
|------|-------|
| Standard API (`apiLimiter`) | 100 requests / 15 minutes per IP |
| Auth endpoints (`authLimiter`) | 5 requests / 15 minutes per IP |
| AI search (`aiSearchLimiter`) | 10 requests / 5 minutes per IP |
| File upload (`uploadLimiter`) | 20 uploads / hour per IP |
| Batch ingest payload | 10 MB max per request |
| Loopback / localhost | Exempt from all rate limits (CI, monitoring) |

---

## Configuration

Key `.env` variables (see `.env.example` for full list):

```bash
# Required
DATABASE_URL=postgresql://user:pass@localhost:5432/exsiem_db
SESSION_SECRET=<random 64-char hex>

# AI (pick one, or none for rule-based fallback)
ANTHROPIC_API_KEY=sk-ant-...
OPENAI_API_KEY=sk-...
OLLAMA_BASE_URL=http://localhost:11434

# Email notifications (optional)
SENDGRID_API_KEY=SG...
EMAIL_FROM=alerts@yourdomain.com

# Performance
CLUSTER_WORKERS=4        # workers × 3 must be < pg max_connections
DB_POOL_MAX=40

# Security
COOKIE_SECURE=true       # set false if running without HTTPS
NODE_ENV=production

# Installation identity (set automatically by install.sh)
EXSIEM_INSTALL_ID=<uuid>           # stable UUID generated at install time
EXSIEM_OFFLINE=false               # set true via --offline flag; disables phone-home
EXSIEM_REGISTRATION_URL=           # webhook to POST registration payload (optional)
                                   # e.g. a Zapier/HubSpot/Airtable endpoint
```

`EXSIEM_INSTALL_ID` is generated once at install time and preserved on reinstall. `EXSIEM_REGISTRATION_URL` is empty by default — set it to receive a JSON payload when admins register their installation (company name, email, version, mode). This is completely optional; the software runs 100% without it.

---

## Support & Registration

ExSIEM follows the same model as Red Hat Enterprise Linux — the software is **100% functional forever without registration**. Registration is opt-in and only used for support contact.

When an admin registers their account, ExSIEM optionally sends a single JSON payload to `EXSIEM_REGISTRATION_URL` (a webhook you configure — Zapier, HubSpot, Airtable, Make, etc.) containing: install ID, version, deployment mode, admin email, and company name.

**Visit `/support` in the UI to:**
- View your installation ID (stable across updates)
- See your support tier (Community or Registered)
- Register your installation with a company name
- Get links to GitHub Issues and the support portal

**Air-gapped deployments:** Use `--offline` during install — phone-home is permanently disabled. The Support page shows an offline notice. No outbound requests are ever made.

---

## Changelog

### v0.8.4 (2026-05-14)

**ExQL v2.0 — comprehensive query language expansion**
- **5 new queryable sources**: `assets`/`network`, `rules`/`correlations`, `users`, `playbooks`, `agents` — all with tenant isolation and field whitelisting
- **9 new shortcuts**: `cve:CVE-2024-XXX`, `proto:tcp`, `severity:critical`, `category:malware`, `action:block`, `app:nginx`, `net:10.0.0.0/24` (CIDR), `today`, `yesterday`, `this week`, `this month`
- **10 new pipe commands**: `rare N field` (least-frequent), `sample N` (random), `timechart span=1h count`, `fillnull value=X`, `fields - f1 f2` (exclude), `limit N` (alias for head), `extract "regex" from field as name`, `format json|csv`, `rare` aggregation in all sources
- **44 example queries** organized into 8 categories (Threat Hunting, Incident Response, User Behavior, Network Analysis, Detection Engineering, IOC/Threat Intel, Infrastructure, Compliance)
- **Security hardening**: users source never returns `passwordHash`, `mfaSecret`, `backupCodes`; agents source never returns `apiKey` or `apiKeyHash`

**ExQL Explorer UI — complete redesign**
- Dark navy design language matching the rest of the platform
- Query template library: 44 templates organized by category with icons, click-to-load, copy button
- Row click → expand full JSON record with copy-to-clipboard
- CSV and JSON export buttons
- Aggregation results: color-coded multi-bar charts with percentage labels
- Query history: 30 entries, re-run or load without running, clear all
- Improved result table: severity/status cells auto-badged, 14-column cap with overflow count, "showing N of total" footer

**Role-Based Access Control (RBAC)**
- Four-tier role hierarchy: `analyst < content_developer < admin < superadmin`
- Backend: `requireAdmin` and `requireContentDev` middleware in `server/rbac.ts` — 15+ endpoints guarded
- Frontend: `RoleGuard` component, `AdminOnly`/`ContentDevOnly` convenience wrappers, `useRole` hook
- Role-filtered sidebar: `PLATFORM` section hidden from analysts and content developers
- Role chip in sidebar: color-coded badge (Analyst=blue, Content Dev=violet, Admin=amber, Super Admin=red)
- 9 admin-only pages with full-page "Access Restricted" UI: integrations, storage, backup, billing, audit logs, tenants, roles, users
- 3 content-dev pages guarded: correlation rules, SOAR playbooks, AI harness
- Analysts can upload evidence/screenshots to offense notes and cases (file upload correctly open to all authenticated users)

### v0.8.3 (2026-05-11)

**Installer improvements**
- **Data-safe reinstall**: Running `install.sh` on an existing installation now preserves the database and all data — the old behavior dropped and recreated the database on every reinstall
- **Secret preservation**: `SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, and `EXSIEM_INSTALL_ID` are preserved from the existing `.env` on reinstall — changing these values previously made all encrypted data unreadable
- **`--offline` flag**: Disables all outbound phone-home for air-gapped / no-internet environments; sets `EXSIEM_OFFLINE=true` in `.env`
- **Stable install UUID**: `EXSIEM_INSTALL_ID` is generated once at install time and preserved on every subsequent update
- **`--help` updated**: All flags documented in help output

**Uninstaller improvements**
- **Old-version compatibility**: Uninstall is now tested against both current and older ExSIEM deployments
- **Safe sysctl.conf cleanup**: Replaced open-ended `sed` range delete with per-key deletion — no risk of removing unrelated kernel parameters
- **Node.js full cleanup**: Removes `/opt/node22`, `/opt/node20`, `/opt/node18`, `/opt/nodejs` directories and `/usr/local/bin/{node,npm,npx}` symlinks
- **PostgreSQL version detection**: Uses `dpkg -l` to find installed `postgresql-NN` packages and removes them all (not just `postgresql`)
- **Broader process cleanup**: Kills processes by service user and multiple path patterns — catches old versions that ran from different directories
- **limits.conf backward compat**: Removes entries written by both current and older installer formats
- **init.d cleanup**: Removes SysV init.d scripts and rc*.d symlinks for systems that used the legacy init system

**Registration / Support (RHEL-style phone-home)**
- New **Support page** at `/support` — shows installation ID, registration status, and support tier
- Optional registration sends a JSON payload to `EXSIEM_REGISTRATION_URL` (configurable webhook) when an admin registers — software works 100% without this
- `companyName` field added to user registration
- `GET /api/support/status` and `POST /api/support/register` API endpoints
- Pending pings are stored in the database and retried on next server start (handles offline-at-registration scenarios)
- Support card added to the Home dashboard

### v0.8.2 (2026-05-07)
- **Security**: Fixed CSS class injection in email templates — severity now validated against whitelist before use in HTML class attributes
- **Security**: Fixed `getOffensesByThreatId` missing tenant isolation — cross-tenant offense queries no longer possible
- **Security**: Enhanced SSRF protection — decimal/hex/octal IP notation, IPv6 ULA, link-local, and carrier-grade NAT ranges now blocked in webhook targets
- **Reliability**: Added UEBA anomaly deduplication — same anomaly type for same entity no longer inserted multiple times per analysis cycle
- **Reliability**: Fixed SOAR `create_ticket` leaving unresolved `{{placeholder}}` tokens in offense titles
- **Performance**: Replaced N+1 `linkLogToOffense` loop with single batch insert
- **Feature**: Added `email` channel handler to realtime pipeline notification dispatch — alerts now route to configured email channels
- **Feature**: Added `linkLogsToOffense` batch method to storage layer
- **Bug**: Fixed API key validation not checking `isActive` and `expiresAt` — revoked/expired keys no longer accepted
- **Bug**: Fixed notification payload missing `message` field — all integrations (Slack, Discord, Teams, etc.) were silently failing
- **Bug**: Fixed HIBP dark web monitor circuit breaker — 5 consecutive failures now pause scanning for 30 minutes
- **Bug**: Fixed syslog drop stats not being counted — `syslogDropStats` now tracks oversized, lookup-failed, and batch-dropped messages
- **Bug**: Fixed multi-chunk batch log INSERT not wrapped in transaction — partial commits on failure no longer possible
- **Bug**: Fixed entity profile race condition — `onConflictDoUpdate` now used instead of check-then-insert
- **Bug**: Fixed plaintext email storage in credential breach records — only SHA-256 hash stored now (GDPR)
- **UI**: Fixed custom dashboard widget `dataSource` name mismatch (underscores vs hyphens) — all widgets now load correctly
- **UI**: Fixed threat heatmap always showing empty — real DB aggregation query now supplies data
- **UI**: Fixed SOC dashboard wrong health endpoint — `/api/source-health` used instead of non-existent `/api/log-sources/health`
- **UI**: Fixed billing dashboard hardcoded mock data — real API called for invoices and usage

---

## License

MIT — free to use, modify, and distribute.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports and PRs welcome at https://github.com/Arkus626/ExSIEM-fixed/issues.
