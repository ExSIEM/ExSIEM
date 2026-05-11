# ExSIEM — Open Source SIEM Platform

**Version 0.8.3** | Free & Open Source | Enterprise-Grade Security | **3,869 Log Parsers · 1,802 Detection Rules · 400+ SOAR Playbooks**

ExSIEM is a fully open-source Security Information and Event Management platform built to rival commercial SIEMs like Splunk, QRadar, and Palo Alto XSIAM. It runs on anything from a single laptop to a multi-worker cluster processing millions of events per second.

---

## Install on Ubuntu

**Ubuntu 22.04 or 24.04 LTS — one command, fully automated:**

```bash
curl -fsSL https://raw.githubusercontent.com/Arkus626/ExSIEM-fixed/main/install.sh | sudo bash
```

Or from a downloaded ZIP:
```bash
cd ExSIEM-fixed-main
sudo bash install.sh
```

Installs everything automatically: Node.js 22, PostgreSQL 16, Nginx, systemd service. Takes ~5 minutes. When done, open your server's IP in a browser and register your admin account.

### Install options

| Flag | Description |
|------|-------------|
| `--mode standalone` | Default — all services on one server |
| `--mode manager` | Manager node in a multi-server cluster |
| `--mode ingest` | Ingest-only worker (requires `--manager-ip` and `--cluster-key`) |
| `--offline` | Disable all outbound phone-home (air-gapped / no-internet installs) |
| `--dir /path` | Override install directory (default `/opt/exsiem`) |
| `--user exsiem` | Override service account name |

```bash
# Air-gapped / no-internet install
sudo bash install.sh --offline

# Multi-node cluster
sudo bash install.sh --mode manager
sudo bash install.sh --mode ingest --manager-ip 10.0.0.1 --cluster-key YOUR_KEY
```

**To update** (preserves all data and secrets):
```bash
sudo bash install.sh    # run install again — reinstall is safe and data is preserved
```

**To uninstall:**
```bash
sudo bash uninstall.sh
```

Uninstall removes all ExSIEM files, services, the PostgreSQL database, and system configuration. It is compatible with both current and older ExSIEM versions.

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
                    │    ├─ Artifact Lifecycle (5min/hourly)      │
                    │    ├─ BLADE Anomaly Detection (5min)        │
                    │    ├─ Dark Web Monitor (15min)              │
                    │    ├─ Storage Tiering (hourly)              │
                    │    ├─ Retention Enforcement (hourly)        │
                    │    ├─ SOAR Playbook Execution (on trigger)  │
                    │    └─ AI Resource Manager (adaptive)        │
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
| **Dashboard** | Live alert counts, event timeline, threat heatmap |
| **SIEM Alerts** | Alert triage, bulk acknowledge/close/escalate |
| **Offenses** | Grouped incidents with timeline, notes, artifacts |
| **AI Analyst** | Agentic natural language investigation |
| **Log Search (ExQL)** | Splunk-style query language |
| **Threat Intel** | IOC management, STIX/TAXII feeds |
| **BLADE / UEBA** | 22 behavioral anomaly detectors (Z-score baselines, impossible travel, lateral hopping, data staging, off-hours privileged access, mass file access) |
| **Network Hierarchy** | Asset and segment management |
| **SOAR** | Playbook automation, 16 action types, 400+ templates, import/export, real execution engine |
| **Reports** | Compliance and executive reports |
| **Settings** | AI models, notification channels, API keys, retention |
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

Full OpenAPI spec: [`docs/openapi-spec.yaml`](docs/openapi-spec.yaml)

### Authentication

All API endpoints require either:
- **Session cookie** — from browser login at `/api/auth/login`
- **API key** — `X-API-Key: YOUR_KEY` header (create in Settings → API Keys)

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/auth/login` | Login with email + password |
| `GET` | `/api/auth/user` | Get current user |
| `GET` | `/api/security-logs` | Search logs |
| `POST` | `/api/logs/ingest` | Ingest single log |
| `POST` | `/api/logs/ingest/batch` | Ingest batch of logs (`{"logs":[...]}`) |
| `GET` | `/api/siem/alerts` | List alerts |
| `GET` | `/api/offenses` | List offenses |
| `POST` | `/api/offenses` | Create offense manually |
| `GET` | `/api/dashboard-stats` | Dashboard statistics + heatmap |
| `GET` | `/api/notification-channels` | List notification channels |
| `POST` | `/api/notification-channels` | Create notification channel |
| `POST` | `/api/notification-channels/:id/test` | Test a channel |
| `GET` | `/api/soar/playbooks` | List playbooks |
| `POST` | `/api/soar/playbooks/:id/execute` | Execute a playbook |
| `GET` | `/api/siem/system-health` | System health + CPU/memory |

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
