# Getting Started with ExSIEM

## Option 1: Docker (Easiest — 2 minutes)

**Requirements:** Docker and Docker Compose installed.

```bash
git clone https://github.com/yourorg/exsiem.git
cd exsiem
bash setup.sh
```

That's it. Open **http://localhost:5000** and create your admin account.

<details>
<summary>What setup.sh does (click to expand)</summary>

1. Generates secure random database password and session secret
2. Creates `.env` file with those secrets
3. Builds the ExSIEM Docker image
4. Starts PostgreSQL + ExSIEM via Docker Compose
5. Waits for the health check to pass
6. Prints the URL and next steps
</details>

### Manual Docker (if you prefer)

```bash
cp .env.example .env
# Edit .env — set DB_PASSWORD and SESSION_SECRET to random values
docker compose up -d
```

---

## Option 2: Ubuntu Server (Production)

**Requirements:** Ubuntu 20.04+ with root access.

```bash
chmod +x exsiem-installer
sudo ./exsiem-installer
sudo bash /opt/exsiem/scripts/create-admin.sh
```

The installer handles PostgreSQL, Node.js 20, Nginx, SSL, firewall, systemd service, and database tuning automatically.

---

## Option 3: Development

```bash
npm install
npm run dev
```

Requires PostgreSQL running locally. Set `DATABASE_URL` in `.env`.

---

## First Steps After Install

### 1. Create Your Admin Account

Open the web UI. On first visit you'll see the registration page.

### 2. Send Your First Log

**Syslog (UDP):**
```bash
echo '<134>Mar 28 10:15:22 server sshd[1234]: Failed password for admin from 10.0.0.1 port 22' \
  | nc -u localhost 5514
```

**REST API:**
```bash
curl -X POST http://localhost:5000/api/logs/ingest \
  -H "Content-Type: application/json" \
  -H "Cookie: <your-session-cookie>" \
  -d '{"raw": "Mar 28 10:15:22 server sshd[1234]: Failed password for admin from 10.0.0.1"}'
```

**Batch (up to 10,000 logs):**
```bash
curl -X POST http://localhost:5000/api/logs/ingest/batch \
  -H "Content-Type: application/json" \
  -d '{"logs": [{"raw": "CEF:0|Vendor|Firewall|1.0|100|Blocked|7|src=10.0.0.1 dst=192.168.1.1"}]}'
```

### 3. Point Your Log Sources

| Source | How to Connect |
|--------|---------------|
| **Firewalls** (Palo Alto, Fortinet, pfSense) | Syslog → `your-server:5514` UDP/TCP |
| **Windows Event Logs** | Winlogbeat or NXLog → Syslog → `your-server:5514` |
| **Linux servers** | `rsyslog` or `syslog-ng` → forward to `your-server:5514` |
| **Cloud (AWS/Azure/GCP)** | CloudWatch/EventHub → Syslog forwarder → `your-server:5514` |
| **EDR (CrowdStrike, SentinelOne)** | Syslog output → `your-server:5514` |
| **Any JSON source** | `POST /api/logs/ingest` or `POST /api/logs/ingest/batch` |

ExSIEM auto-detects the format. 78 built-in parsers cover: CEF, LEEF, Syslog RFC3164/5424, Windows Event XML, JSON, Fortinet, Palo Alto, CrowdStrike, Cisco ASA, AWS CloudTrail, Azure AD, Okta, and 60+ more.

### 4. Run Your First Query

Open **ExQL Explorer** (`/exql`) and try:

```
level=error last 24h | top 10 sourceIp
```

More examples:
```
source=firewall last 7d | count by category
ip:10.0.0.1 | timeline
alerts severity=critical last 1h
blade:anomalies | sort severity desc
```

### 5. Enable AI (Optional)

Add your API key to `.env` or via **Settings → AI Models** in the web UI:

```
ANTHROPIC_API_KEY=sk-ant-...
# or
OPENAI_API_KEY=sk-...
```

Then ask the AI analyst anything:
```
"Investigate 10.0.0.1 for lateral movement in the last 24 hours"
```

The AI will plan actions, query real data, and write an investigation report.

---

## Key Pages

| Page | URL | What It Does |
|------|-----|-------------|
| **Dashboard** | `/` | Live overview: alerts, offenses, EPS, BLADE anomalies |
| **Offenses** | `/offenses` | Alert groups with SmartScore, timeline, AI summary |
| **Alerts** | `/siem-alerts` | All alerts with filtering and bulk operations |
| **ExQL Explorer** | `/exql` | Security query language with live results |
| **AI Analyst** | `/ai-analyst` | Natural language investigation with 20 actions |
| **UEBA / BLADE** | `/ueba` | Behavioral analytics, user risk profiles, anomalies |
| **Attack Paths** | `/attack-path` | Causality chain visualization |
| **Threat Intel** | `/threat-intel` | IOC feeds, STIX/TAXII, abuse.ch |
| **Log Sources** | `/log-sources` | Manage syslog sources + custom parsers |
| **Correlation Rules** | `/correlation-rules` | Create/edit detection rules |
| **SOAR Playbooks** | `/soar-playbooks` | Automated response workflows |

---

## Stopping & Restarting

**Docker:**
```bash
docker compose down       # Stop
docker compose up -d      # Start
docker compose logs -f    # View logs
```

**Ubuntu (systemd):**
```bash
sudo systemctl stop exsiem
sudo systemctl start exsiem
sudo journalctl -u exsiem -f    # View logs
```

---

## Need Help?

- **API Reference:** `docs/SOC_API_REFERENCE.md` — curl examples for every endpoint
- **Architecture:** `ARCHITECTURE.md` — how the 15 engines work together
- **Changelog:** `CHANGELOG.md` — what changed in each version
