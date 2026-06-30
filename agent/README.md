# ExSIEM Endpoint Agent

Lightweight Node.js agent (v1.1.0) for shipping logs, system metrics, and security events to ExSIEM. Runs on Windows, Linux, and macOS with Node.js 18+.

## Features

- **System Metrics** — CPU, RAM, disk, process count every 30 seconds
- **Auth Log Monitoring** — Tails `/var/log/auth.log` (Linux), `/var/log/system.log` (macOS), Windows Security Event Log (4624/4625)
- **Syslog Forwarding** — Optional UDP :514 listener, forwards to ExSIEM
- **Custom Log Files** — Tail any files you specify; rotation-aware
- **Process Monitor** — Detects suspicious new processes (encoded PowerShell, reverse shells, etc.)
- **File Integrity Monitoring (FIM)** — SHA-256 baseline + periodic re-hash of high-value config/auth files; reports added/modified/deleted changes
- **Self-Registration** — POSTs agent metadata to `/api/agents/register` on startup
- **Retry & Backoff** — Exponential backoff up to 3 retries
- **Graceful Shutdown** — Flushes queue on SIGTERM/SIGINT

---

## Prerequisites

- Node.js 18 or newer (`node --version`)
- Network access to your ExSIEM server
- An API key from ExSIEM (Settings → API Keys)

---

## Configuration

Configuration is read from **environment variables** first, then from `agent-config.json` in the working directory.

### Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `EXSIEM_URL` | Yes | — | ExSIEM base URL, e.g. `https://siem.company.com` |
| `EXSIEM_API_KEY` | Yes | — | API key from ExSIEM |
| `EXSIEM_TENANT_ID` | No | — | Tenant ID (multi-tenant setups) |
| `AGENT_INTERVAL` | No | `30` | Seconds between metric collections |
| `AGENT_HOSTNAME` | No | `os.hostname()` | Override reported hostname |
| `LOG_SOURCES` | No | `[]` | JSON array of extra log paths to watch |
| `ENABLE_SYSLOG` | No | `false` | Set `true` to enable UDP syslog listener |
| `SYSLOG_PORT` | No | `514` | UDP syslog port |
| `ENABLE_PROCESS_MONITOR` | No | `true` | Set `false` to disable process monitoring |
| `ENABLE_FIM` | No | `true` | Set `false` to disable file integrity monitoring |
| `FIM_PATHS` | No | platform default* | JSON array of absolute file paths to baseline and watch |
| `FIM_INTERVAL_SECS` | No | `300` | Seconds between file integrity re-scans |

\* Default watch list: Linux — `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/group`, `/etc/hosts`, `/etc/crontab`, `/etc/ssh/sshd_config`. macOS — `/etc/passwd`, `/etc/sudoers`, `/etc/hosts`, `/etc/ssh/sshd_config`. Windows — the hosts file. Only paths that actually exist on the host are baselined; missing ones are silently skipped.

### agent-config.json

```json
{
  "url": "https://siem.company.com",
  "apiKey": "your-api-key-here",
  "tenantId": "tenant-abc",
  "intervalSecs": 30,
  "hostname": "webserver-01",
  "logSources": [
    "/var/log/nginx/access.log",
    "/var/log/app/application.log"
  ],
  "enableSyslog": false,
  "syslogPort": 514,
  "enableProcessMonitor": true,
  "enableFim": true,
  "fimPaths": ["/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config"],
  "fimIntervalSecs": 300
}
```

### File Integrity Monitoring (FIM)

On startup, the agent SHA-256-hashes every existing path in `fimPaths` and writes a
local baseline to `agent-fim-baseline.json` next to the agent (no events fire on
this first scan). On every `fimIntervalSecs` interval afterward, it re-hashes and
reports any `added`, `modified`, or `deleted` paths as `file-integrity` category
events through the normal log pipeline. The baseline persists across restarts, so
restarting the agent doesn't generate false "added" events for files it already
knew about.

---

## Installation

### Linux (with pm2)

```bash
# Install Node.js 18+ if needed
curl -fsSL https://deb.nodesource.com/setup_18.x | sudo -E bash -
sudo apt-get install -y nodejs

# Create agent directory
sudo mkdir -p /opt/exsiem-agent
cd /opt/exsiem-agent

# Download the agent
sudo wget -O exsiem-agent.js https://your-exsiem-server/downloads/exsiem-agent.js

# Configure
sudo tee agent-config.json > /dev/null <<'EOF'
{
  "url": "https://siem.company.com",
  "apiKey": "YOUR_API_KEY_HERE",
  "intervalSecs": 30,
  "logSources": ["/var/log/syslog", "/var/log/auth.log"]
}
EOF

# Install pm2 globally
sudo npm install -g pm2

# Start the agent
sudo pm2 start exsiem-agent.js --name exsiem-agent

# Save pm2 configuration and enable on boot
sudo pm2 save
sudo pm2 startup

# Check status
sudo pm2 status exsiem-agent
sudo pm2 logs exsiem-agent
```

### Linux (with systemd)

```bash
# Create the agent directory and download (same as above)
sudo mkdir -p /opt/exsiem-agent
cd /opt/exsiem-agent
sudo wget -O exsiem-agent.js https://your-exsiem-server/downloads/exsiem-agent.js

# Create config
sudo tee /opt/exsiem-agent/agent-config.json > /dev/null <<'EOF'
{
  "url": "https://siem.company.com",
  "apiKey": "YOUR_API_KEY_HERE"
}
EOF

# Create systemd service unit
sudo tee /etc/systemd/system/exsiem-agent.service > /dev/null <<'EOF'
[Unit]
Description=ExSIEM Endpoint Agent
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/exsiem-agent
ExecStart=/usr/bin/node /opt/exsiem-agent/exsiem-agent.js
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=exsiem-agent

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable exsiem-agent
sudo systemctl start exsiem-agent

# Check status
sudo systemctl status exsiem-agent
sudo journalctl -u exsiem-agent -f
```

### Windows

```powershell
# Create agent directory
New-Item -ItemType Directory -Force -Path "C:\ExSIEM-Agent"
Set-Location "C:\ExSIEM-Agent"

# Download the agent (replace URL with your ExSIEM server)
Invoke-WebRequest -Uri "https://siem.company.com/downloads/exsiem-agent.js" -OutFile "exsiem-agent.js"

# Create config file
@"
{
  "url": "https://siem.company.com",
  "apiKey": "YOUR_API_KEY_HERE",
  "intervalSecs": 30
}
"@ | Set-Content -Path "agent-config.json" -Encoding UTF8

# Run manually (for testing)
node exsiem-agent.js
```

#### Install as Windows Service (using node-windows)

```powershell
# Install node-windows
npm install -g node-windows

# Create install script: install-service.js
@"
const Service = require('node-windows').Service;
const svc = new Service({
  name: 'ExSIEM Agent',
  description: 'ExSIEM Endpoint Security Agent',
  script: 'C:\\ExSIEM-Agent\\exsiem-agent.js',
  workingDirectory: 'C:\\ExSIEM-Agent',
  env: [
    { name: 'EXSIEM_URL', value: 'https://siem.company.com' },
    { name: 'EXSIEM_API_KEY', value: 'YOUR_API_KEY_HERE' }
  ]
});
svc.on('install', () => svc.start());
svc.install();
"@ | Set-Content -Path "install-service.js" -Encoding UTF8

node install-service.js

# Verify the service
Get-Service "ExSIEM Agent"
```

### macOS

```bash
# Install Node.js 18+ via Homebrew
brew install node@18

# Create agent directory
sudo mkdir -p /opt/exsiem-agent
cd /opt/exsiem-agent
sudo curl -o exsiem-agent.js https://siem.company.com/downloads/exsiem-agent.js

# Configure
sudo tee agent-config.json > /dev/null <<'EOF'
{
  "url": "https://siem.company.com",
  "apiKey": "YOUR_API_KEY_HERE",
  "intervalSecs": 30
}
EOF

# Install pm2 and start
sudo npm install -g pm2
sudo pm2 start exsiem-agent.js --name exsiem-agent
sudo pm2 save
sudo pm2 startup
```

### Docker

```bash
docker run -d \
  --name exsiem-agent \
  --restart unless-stopped \
  --net host \
  -e EXSIEM_URL=https://siem.company.com \
  -e EXSIEM_API_KEY=YOUR_API_KEY_HERE \
  -e AGENT_HOSTNAME=$(hostname) \
  -v /var/log:/var/log:ro \
  node:18-alpine \
  sh -c "wget -q -O /agent.js https://siem.company.com/downloads/exsiem-agent.js && node /agent.js"
```

Or with a custom config file:

```bash
# Create config
mkdir -p /etc/exsiem-agent
cat > /etc/exsiem-agent/agent-config.json <<'EOF'
{
  "url": "https://siem.company.com",
  "apiKey": "YOUR_API_KEY_HERE",
  "logSources": ["/var/log/syslog"]
}
EOF

docker run -d \
  --name exsiem-agent \
  --restart unless-stopped \
  --net host \
  -v /var/log:/var/log:ro \
  -v /etc/exsiem-agent:/app:ro \
  -w /app \
  node:18-alpine \
  sh -c "wget -q -O /agent.js https://siem.company.com/downloads/exsiem-agent.js && node /agent.js"
```

---

## Uninstallation

### Linux (pm2)
```bash
sudo pm2 stop exsiem-agent
sudo pm2 delete exsiem-agent
sudo rm -rf /opt/exsiem-agent
```

### Linux (systemd)
```bash
sudo systemctl stop exsiem-agent
sudo systemctl disable exsiem-agent
sudo rm /etc/systemd/system/exsiem-agent.service
sudo systemctl daemon-reload
sudo rm -rf /opt/exsiem-agent
```

### Windows
```powershell
# If installed as a service
node C:\ExSIEM-Agent\uninstall-service.js
Remove-Item -Recurse -Force "C:\ExSIEM-Agent"
```

---

## Troubleshooting

**Agent won't start**
- Check Node.js version: `node --version` (must be 18+)
- Verify `EXSIEM_URL` and `EXSIEM_API_KEY` are set correctly
- Test connectivity: `curl https://siem.company.com/api/health`

**Logs not appearing in ExSIEM**
- Check agent output for `[HTTP]` errors
- Ensure the API key is valid and has write permissions
- Check ExSIEM's log ingest API: `POST /api/logs/ingest/batch`

**High memory usage**
- Reduce `LOG_SOURCES` to fewer files
- Set `ENABLE_PROCESS_MONITOR=false` if process scanning is slow
- Increase `AGENT_INTERVAL` to reduce collection frequency

**Syslog not forwarding**
- Set `ENABLE_SYSLOG=true`
- On Linux, UDP port 514 requires root or `CAP_NET_BIND_SERVICE`
- Use port 5514 as an alternative and configure senders accordingly

**Windows: wmic errors**
- wmic is deprecated in Windows 11. The agent falls back gracefully.
- If WMI is unavailable, process monitoring will be silently skipped.
- Windows Event Log collection requires the agent to run as Administrator.

---

## Security Notes

- The agent uses `rejectUnauthorized: false` to support self-signed TLS certificates. In production, set this to `true` and ensure your ExSIEM certificate is trusted.
- The API key is stored in plain text in `agent-config.json`. Protect this file with `chmod 600 /opt/exsiem-agent/agent-config.json`.
- On Linux, running as `root` is required to read `/var/log/auth.log`. Consider creating a dedicated `exsiem` user with read permissions to log files only.
- Process monitoring on Linux reads `ps` output. No kernel modules or elevated privileges are required beyond what `ps` needs.
