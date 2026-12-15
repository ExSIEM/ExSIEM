# Getting Started with ExSIEM

## Prerequisites

- **Docker option:** Docker 20+ and Docker Compose v2+
- **Direct install:** Node.js 22.20+ (the npm scripts use `--env-file-if-exists`, added in 22.9; 22.20 is the first Node 22 on OpenSSL 3.5, whose TLS offers post-quantum key exchange — [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md)), PostgreSQL 14+ (the schema is pushed onto 14, 16, 17 and 18 on every commit)
- **RAM:** 2 GB minimum, 4 GB recommended
- **Disk:** 10 GB minimum — what `install.sh` enforces, and it stops rather than continuing below it — plus the local vulnerability database the install starts downloading in the background — about 1 GB on the wire and about 0.8 GB of PostgreSQL for the starter set (Ubuntu 22.04/24.04/26.04, Debian, Alpine, Rocky, AlmaLinux, Red Hat, SUSE, openSUSE), and up to 0.8 GB of temporary space while Ubuntu downloads; `OSV_MIRROR_ENABLED=false` switches it off ([sizes and the offline procedure](docs/CONFIGURATION.md#the-local-vulnerability-data-mirror))

---

## Option 1: Docker (Recommended — ~5 minutes)

```bash
git clone https://github.com/ExSIEM/ExSIEM.git
cd ExSIEM
bash scripts/quickstart.sh
```

`scripts/quickstart.sh` writes `.env` with fresh secrets, validates the compose file and starts the stack. It returns as soon as the containers are up — follow `docker compose logs -f exsiem` until the app reports it is listening, then open **http://localhost:5000**.

### What happens under the hood

1. Generates random `POSTGRES_PASSWORD`, `CLICKHOUSE_PASSWORD`, `REDIS_PASSWORD`, `SESSION_SECRET` and `FIELD_ENCRYPTION_KEY`, and mints the Mobile App's push key pair (`VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY`) so offense alerts on phones survive a restart
2. Writes `.env` (mode 600) with those secrets — back it up; the encryption key cannot be regenerated without losing every encrypted field
3. Validates the compose configuration (`docker compose config -q`)
4. Builds the ExSIEM image (first run ~3 min, cached thereafter) and starts PostgreSQL 16, ClickHouse, Redis, the one-shot `migrate` job (`drizzle-kit push`, which creates the tables) and ExSIEM, detached
5. Prints the URL and the first-admin note. It does not wait for the health endpoint — watch the logs until the app is up

### Manual Docker

```bash
cp .env.example .env
# Replace EVERY placeholder the template ships — the root docker-compose.yml
# refuses to start without these, and the server refuses to boot on the
# CHANGEME_* values (they are published in this repository, so they are not
# secrets). Generate real ones:
sed -i "s|^SESSION_SECRET=.*|SESSION_SECRET=$(openssl rand -base64 64 | tr -d '\n')|" .env
sed -i "s|^FIELD_ENCRYPTION_KEY=.*|FIELD_ENCRYPTION_KEY=$(openssl rand -base64 32 | tr -d '\n')|" .env
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"  >> .env
echo "CLICKHOUSE_PASSWORD=$(openssl rand -hex 24)" >> .env
echo "REDIS_PASSWORD=$(openssl rand -hex 24)"      >> .env
# Offense alerts on phones (the Mobile App) need a push key pair that outlives restarts —
# unset, every restart makes each phone re-enable alerts. Mint one (npx web-push
# generate-vapid-keys, or the openssl recipe in docs/CONFIGURATION.md → Web push) and add:
#   VAPID_PUBLIC_KEY=…   VAPID_PRIVATE_KEY=…   (optionally VAPID_EMAIL=mailto:soc@example.com)

docker compose up -d
docker compose logs -f exsiem   # watch startup
```

---

> **Want the installer to do all of this?** `sudo bash install.sh --tls-self-signed` from a clone sets up Node.js, PostgreSQL, nginx and the service on **Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS**, and on **Red Hat Enterprise Linux, Rocky Linux or AlmaLinux 9 or 10** — there with `dnf`, firewalld and SELinux left enforcing. See [README → Install on Ubuntu](README.md#install-on-ubuntu) and [README → Install on Red Hat Enterprise Linux, Rocky Linux and AlmaLinux](README.md#install-on-red-hat-enterprise-linux-rocky-linux-and-almalinux). The manual steps below are the Ubuntu ones.

## Option 2: Direct Install (Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS)

```bash
# 1. Install Node.js 22.20+ (the npm scripts use --env-file-if-exists, added in Node 22.9;
#    Node 20 fails with "bad option"; 22.20+ ships OpenSSL 3.5 for post-quantum TLS). install.sh does this with a signed keyring
#    and a SHA256-verified tarball fallback — prefer it over piping a script to bash.
curl -fsSL https://deb.nodesource.com/setup_22.x -o /tmp/nodesource_setup.sh
less /tmp/nodesource_setup.sh   # read it first
sudo -E bash /tmp/nodesource_setup.sh
sudo apt-get install -y nodejs

# 2. Install and configure PostgreSQL (16 on Ubuntu 24.04, 18 on 26.04 — either works)
sudo apt-get install -y postgresql
sudo -u postgres psql << 'SQL'
CREATE USER exsiem WITH PASSWORD 'changeme_strong_password';
CREATE DATABASE exsiem_db OWNER exsiem;
SQL

# 3. Clone repo and configure
git clone https://github.com/ExSIEM/ExSIEM.git
cd ExSIEM
cp .env.example .env

# Edit .env with your values:
# DATABASE_URL=postgresql://exsiem:changeme_strong_password@localhost:5432/exsiem_db
# SESSION_SECRET=$(openssl rand -base64 64)
# FIELD_ENCRYPTION_KEY=$(openssl rand -base64 32)  <- stored credentials, forensic
#     signatures and the audit seal chain. Its own key: in production the server
#     refuses to start when it is unset or equal to SESSION_SECRET
# PUBLIC_BASE_URL=https://siem.example.com  <- the address OTHER devices reach you
#     at: endpoint agents and phones alike. Unset, ExSIEM falls back to this host's
#     own DNS name or LAN address when you are browsing on the box itself, so it
#     never hands an agent a 127.0.0.1 that resolves to the endpoint — but the
#     answer then depends on which interface it picks. Set it and it does not.
#     Behind NAT or a load balancer it is also the only address that is not this
#     host's own at which the server reads the certificate agent installers carry.
# BACKUP_DIR=/var/lib/exsiem/backups   <- see step 3b; unset means backups fail at first use
# TRUSTED_PROXY_HOPS=0  <- on THIS path nothing proxies for you: browsers reach Node
#     directly on port 5000, and the template's default of 1 lets any of them forge
#     req.ip through X-Forwarded-For (rate limits, the first-admin locality gate).
#     Set it back to 1 only once nginx is in front — and then HOST=127.0.0.1 so the
#     proxy is the port's only client. install.sh does both for you, and serves
#     HTTPS from the first boot (--tls-self-signed); this from-source path is plain
#     HTTP on every interface, which is a lab, not a server other people log in to.
nano .env

# 3b. Provision the backup destination (from-source installs only — install.sh
#     does this for you). Without it, Backup & Recovery blocks Create Backup
#     with "Recovery readiness: blocked" because the service user cannot write
#     the default /var/lib/exsiem/backups. 0700: current backups are sealed
#     ciphertext, but older (format 2/3) ones hold the whole tenant with only
#     the auth columns encrypted, and even a sealed one is offline-attack material.
sudo mkdir -p /var/lib/exsiem/backups
sudo chown "$(id -u):$(id -g)" /var/lib/exsiem/backups
sudo chmod 700 /var/lib/exsiem/backups

# 4. Install, migrate, build, start
npm install
npm run db:push          # creates extensions (pg_trgm) + all tables (safe to re-run)
npm run build            # compiles TypeScript + bundles React
npm start                # starts on port 5000
```

### Run as a systemd service (production)

Run this from the clone directory, as the user who ran the steps above: the unit
runs that user (step 3b gave the backup directory to them) from this checkout.

```bash
sudo tee /etc/systemd/system/exsiem.service << EOF
[Unit]
Description=ExSIEM SIEM Platform
After=network.target postgresql.service

[Service]
Type=simple
User=$(id -un)
WorkingDirectory=$(pwd)
EnvironmentFile=$(pwd)/.env
ExecStart=/usr/bin/node dist/index.js
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now exsiem
sudo systemctl status exsiem
```

---

## Installing with pnpm

The commands above use npm. This repository also ships `pnpm-lock.yaml` and `pnpm-workspace.yaml`, and `pnpm install --frozen-lockfile` is a supported path — it needs no manual approval step:

```bash
pnpm --version                      # must satisfy engines.pnpm in package.json
pnpm install --frozen-lockfile      # exits 0; no `pnpm approve-builds` needed
pnpm check                          # tsc
pnpm build
```

**The pnpm version matters.** `package.json` declares `engines.pnpm`, and pnpm
enforces it — a pnpm outside the range stops with a message telling you to
change version rather than failing in a way that looks like a repository
defect. The range is bounded (`>=10.33.0 <13` at the time of writing) and CI
runs this exact install under every major inside it: the range once said
`>=10.33.0` while only 10.33.0 had ever been run, and pnpm 11 — inside it —
failed, because pnpm 11 reads the build-script policy only in its `allowBuilds`
form. Three such failures have been reported, and none of the errors names its
real cause:

- `ERR_PNPM_IGNORED_BUILDS`, sending you to an interactive `pnpm approve-builds`
  — an older pnpm does not read the build-script policy from
  `pnpm-workspace.yaml` at all, and pnpm 11 reads only its `allowBuilds` form;
  either way it thinks nothing has been decided.
- `SyntaxError: Invalid or unexpected token` partway through `pnpm build` — an
  older pnpm generates a `node_modules/.bin/esbuild` shim that runs a *native*
  binary through `node`.

If you see either, check `pnpm --version` first.

**pnpm 12 also asks about agent skills.** Beside build scripts, pnpm 12 lets a
package ask to install instruction files for an AI coding agent, and holds the
request until the project decides. `@clickhouse/client` asks; the repository
denies it in `pnpm-workspace.yaml` (`permissions:`), because ExSIEM uses none of
them and a dependency should not write instructions for a contributor's coding
agent. So a pnpm 12 install, like 10 and 11, needs no approval step, and
`pnpm permissions list` shows every decision. pnpm 10 and 11 ignore the key.

pnpm 10 and later will not run a dependency's `install`/`postinstall` script unless the project says which packages may run one. Left undeclared, the install either prints a warning and skips them all, or — in an environment that sets `strictDepBuilds` — exits **1** with `ERR_PNPM_IGNORED_BUILDS` and points you at an interactive `pnpm approve-builds` that an unattended deployment cannot answer.

So the decision is committed to `pnpm-workspace.yaml` instead of left to whoever runs the install:

| Package | Decision | Why |
|---|---|---|
| `bcrypt` | build | Password hashing. Ships prebuilt binaries for mainstream platforms; anything outside that set must compile, and an unbuilt bcrypt is a `require()` failure in the authentication path. |
| `bufferutil` | build | Native frame masking for `ws`, which carries the live event streams. No linux-arm64 prebuild — an ARM host needs the compile. |
| `esbuild` | build | Links the platform binary the build and `tsx` depend on. |
| `es5-ext` | **refused** | Its postinstall prints a funding banner. Nothing depends on it running. |
| `puppeteer` | **refused** | Downloads a ~150MB Chromium used only by the optional browser sweeps, which accept a system browser via `PUPPETEER_EXECUTABLE_PATH`. |

`strictDepBuilds: true` is deliberate: if a future dependency wants to run a build script, the install fails until someone adds it to `allowBuilds` as `true` or `false` with a reason — rather than being skipped behind a warning nobody reads. The policy is one `allowBuilds` map, not the older `onlyBuilt…`/`ignoredBuilt…` lists, because pnpm 11 no longer reads those and pnpm 10.33 reads both. CI runs this exact clean install on every change, once per pnpm major `engines.pnpm` admits (`pnpm-clean-install`).

---

## Option 3: Development

```bash
git clone https://github.com/ExSIEM/ExSIEM.git
cd ExSIEM
cp .env.example .env
# Set DATABASE_URL, SESSION_SECRET and FIELD_ENCRYPTION_KEY (openssl rand -base64 32 — its own
# key, never the session secret), BACKUP_DIR (step 3b above) and PUBLIC_BASE_URL (the address
# other machines reach you at); for offense alerts on phones also VAPID_PUBLIC_KEY and
# VAPID_PRIVATE_KEY (npx web-push generate-vapid-keys — see docs/CONFIGURATION.md → Web push)
npm install
npm run db:push
npm run dev              # TypeScript hot-reload on http://localhost:5000
```

---

## After Installation: First Steps

### Step 1 — Register your admin account

Open **http://localhost:5000** (or your server's IP). You'll see the registration page. Create your account — it automatically becomes the system administrator.

The form also asks for a **bootstrap token**. The server prints this once to
its own console/log output (`docker compose logs`, `journalctl`, or the
terminal you started it from) the first time the registration page loads —
look there, not in the browser. This is additional to the existing
local-network requirement: locality alone trusts the whole private address
space (anyone else on your LAN/VPC could otherwise race you for the first
account), so claiming it also requires reading the console only the operator
should have access to.

### Step 2 — Load demo data

The demo seeder generates realistic security scenarios across the full engine pipeline. Run it once after registering:

**From the browser console** (easiest — paste after logging in):
```javascript
fetch('/api/demo/seed', {
  method: 'POST',
  headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({scenario: 'all'})
}).then(r => r.json()).then(console.log)
```

**From the terminal:**
```bash
# First get a session cookie by logging in via curl:
curl -c cookies.txt -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"your@email.com","password":"yourpassword"}'

# Then seed demo data:
curl -b cookies.txt -X POST http://localhost:5000/api/demo/seed \
  -H "Content-Type: application/json" \
  -d '{"scenario":"all"}'
```

**Available scenarios:**

| Scenario | What it creates |
|----------|----------------|
| `ssh_brute_force` | 50 failed login attempts → alert → offense → BLADE anomaly |
| `ransomware` | File encryption pattern → critical offense → IOCs |
| `insider_threat` | Abnormal data access → UEBA anomaly → medium offense |
| `data_exfil` | Large outbound transfers → IOC matches → offense |
| `all` | All four scenarios |

After seeding, **refresh the dashboard** — you'll see alerts, offenses, and a populated event timeline.

### Step 3 — Send real logs

**Syslog UDP/TCP** (port 5514):
```bash
# Failed SSH login
echo '<134>Mar 28 10:15:22 web-prod sshd[1234]: Failed password for root from 192.0.2.45 port 22 ssh2' \
  | nc -u localhost 5514

# Successful login
echo '<86>Mar 28 10:20:01 web-prod sshd[1234]: Accepted publickey for admin from 10.0.0.50 port 22 ssh2' \
  | nc -u localhost 5514
```

**Beats (Filebeat / Winlogbeat)** (port 5044) is **off on a fresh install**: the
installer writes `BEATS_ENABLED=false` into `.env`, because the listener accepts
events from any sender that can reach it until `BEATS_SHARED_TOKEN`,
`BEATS_TLS_CLIENT_CA` or `BEATS_REQUIRE_SOURCE_MATCH` is set. Install with
`sudo bash install.sh --enable-beats`, or set `BEATS_ENABLED=true` together with one
of those three and restart; an upgrade keeps whatever your `.env` already says.
The installer opens 5044 in ufw only for `--enable-beats`; re-running it after you
set `BEATS_ENABLED=false` closes the 5044 it opened. The settings are in [docs/CONFIGURATION.md](docs/CONFIGURATION.md) under
*Beats (Lumberjack) Receiver*.

**REST API:**
```bash
# /api/logs/ingest is a machine endpoint: it takes a log source's API key
# (Settings → Log Sources), not a browser session — a cookie gets a 401
curl -X POST http://localhost:5000/api/logs/ingest \
  -H "X-API-Key: <log source API key>" -H "Content-Type: application/json" \
  -d '{"raw":"Mar 28 10:15:22 server sshd[1234]: Failed password for root from 192.0.2.45"}'
```

**File upload:** Web UI → Log Sources → Upload File (CSV, JSON, plain text up to 10 MB)

### Step 4 — Connect a log source

**Point any syslog-compatible device at ExSIEM:**
- IP address: your server IP
- Protocol: UDP or TCP
- Port: 5514

Supported sources include Palo Alto, Cisco, Fortinet, pfSense, CrowdStrike, Microsoft Defender, Okta, AWS CloudTrail, and 70+ more. See the Log Sources page for the parser list.

**To put an agent on an endpoint**, use the Agents page: one click creates the
agent and produces an installer with its server URL and key already baked in.
On Windows that is `ExSIEMAgent.exe` — one self-contained file you double-click,
with no Node.js and no Windows Installer needed on the endpoint. Your ExSIEM
server builds it itself from the official Windows `node.exe` (checksum-verified,
cached after the first build), so there is **nothing to install on the server
first**; the first download takes about 15 seconds while that runtime is fetched.
It is ~80 MB and unsigned — Authenticode-sign it yourself if your fleet requires
that.

Double-click it on the endpoint and click **Yes** when Windows asks for
Administrator rights — it asks for them itself. If SmartScreen says "Windows
protected your PC", choose **More info → Run anyway** (the file is not
code-signed). It checks the endpoint can reach ExSIEM before installing
anything, and if your server uses the default self-signed certificate that is
fine: the installer carries it, because the agent never reads the Windows
certificate store. The install dialog shows which certificate it carries next
to the address. Behind a proxy, it tries the one Windows is configured with.

The window stays open until you press Enter, so you can read what happened; every
run also appends to `install.log` beside the agent. To check later — or to check
an install someone else ran — use `ExSIEMAgent.exe --status`, which reads the
scheduled task's real state back from Windows, re-checks the connection, and
prints the end of the agent's own `agent.log`. Add `--silent` for unattended
deployment.

Two more Windows choices sit in the same dropdown. **Windows (MSI, for GPO)** is
for rollouts that require an `.msi`; it needs the package cached on the server
(`bash tools/fetch-agent-msi.sh`) and `msitools` (`apt install msitools`), both
of which `install.sh` and `exsiem-update` handle for you — and when either is
missing the page says so and hands you the script under its own name rather than
a script disguised as an MSI. The package comes from ExSIEM's public release
repository once CI has signed it; until then use the `.exe`. **Windows (PowerShell)** is that script on purpose,
when you want to read what runs.

**On a Mac**, pick **macOS** — the page starts on it when you open it from a
Mac: your server builds `ExSIEMAgent.pkg` with that agent's address, key and
certificate inside. Double-click it. It is not signed by Apple, so the first
time macOS says it cannot verify it — click **Done**, open **System Settings →
Privacy & Security**, and click **Open Anyway** (on macOS 14 and earlier:
Control-click the file → **Open**). Then **Continue → Install** and your Mac password. If you would rather
use Terminal, **macOS (Terminal script)** is the same install as a script —
`bash ~/Downloads/exsiem-agent-install-macos.command` — and
`sudo installer -pkg ~/Downloads/ExSIEMAgent.pkg -target /` installs the package
with no prompt at all. **On Linux**, run
`sudo bash exsiem-agent-install-linux.sh`, or install the `.deb` with
`sudo apt install -y ./exsiem-agent.deb`. Both carry the server's certificate
exactly as the Windows installers do, so the default self-signed setup works
there too, and a refused certificate ends with what to do rather than curl's
error.

**To update agents later**, you do not repeat any of this. The Agents page counts
how many are behind and offers to update them: each one fetches the signed
manifest, verifies every file, and swaps with a rollback copy. A Windows agent
installed as `ExSIEMAgent.exe` replaces its executable. On by default; turn it
off per agent in Configure if a host's software must change only through your own
change process.

**On Linux, one line installs an agent** once you have an enrollment token
(below), with no prior download. It is **https**, and through the proxy rather
than the app port: an installer piped into root's shell is the last place to
accept a plaintext download, and on the recommended `--tls-self-signed` install
port 5000 is loopback-only anyway, so the plain-HTTP form this line used to show
could not even connect. The Agents page prints the exact command for your
instance — copy it from there if you have set `PUBLIC_BASE_URL`.

```bash
curl -fsSL https://YOUR-SERVER/install-agent.sh | sudo bash -s -- --token exse_...
```

**To put agents on a lot of endpoints**, do not repeat that per machine — each
download carries a different key and rotates the last one. Mint an **enrollment
token** instead and deploy one artifact everywhere with
`EXSIEM_ENROLL_TOKEN` set; every endpoint exchanges the shared token for its own
unique key on first boot. Give the token a default group or the fleet will enroll
with every capability off and report nothing. A re-imaged machine enrols only
after its old agent is revoked or removed on the Agents page (one hostname, one
agent). Full walkthrough in
[DEPLOYMENT.md](DEPLOYMENT.md#rolling-agents-out-to-a-fleet), variable reference
in [docs/CONFIGURATION.md](docs/CONFIGURATION.md#agent-fleet-enrollment).

### Step 5 — Configure AI (optional)

Go to **Settings → AI Models → Add Model**.

| Provider | Free? | Setup |
|----------|-------|-------|
| **Ollama** (local) | Yes | `docker run -d -p 11434:11434 ollama/ollama && ollama pull llama3` |
| **Anthropic Claude** | No | Add `ANTHROPIC_API_KEY` to `.env`, restart |
| **OpenAI** | No | Add `OPENAI_API_KEY` to `.env`, restart |

Without AI, all detection (correlation rules, BLADE, MITRE matching) still works. AI adds: agentic investigation, log file AI analysis, and natural-language dashboard generation.

---

## Using ExQL (Log Search)

ExQL is ExSIEM's pipe-based search language.

```
# All errors in the last hour
level=error last 1h

# Failed logins from a specific IP
category=authentication message="Failed password" sourceIp=192.0.2.45

# Top 10 source IPs for SSH failures in the last 24 hours
category=authentication message="Failed password" last 24h | top 10 sourceIp

# Count events by source
last 7d | count by source | sort desc | limit 20
```

Go to **Log Search** in the navigation.

---

## Using the AI Analyst

Go to **AI Analyst** and type a natural language question:

- *"Investigate the brute force attack from 192.0.2.45"*
- *"What happened with the ransomware detection?"*
- *"Show me all high-severity alerts from today"*
- *"List all suspicious IPs in the last 24 hours"*

The AI analyst runs a multi-step investigation: it plans actions, queries your data, enriches indicators, and synthesizes a report.

---

## Updating ExSIEM

**Installed from the former `ExSIEM-fixed` repository?** Upgrade now,
once, from a clone of `ExSIEM/ExSIEM`: that repository was deleted on
2026-12-10, so its servers cannot fetch updates on their own. The steps, for
`install.sh` and Docker servers, are in
[DEPLOYMENT.md](DEPLOYMENT.md#upgrading-a-server-installed-from-exsiem-fixed).

Run the update helper from the install directory. It clones `main` from GitHub
and installs it:

```bash
cd /opt/exsiem && sudo exsiem-update
```

On a host that cannot reach GitHub, copy the new release to it (a clone, or
**Code → Download ZIP**) and pass it with `--source`:

```bash
cd /opt/exsiem && sudo exsiem-update --source ~/ExSIEM-main
```

It keeps `.env`, the database and your custom content, takes a rollback point
first, and regenerates itself from the release it installs. Why it is started from
the install directory, and what a rollback can restore, are in
[DEPLOYMENT.md → Updating ExSIEM itself](DEPLOYMENT.md#updating-exsiem-itself).

## Troubleshooting

### The installer pauses at a package step on a fresh server

On a newly booted Ubuntu or Debian server, the system's automatic security
updates (`unattended-upgrades`) hold the package lock for a few minutes, and
can take it again partway through the install. `install.sh` waits for the lock
instead of failing — up to five minutes at each package step — so a pause there
is expected. If it still stops with `Could not get lock /var/lib/dpkg/lock-frontend`,
something has held the lock for longer: let the updates finish (or
`sudo systemctl stop unattended-upgrades`) and re-run the installer.

### Locked out of your admin account

If you have forgotten the password or locked the account, and there is no
other admin to reset it, run this on the server:

```bash
sudo exsiem-reset-password --list              # which accounts exist, and which are locked
sudo exsiem-reset-password admin@example.com   # asks for the new password twice
```

For Docker, use
`docker compose exec exsiem exsiem-reset-password admin@example.com`.

It clears the lockout and signs that account out everywhere. Nothing
restarts, and log ingestion carries on. On a server installed before the
command existed, run `sudo exsiem-update` first. A server installed from the
former `ExSIEM-fixed` repository upgrades from a clone instead:
[DEPLOYMENT.md](DEPLOYMENT.md#upgrading-a-server-installed-from-exsiem-fixed).

The full procedure, including what the command will not do, is in
[DEPLOYMENT.md](DEPLOYMENT.md#locked-out-of-an-admin-account-exsiem-reset-password).

### App won't start

```bash
# Check logs
docker compose logs exsiem        # Docker
journalctl -u exsiem -f           # systemd

# Verify database connection
psql $DATABASE_URL -c "SELECT 1"

# Re-run migrations
npm run db:push
```

### "SESSION_SECRET is missing or too short"

```bash
openssl rand -hex 32
# Add to .env: SESSION_SECRET=<output>
```

### Empty dashboard

```bash
# Seed demo data (see Step 2 above)
# Or send a test syslog log:
echo '<134>Jan 1 00:00:01 test sshd: Failed password for root from 1.2.3.4' | nc -u localhost 5514
```

### AI features show "no model configured"

- Add an API key to `.env` and restart the server
- Or install Ollama: `docker run -d -p 11434:11434 ollama/ollama`
- The installer sets up no model: this message is what an install with no key and no local model shows
- Ollama is running but unused? Check `OLLAMA_BASE_URL` in `.env` names its port (11434). An older install pointed it at a stand-in on 11435; `sudo exsiem-update` removes that
- Go to Settings → AI Models → Add Model

### Port 5514 already in use

```bash
# Change in docker-compose.yml or pass env var:
SYSLOG_PORT=5515 npm start        # UDP and TCP; SYSLOG_TCP_PORT moves TCP on its own
```

### Docker container unhealthy

```bash
docker compose logs exsiem | tail -50
docker exec exsiem-app wget -qO- http://localhost:5000/api/health   # the container is exsiem-app; the image has wget, not curl
```

---

## Useful API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Health check |
| `POST` | `/api/auth/register` | Create account |
| `POST` | `/api/auth/login` | Login |
| `GET` | `/api/offenses` | List incidents |
| `GET` | `/api/siem/alerts` | List alerts |
| `POST` | `/api/alerts/bulk/acknowledge` | Bulk acknowledge alerts |
| `POST` | `/api/ai-analyst/investigate` | AI investigation |
| `GET` | `/api/ai-analyst/actions` | Available AI actions |
| `POST` | `/api/demo/seed` | Load demo data |
| `POST` | `/api/logs/ingest` | Ingest a log via REST |
| `POST` | `/api/exql/execute` | Run ExQL query |

Full API docs: see [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md)
