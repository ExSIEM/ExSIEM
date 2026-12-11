# ExSIEM - VM Deployment Guide

This guide covers deploying ExSIEM on your own virtual machine for production use.

## Deployment modes at a glance

Pick the mode that matches your goal. **Production means HTTPS** — do not expose the
plain-HTTP quick-start stack on an untrusted network.

| Mode | Command | TLS | Use for |
|------|---------|-----|---------|
| **Lab / quick start (HTTP)** | `bash scripts/quickstart.sh` (repo root — it writes the `.env` the compose file requires, then runs `docker compose up -d --build`) | none | local evaluation, an isolated VLAN — it keeps its data (see below), it just has no TLS |
| **Production (HTTPS, turnkey)** | `docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.tls.yml up -d` | Caddy, automatic | real deployments |
| **VM / bare-metal** | `sudo bash install.sh --tls-self-signed` (or `--tls-cert <crt> --tls-key <key>`) | nginx + a generated or your own cert; plain HTTP only with `--allow-plaintext`, lab only | non-Docker hosts (see steps below) |
| **Kubernetes** | `helm upgrade --install exsiem deploy/helm/exsiem …` | your Ingress controller | clusters — bring your own PostgreSQL, see [Kubernetes (Helm)](#kubernetes-helm) |

`install.sh` keeps its scratch files in a private directory under `/tmp`, or under
your `TMPDIR` only when only root can change it; a `TMPDIR` carried in by
`sudo -E` or `su` from an account that owns or can write it is ignored with a
warning ([why](docs/CONFIGURATION.md#the-installers-scratch-directory-and-tmpdir)).

### Production HTTPS in one command (Docker)

The `deploy/docker-compose.tls.yml` overlay adds a [Caddy](https://caddyserver.com)
reverse proxy that terminates TLS and proxies to the app over the internal network
(the app itself is bound to `127.0.0.1` and never publicly reachable except through
the proxy). TLS is turnkey:

```bash
cd deploy
cp .env.production .env        # replace EVERY placeholder: DB_PASSWORD (and PGPASSWORD), SESSION_SECRET, FIELD_ENCRYPTION_KEY,
                               # REDIS_PASSWORD, CLICKHOUSE_PASSWORD (openssl rand -base64 32 each) — one left in place is refused at boot
                               # and, for offense alerts on phones, VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY and optionally VAPID_EMAIL
                               # (docs/CONFIGURATION.md → Web push; unset, every restart makes each phone re-enable alerts)

# Self-signed, locally-trusted cert — instant HTTPS, no cert files (default):
docker compose -f docker-compose.yml -f docker-compose.tls.yml up -d

# OR automatic Let's Encrypt — set a public FQDN + email, then the same command:
#   EXSIEM_DOMAIN=siem.example.com
#   EXSIEM_TLS_MODE=you@example.com
```

In the default internal-CA mode, Caddy also publishes its CA's **root**
certificate (public, like any CA certificate) at
`/.well-known/exsiem/server-ca.pem`. Its leaf certificates live twelve hours and
never include that root, and the agent (Node) never reads the Windows store or
the macOS keychain, so this is what lets the server bake the root into every
agent installer — Windows, macOS, Linux and the `.deb` — after checking its own
chain verifies against it
([details](docs/CONFIGURATION.md#agents-and-the-servers-certificate)).
**Set `PUBLIC_BASE_URL=https://<EXSIEM_DOMAIN>` in `deploy/.env` for that to
happen:** the server reads a certificate only at `PUBLIC_BASE_URL` or at an address
of its own, and in this overlay the app runs in its own container while Caddy
answers on the host — without it the installers carry no certificate and the
install dialog says so.

TLS terminates at Caddy, which forwards `X-Forwarded-Proto`; `express-session` runs
with `proxy: true`, so the session cookie is `Secure` behind it whatever the trusted
hop count says — there is no need to weaken `COOKIE_SECURE` (that override is only
for a deliberately plain-HTTP lab install). What the hop count *does* govern is
`req.ip`, and the overlay sets `TRUSTED_PROXY_HOPS=1` for exactly that: with the base
stack's `0`, every client behind Caddy appeared as Caddy's container address — one
shared per-IP rate-limit bucket, API-key IP allowlists matching the proxy, and the
first-admin registration gate ("must come from the local network") open to any
internet client, because a Docker bridge address is private. Set `2` in
`deploy/.env` if Caddy itself sits behind a load balancer.

### Data that must outlive the containers

**The root quick-start stack persists the same two critical paths.** It declares
`postgres_data`, `clickhouse_data`, `redis_data`, `exsiem_uploads`, `exsiem_logs`
and — since 2.1340.0 — **`exsiem_backups`** (`BACKUP_DIR=/var/lib/exsiem/backups`)
and **`exsiem_ingest_spool`** (`INGEST_SPOOL_DIR=/var/lib/exsiem/ingest-spool`).
It runs `NODE_ENV=production`, which turns the durable ingest spool on, and it
used to set neither path: the spool fell back to `/app/.ingest-spool` inside the
container's writable layer, so `docker compose up --force-recreate` or an image
update threw away events the node had **already acknowledged** to their sender,
and backups resolved to a directory the image did not create, so the in-app
backup failed its write preflight (audit M-08). `docker compose down` and
`--force-recreate` keep both volumes; `down -v` (`bash scripts/quickstart.sh
destroy`) deletes them, as it does every other volume in the stack.

Every named volume the production stack declares is state you would miss: `postgres_data`,
`clickhouse_data`, `redis_data`, `app_uploads`, `app_logs`, `cold_storage`,
`frozen_storage`, **`app_backups`** (`/var/lib/exsiem/backups`, the in-app backup
destination — `BACKUP_DIR` must stay there) and **`ingest_spool`**
(`/var/lib/exsiem/ingest-spool`, `INGEST_SPOOL_DIR`, which holds events the node has
already acknowledged to their sender while they wait for storage), plus `caddy_data`
and `caddy_config` from the overlay. The image creates the two `/var/lib/exsiem`
paths for its runtime user, so a fresh volume is writable at first start; a
`docker compose up --force-recreate` or an image update keeps all of them.

Compose names them after its *project* — the directory it ran from, so the
documented `cd deploy && docker compose … up` produces `deploy_postgres_data`,
`deploy_app_backups`, and so on (`docker volume ls --filter label=com.docker.compose.project=deploy`).
`uninstall.sh` finds containers, volumes and networks by that Compose label rather
than by name, removes the volumes unless `--keep-data` is given (with it no
`docker volume rm` runs at all, and the summary lists what it kept), and only ever
*lists* a volume that merely has "exsiem" in its name until you confirm it.

**A name is not ownership.** Every object these Compose files create also carries
`com.exsiem.stack`, a label nothing else on the host writes, and the uninstaller
needs either that marker or a project name *together with* a path that proves the
project is this installation — the install directory, the directory the
uninstaller itself sits in, or a Compose config file on disk that declares the
marker. It used to accept any project called `exsiem`, `exsiem-*` or `exsiem_*`
before looking at a single path, so an unrelated stack someone had brought up
with `-p exsiem-victim` on the same Docker host had its containers stopped and
its volumes deleted (audit L-06). Anything the uninstaller cannot prove is ours
is reported with the manual command and removed only if you type `yes`. The
manual equivalent is `docker compose down -v` from the same directory, which
deletes every volume above.

### Kubernetes (Helm)

`deploy/helm/exsiem` deploys the application pods only. PostgreSQL is **not
bundled** — bring a managed PostgreSQL 16 or an operator-managed cluster;
`docs/HA_AND_RECOVERY.md` §6 and §8 describe what the app expects of it
(connection budget, `DATABASE_REPLICA_URL`, backups/PITR, failover). ClickHouse
is optional (`clickhouse.enabled`). Needs Helm ≥ 3.10 and an image built from
`deploy/Dockerfile` in a registry the cluster can pull from — this repository's
CI publishes none:

```bash
docker build -f deploy/Dockerfile -t registry.example.com/exsiem:$(cat VERSION) .
docker push registry.example.com/exsiem:$(cat VERSION)
```

Three settings have no safe default and the server refuses to boot without
them. Pre-create them as a Secret so they never pass through a values file:

```bash
kubectl create namespace siem
kubectl -n siem create secret generic exsiem-secrets \
  --from-literal=DATABASE_URL='postgresql://exsiem_user:PASSWORD@pg-primary.db.svc:5432/exsiem_db?sslmode=require' \
  --from-literal=SESSION_SECRET="$(openssl rand -base64 64)" \
  --from-literal=FIELD_ENCRYPTION_KEY="$(openssl rand -base64 32)"
# For offense alerts on phones add the Mobile App's push key pair to the same Secret
# (--from-literal=VAPID_PUBLIC_KEY=… --from-literal=VAPID_PRIVATE_KEY=…, minted per
# docs/CONFIGURATION.md → Web push), or set secrets.vapidPublicKey / vapidPrivateKey.

helm upgrade --install exsiem deploy/helm/exsiem -n siem \
  --set image.repository=registry.example.com/exsiem \
  --set secrets.existingSecret=exsiem-secrets \
  --set config.publicBaseUrl=https://siem.example.com \
  --set ingress.enabled=true --set 'ingress.hosts[0].host=siem.example.com'
```

Any `replicaCount` is safe on first install: the migrate init container takes a
cluster-wide advisory lock around the whole schema push, so a second pod waits
and then finds the work recorded (`values.yaml`, EXSIEM-106-005). Replicas share
one data volume but not one spool: the chart gives each pod its own spool
directory (`EXSIEM_SPOOL_OWNER`, set to the pod name), and when a pod is gone a
running one adopts whatever it had not yet stored — after a rollout or a
scale-down nothing is left stranded, and no two pods deliver the same spooled
events. What must be set, and why:

| Value | Why |
|---|---|
| `image.repository` | No published image; point at the one you built. The tag defaults to the chart's `appVersion`, which tracks `VERSION`. |
| `DATABASE_URL`, `SESSION_SECRET`, `FIELD_ENCRYPTION_KEY` — Secret keys, or `postgresql.externalUrl` / `secrets.sessionSecret` / `secrets.fieldEncryptionKey` | Required. `FIELD_ENCRYPTION_KEY` is the master key for every credential at rest and the audit seal; it must be its own value — the server refuses to start in production when it is unset or equal to `SESSION_SECRET`. |
| `config.publicBaseUrl` | `PUBLIC_BASE_URL` — the mobile-app QR code and every agent installer are minted from it. Unset, the app guesses per request, and on a pod network the guess is a pod IP. |
| `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY` — Secret keys, or `secrets.vapidPublicKey` / `.vapidPrivateKey` | The Mobile App's web-push key pair, one for every pod. Unset, each pod mints its own at every start: phones stop getting offense alerts after a restart, and with more than one replica a phone works only with the pod it enrolled on. |
| `config.trustedProxyHops` | `TRUSTED_PROXY_HOPS` — `1` behind an Ingress controller (default), `0` if clients reach the Service directly. |
| `ingress.*` with `tls` | Production means HTTPS; phones cannot enable offense alerts from a plain-HTTP origin. |
| `persistence.*` | `BACKUP_DIR` and the durable ingest spool live on the data volume. `replicaCount > 1` needs a ReadWriteMany storage class, or `config.ingestQueueMode=pg` with persistence off. |

Syslog, NetFlow, IPFIX and Beats are exposed on a second, LoadBalancer Service
(`<release>-ingest`) with `externalTrafficPolicy: Local` so senders keep their
source address — the syslog trust gate and per-source attribution depend on it.
The chart's `ingest.beats.enabled` (`BEATS_ENABLED`) defaults to `true`; on a
network where that Service is reachable by more than your shippers, set
`BEATS_SHARED_TOKEN` or `ingest.beats.enabled=false`.
HEC and OTLP/HTTP use the HTTP port behind the Ingress. More than one replica
turns on `CLUSTER_LEADER_ELECTION` automatically. Every value is documented in
[`deploy/helm/exsiem/README.md`](deploy/helm/exsiem/README.md), and
`values-example.yaml` there is a complete two-replica install.

### AI models (optional, enables the AI Analyst)

The AI features are provider-agnostic and OFF until a model is configured. Set **one**
of the following in your `.env` (or the Admin → AI Models UI) and restart:

```bash
ANTHROPIC_API_KEY=sk-ant-...     # Claude
# or
OPENAI_API_KEY=sk-...            # OpenAI
# or point at a local/self-hosted OpenAI-compatible endpoint (Ollama, vLLM, LM Studio)
```

A fresh install runs fully without a model — detection, correlation, UEBA, SOAR, and
IOC matching are all deterministic and need no LLM. See `docs/AI_MODEL_GUIDE.md`.

### ClickHouse (log storage tier)

The Docker stacks (root `docker-compose.yml` **and** `deploy/docker-compose.yml`) now
include a ClickHouse service for the cold/warm log-storage tier and high-volume
analytics (targeting 500k+ EPS). It is wired automatically — the app connects on boot
(`CLICKHOUSE_URL=http://clickhouse:8123`), **auto-creates its own schema**, and needs
only `CLICKHOUSE_PASSWORD` set in `.env`.

ClickHouse is **optional**: with `CLICKHOUSE_URL` unset the platform runs entirely on
PostgreSQL for every tier (fine for lab/small deployments). When it is off, the System
Health page now shows ClickHouse as *Disabled — cold-tier storage OFF* rather than a
misleading green "OK", so operators can tell at a glance whether the cold tier is live.

### Demo data (optional)

To populate a new tenant with realistic offenses, UEBA anomalies, IOCs, and SOAR
execution history for a walkthrough, an admin can click **Load Demo Data** in the UI
(or `POST /api/demo/seed` with an admin session). It is never seeded automatically, so
a production tenant shows only real ingested data.

### Updating ExSIEM itself

Run the helper from the install directory. With no `--source` it clones `main`
from GitHub into a root-owned staging directory (hooks off) and installs from
there:

```bash
cd /opt/exsiem && sudo exsiem-update
```

#### Upgrading a server installed from the private beta (`ExSIEM-fixed`)

**Every server installed from `ExSIEM/ExSIEM-fixed` should upgrade now.** That
private beta repository was deleted on 2026-12-10; `ExSIEM/ExSIEM` is the only
source. A server installed from the beta repository has an updater that still
fetches from it, so plain `sudo exsiem-update` has nothing to fetch, and it
receives no fixes until it is moved over once.

**Installed with `install.sh`** — update once from a clone of this repository:

```bash
sudo git clone --depth 1 https://github.com/ExSIEM/ExSIEM.git /root/ExSIEM-latest
cd /opt/exsiem && sudo exsiem-update --source /root/ExSIEM-latest
```

This is an ordinary update: a rollback point first, `.env`, the database,
uploads and custom content kept, the schema migrated additively. It also
regenerates `exsiem-update` from the new source, so every later update is plain
`sudo exsiem-update` against `ExSIEM/ExSIEM`.

**Running under Docker Compose** — keep the data by keeping the project name.
Compose names its volumes after the project, and the project after the folder
the stack was started from: a beta stack started in `~/ExSIEM-fixed` keeps its
database in `exsiem-fixed_postgres_data`. A new clone in a folder with another
name would start a new, empty stack beside it — nothing lost, but nothing
there either. So find the old name first and give it to the new clone:

```bash
docker volume ls --format '{{.Name}}' | grep _postgres_data     # e.g. exsiem-fixed_postgres_data
git clone --depth 1 https://github.com/ExSIEM/ExSIEM.git ~/ExSIEM
cp ~/ExSIEM-fixed/.env ~/ExSIEM/.env                            # the settings, unchanged
echo 'COMPOSE_PROJECT_NAME=exsiem-fixed' >> ~/ExSIEM/.env        # the part before _postgres_data
(cd ~/ExSIEM-fixed && docker compose down)                       # stops the old containers; volumes stay
cd ~/ExSIEM && docker compose up -d --build
```

For the production stack in `deploy/`, do the same in the `deploy/` folders
(its `.env` lives there, and its project is usually `deploy`), with the same
`-f` files you started it with. Never add `-v` to `docker compose down`: that
deletes the volumes. The old folder can stay until the new stack is confirmed;
starting it again rolls back.

**A host that cannot reach GitHub** (air-gapped, or installed with `--offline`,
where the helper makes no network call and requires a tree) takes the new release
from a copy:

1. **Get the new release** — `git pull` in a clone, or **Code → Download ZIP** on
   the repository, copied to the server as GitHub made it, not re-packed
   ([README → Install on Ubuntu](README.md#install-on-ubuntu) says why).
2. **Unpack it beside the old copy and run the helper against it:**

   ```bash
   rm -rf ~/ExSIEM-main && unzip ~/ExSIEM-main.zip -d ~
   cd /opt/exsiem && sudo exsiem-update --source ~/ExSIEM-main
   ```

`exsiem-update` takes a rollback point first, copies the new code over the install
with `.env`, the database, uploads and your custom content left alone, reinstalls
dependencies, rebuilds, migrates the database additively, rebuilds the Windows
agent executable for the new agent version, restarts, waits for the new process
to answer healthy, and regenerates itself from the source it just installed. The
version it prints at the end is the one it installed, read from `VERSION` once
the new process is up — the public health endpoint no longer discloses a version,
so that is the honest claim.

**See the schema push before it runs.** An upgrade no longer rebuilds the
indexes it already has (it keeps every index that exists and rebuilds only one
whose definition changed), but a push can still stop on a statement that should
never have been issued, so read it first:

```bash
cd /opt/exsiem && npx tsx tools/schema-push-plan.ts
```

It prints every statement `drizzle-kit push` would run, in order, with removals
flagged, and executes none of them. `DROP INDEX` lines are marked `--`:
drizzle-kit lists them and the migration does not run them. A
`DROP CONSTRAINT` on a primary key, a `DROP SEQUENCE` or a `DROP TABLE` is a
defect to report before upgrading: the first two stop the push with a database
error, and the 2.1405.0 upgrade stopped on each in turn. Run it from the source
you are about to install (the clone after `git pull`, with `npm ci` done there,
and `DATABASE_URL` from `/opt/exsiem/.env`) to see what *that* version would do.
The migration step prints the same list before it executes, and when drizzle-kit
swallows a database error (it prints the error and exits 0) the step fails and
records nothing, so the next run pushes again.

**Start it from the install directory.** The helper runs its npm steps as the
service user in the current directory. A helper generated before October 2026
never changed into the install tree, so started from `~/Downloads` it ran
`npm ci`, `npm run build` and `npm run db:migrate` there, as an account that
cannot read it (`EACCES … Downloads/package.json`), and the message that should
then have named the rollback command died with `TS: unbound variable`; the Update
button's path unit started it from `/`, with the same result. Current helpers
change directory themselves, but a helper only replaces itself after a
*successful* update — so the `cd` is what gets an older server through its first
one, and it is harmless after.

**Rolling back.** `sudo exsiem-rollback <timestamp>` (the timestamp is printed
at the end of each run) restores the previous release's code from the archive the
update took before it changed anything, restores `.env` and rebuilds — no network.
A rollback point from an older helper has no archive; then it clones the recorded
commit from GitHub (never on an `--offline` host), and if it cannot, it stops with
nothing changed — run the update again with that release's tree instead.

**It also replaces itself.** `exsiem-update` is generated by `install.sh` at
install time, so until 2.1276.0 it was frozen at whatever version of `install.sh`
you last ran: improvements to the *update path* never reached a server that was
already installed. It now regenerates itself and `exsiem-rollback` from the
source it just pulled, and says so if that fails. A server installed before this
needs **one** `bash install.sh` re-run to pick it up — re-running the installer
is safe and preserves the database and `.env` — after which updates are enough.

### Updating a fleet after it is deployed

Nothing to redeploy. The Agents page counts the agents behind this server's
runtime and updates them on command: **Update** on the outdated count, **Update
selected**, or a single endpoint from its Active Response dialog. Agents offline
at the time pick it up when they return, within 24 hours.

Each agent verifies the upgrade itself — signed manifest, sha256 per file,
all-or-nothing swap, rollback copy, restart. A Windows agent installed as
`ExSIEMAgent.exe` replaces its **executable**, which the server builds and
caches; `install.sh` and `exsiem-update` build it for you, and without it those
agents are correctly told there is nothing to upgrade to:

```bash
cd /opt/exsiem && npm run agent:exe    # only if the install/update could not
```

Two switches, and they are not the same question:

| Setting | Default | What it allows |
|---|---|---|
| `enableRemoteUpgrade` | **on** | An admin pressing **Update agent** in the console. |
| `enableAutoUpgrade` | off | The agent upgrading itself on a timer, unattended. |

Neither weakens verification: an operator-issued update skips the timer, never a
check, and both refuse a manifest they cannot verify. For end-to-end
authenticity set `AGENT_MANIFEST_SIGNING_KEY` on the server and give agents that
value as `UPDATE_VERIFY_TOKEN` — see [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

### Rolling agents out to a fleet

**Step 0 — nothing, for the Windows `.exe`.** `ExSIEMAgent.exe` is built by your
own server on demand: it fetches the official Windows `node.exe` from
`nodejs.org`, verifies it against the published `SHASUMS256.txt`, caches it under
`node-dist/`, and injects the agent into it. No Windows machine, no `msitools`,
no GitHub Release asset. The first download takes about 15 seconds; later ones
about 12.

For an **air-gapped** server, pre-seed that cache once from a host with internet —
the same command that seeds the endpoint Node runtime already fetches what the
`.exe` build needs:

```bash
bash tools/fetch-node-dist.sh    # caches node-<version>-win-x64.zip + SHASUMS256.txt under node-dist/
```

**Step 0b — only if you need the MSI** (GPO/SCCM rollouts that require an
`.msi`). That package *is* built by CI, attached to each GitHub Release and
copied to the public release repository `Arkus626/EXSIEM-Agents`, and the
server cannot build it. `install.sh` installs `msitools` with the other base
tools and both `install.sh` and `exsiem-update` fetch the package for you on an
internet-connected host, so an ordinary install or upgrade needs none of the
commands below. They are the fallback for an air-gapped host, or a repair.

**Until CI has published a signed MSI there** (it needs your code-signing
certificate — see the signing note below), `install.sh`/`exsiem-update` report
it as *not published yet* and the Agents page serves the `.exe` (Step 0). The
fetch needs no token: the release repository is public, and the source
repository's releases are never downloaded from.

```bash
bash tools/fetch-agent-msi.sh                        # from the public release repository
bash tools/fetch-agent-msi.sh --from ./ExSIEMAgent-1.29.7.msi   # air-gapped: a file you carried in
sudo apt install msitools                            # only if the updater could not
systemctl restart exsiem
```

Downloading a per-agent installer once per endpoint does not scale past a few
dozen machines: each download carries a different key and rotates the previous
one, so there is no single artifact to hand a deployment system.

For anything larger, mint an **enrollment token** and deploy one artifact
everywhere. Each endpoint exchanges the shared token for its own unique key on
first boot and drops the token from its config.

```bash
# 1. Mint a token (admin session). The plaintext is shown ONCE and never stored.
curl -X POST https://siem.example.com/api/agent-enrollment-tokens \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer <admin-key>' \
  -d '{"name":"Corp laptops","expiresInDays":14,"maxUses":2000,
       "defaultGroupId":"<group-uuid>"}'

# 2. Windows: download the .exe FROM THE TOKEN on the Agents page. One file,
#    the shared token inside, no arguments and no installer framework — push it
#    from a share, a login script, Intune or SCCM. Sign it with your certificate
#    first if your fleet requires that.
\\fileshare\ExSIEMAgent.exe

# 2a. Where an .msi is mandatory (GPO), the same token goes on the msiexec line.
#     ExSIEMAgent.msi comes from https://<your-server>/downloads/agent/ExSIEMAgent.msi
#     once the server has cached it (step 0b above).
msiexec /i ExSIEMAgent.msi /qn \
  EXSIEM_URL=https://siem.example.com EXSIEM_ENROLL_TOKEN=exse_xxxxxxxx…
#     A self-signed or private-CA server: the agent never reads the Windows
#     certificate store, so add its CA (base64 DER) — the .exe from step 2 and
#     every per-agent download carry it already:
#       EXSIEM_SERVER_CA=$(openssl x509 -in ca.pem -outform der | base64 -w0)

# 2b. Linux endpoints — one line, same token, nothing to download first.
curl -fsSL https://siem.example.com/install-agent.sh | sudo bash -s -- --token exse_xxxxxxxx…

#     Or via environment, for cloud-init / Ansible / a golden image. Name each
#     variable across sudo — sudo -E is ignored by sudo-rs, the default sudo
#     since Ubuntu 25.10, and the token would never reach the installer:
#     EXSIEM_ENROLL_TOKEN=exse_... EXSIEM_URL=https://siem.example.com \
#       bash -c 'curl -fsSL "$EXSIEM_URL/install-agent.sh" | sudo env EXSIEM_ENROLL_TOKEN="$EXSIEM_ENROLL_TOKEN" EXSIEM_URL="$EXSIEM_URL" bash'

# 3. Revoke when the rollout is done — do not wait for the expiry.
curl -X DELETE https://siem.example.com/api/agent-enrollment-tokens/<id> \
  -H 'Authorization: Bearer <admin-key>'
```

Set `defaultGroupId` to a group whose config template has the capabilities you
want. Agent capabilities are all off by default, so without it the fleet enrolls
successfully and then reports nothing.

Scope `maxUses` to the size of the rollout and `expiresInDays` to its duration.
Both bound what a token is worth if it leaks out of the deployment package, and
neither can be widened after the fact — mint a new token instead.

**Re-imaging or reinstalling a machine.** One hostname, one agent: while an agent
of the tenant holds a hostname — online or not — a new enrolment under it is
refused (409 `hostname_in_use`), so a token holder cannot take over a host's
containment by enrolling its name while it is switched off. Before re-imaging,
**Revoke** the old agent on the Agents page (or **Uninstall & remove** it, or
**Delete record** once the machine is gone). The reinstalled agent keeps retrying
every 5 minutes and enrols once the old one is retired. Cloned VMs and machines
left on a default name need distinct hostnames. Restarting or upgrading an
installed agent never re-enrols. Details in
[README → Deploying to a fleet](README.md#deploying-to-a-fleet--one-token-one-artifact).

The MSI is produced by `.github/workflows/agent-msi.yml`. It is Authenticode-signed
and timestamped there **only when the repository owner configures the
organisation's certificate** — secrets `MSI_SIGNING_PFX_BASE64` and
`MSI_SIGNING_PFX_PASSWORD`, repository variable `MSI_SIGNING_SUBJECT` (the
workflow header explains each). Otherwise it is **unsigned**, the build's job
summary says so, and you must sign it with your own certificate before deploying
or SmartScreen and application allowlisting will block it. Either way, set
`EXSIEM_MSI_EXPECTED_SIGNER=<certificate CN>` on the server so
`tools/fetch-agent-msi.sh` refuses a package signed by anyone else — the `.sha256`
sidecar comes from the same release and proves integrity, not origin (see
docs/CONFIGURATION.md → Windows Agent MSI).

## Pre-Deployment Checklist

- [ ] VM with Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS — or, for the `install.sh` path, Red Hat Enterprise Linux, Rocky Linux or AlmaLinux 9 or 10 ([what differs there](README.md#install-on-red-hat-enterprise-linux-rocky-linux-and-almalinux): `dnf`, firewalld, SELinux enforcing, no TimescaleDB; the manual steps in this guide are the Ubuntu ones) (minimum 4GB RAM, 20GB storage, plus about 0.8GB of PostgreSQL for the vulnerability starter set the install downloads by default — about 1GB on the wire, 0.8GB of temporary space while Ubuntu downloads — and none of it if you set `OSV_MIRROR_ENABLED=false`: [sizes](docs/CONFIGURATION.md#the-local-vulnerability-data-mirror)) — the only releases `install.sh` accepts. 24.04 is fully tested; 26.04 was verified against its PostgreSQL 18 (see [docs/UBUNTU_24_COMPATIBILITY.md](docs/UBUNTU_24_COMPATIBILITY.md))
- [ ] Domain name pointing to your VM
- [ ] SSL certificate (Let's Encrypt recommended)
- [ ] PostgreSQL database access
- [ ] SendGrid account (optional, for email alerts)
- [ ] OpenAI API key (optional, for AI features)

## Step 1: Server Preparation

### Update System
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y curl wget git nginx certbot python3-certbot-nginx
```

### Install Node.js 22 LTS (Ubuntu 22.04 / 24.04 / 26.04)

The npm scripts (`npm start`, `npm run dev`, `npm test`) pass `--env-file-if-exists`,
which Node added in 22.9 — Node 20 exits with "bad option". ExSIEM requires **22.20+**,
the first Node 22 on OpenSSL 3.5, whose TLS offers post-quantum key exchange
([docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md)). `install.sh` installs
Node 22 itself (signed keyring, SHA256-verified tarball fallback); do this by hand
only for a manual install.

```bash
curl -fsSL https://deb.nodesource.com/setup_22.x -o /tmp/nodesource_setup.sh
less /tmp/nodesource_setup.sh   # read it before running it as root
sudo -E bash /tmp/nodesource_setup.sh
sudo apt install -y nodejs
```

### Install PostgreSQL
```bash
sudo apt install -y postgresql postgresql-contrib
sudo systemctl start postgresql
sudo systemctl enable postgresql
```

## Step 2: Database Setup

### Create Database and User
```bash
sudo -u postgres psql
```

```sql
CREATE USER exsiem_user WITH PASSWORD 'your_secure_password_here';
-- OWNER matters: on PostgreSQL 15+ (16 on Ubuntu 24.04, 18 on 26.04) a non-owner cannot
-- create tables in the public schema, so `npm run db:push` would fail with "permission denied".
CREATE DATABASE exsiem OWNER exsiem_user;
\q
```

### Test Database Connection
```bash
psql -h localhost -U exsiem_user -d exsiem -W
```

## Step 3: Application Deployment

### Clone Repository
```bash
cd /opt
sudo git clone <your-repository-url> exsiem
sudo chown -R $USER:$USER /opt/exsiem
cd exsiem
```

### Install Dependencies
```bash
npm install
```

**Using pnpm instead?** `pnpm install --frozen-lockfile` is supported and needs no manual `pnpm approve-builds` step, on a pnpm satisfying `engines.pnpm` in `package.json` — a bounded range, and CI runs this exact install under every major in it, currently 10 and 11 (pnpm enforces the range and tells you to upgrade otherwise): the dependency build-script policy (`strictDepBuilds` plus an `allowBuilds` map, the one form both majors read) is committed in `pnpm-workspace.yaml`, which approves `bcrypt`, `bufferutil` and `esbuild` and explicitly refuses `es5-ext` and `puppeteer`. See GETTING_STARTED.md → "Installing with pnpm" for the reasoning behind each entry.

### Configure Environment
```bash
cp .env.example .env
```

Edit `.env` with your production values:
```bash
sudo nano .env
```

Essential production configuration:
```env
DATABASE_URL=postgresql://exsiem_user:your_secure_password_here@localhost:5432/exsiem
SESSION_SECRET=generate_a_secure_random_string_here          # openssl rand -base64 64
FIELD_ENCRYPTION_KEY=generate_a_separate_random_string_here  # openssl rand -base64 32
PUBLIC_BASE_URL=https://siem.yourdomain.com
BACKUP_DIR=/var/lib/exsiem/backups          # create it 0700 for the service user first (GETTING_STARTED.md, step 3b)
NODE_ENV=production
# Optional SSO — leave these unset to use the built-in login. A non-empty OIDC_DOMAINS switches OIDC on.
# OIDC_CLIENT_ID=your-oidc-client-id
# ISSUER_URL=https://login.example.com
# OIDC_DOMAINS=yourdomain.com
```

- **`FIELD_ENCRYPTION_KEY`** anchors stored-credential encryption, forensic-export
  signatures, signed agent actions and the audit seal chain. It must be its own key:
  in production the server refuses to start when it is unset or equal to
  `SESSION_SECRET` (one shared key would let a session-secret rotation invalidate
  every forensic signature and audit seal).
- **`PUBLIC_BASE_URL`** is the address other devices reach this instance at, used for
  the mobile install QR code and for the callback address baked into every endpoint
  installer. Behind a reverse proxy it should be the public HTTPS URL, not the app's
  own port. Unset, ExSIEM resolves an address per download — the one you are browsing
  at when another machine could dial it, otherwise this host's DNS name or LAN address
  — and never a loopback one; but that answer follows whichever interface it finds, so
  a multi-homed or multi-NIC host should set this explicitly. The Agents page shows the
  address before you download and lets you change it for a single installer.

Both are detailed in **[docs/CONFIGURATION.md](docs/CONFIGURATION.md)**.

### Initialize Database
```bash
npm run db:push
```

### Build Application
```bash
npm run build
```

## Step 4: Process Management with PM2

### Install PM2
```bash
sudo npm install -g pm2
```

### Start Application
```bash
pm2 start ecosystem.config.cjs   # runs the build from the step above (dist/index.js) with .env
pm2 save
pm2 startup
```

Follow the instructions from `pm2 startup` to enable auto-start on boot.

### Monitor Application
```bash
pm2 status
pm2 logs exsiem
pm2 monit
```

## Step 5: Nginx Configuration

### Create Nginx Site Configuration
```bash
sudo nano /etc/nginx/sites-available/exsiem
```

```nginx
server {
    listen 80;
    server_name yourdomain.com www.yourdomain.com;

    location / {
        proxy_pass http://localhost:5000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_cache_bypass $http_upgrade;
        proxy_read_timeout 86400;
    }

    # Security headers
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-XSS-Protection "1; mode=block" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer-when-downgrade" always;
    add_header Content-Security-Policy "default-src 'self' http: https: data: blob: 'unsafe-inline'" always;
}
```

### Enable Site
```bash
sudo ln -s /etc/nginx/sites-available/exsiem /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl reload nginx
```

## Step 6: SSL Certificate Setup

### Install SSL Certificate with Let's Encrypt
Easiest: **System → Certificates → Let's Encrypt** in the console — it asks Let's
Encrypt, installs the certificate into nginx and renews it. Or with certbot, which
manages the certificate outside ExSIEM:
```bash
sudo certbot --nginx -d yourdomain.com -d www.yourdomain.com
```

### Test SSL Renewal
```bash
sudo certbot renew --dry-run
```

## Step 7: Firewall Configuration

### Configure UFW
```bash
sudo ufw allow ssh
sudo ufw allow 'Nginx Full'
sudo ufw --force enable
sudo ufw status
```

The installer opens syslog's 5514 itself. It opens Beats' 5044 only when run with
`--enable-beats`: a fresh `.env` is written with `BEATS_ENABLED=false`, because that
listener accepts events from any sender until `BEATS_SHARED_TOKEN`,
`BEATS_TLS_CLIENT_CA` or `BEATS_REQUIRE_SOURCE_MATCH` is set. Turn it on with one of
those (`BEATS_ENABLED=true`, then `ufw allow from <shipper-cidr> to any port 5044`);
an upgrade keeps the value your `.env` already has, and does not open 5044 for it
(it warns when no rule admits the port). A re-run that leaves Beats off closes the
5044 an earlier `--enable-beats` opened — that rule only, never one you added
([details](docs/CONFIGURATION.md#beats-lumberjack-receiver)).

## Step 8: Security Hardening

### Create Logs Directory
```bash
mkdir -p /opt/exsiem/logs
```

### Set Up Log Rotation
```bash
sudo nano /etc/logrotate.d/exsiem
```

```
/opt/exsiem/logs/*.log {
    daily
    missingok
    rotate 52
    compress
    delaycompress
    notifempty
    create 644 $USER $USER
    postrotate
        pm2 reload exsiem
    endscript
}
```

### Database Security
```bash
sudo nano /etc/postgresql/16/main/postgresql.conf   # 16 on Ubuntu 24.04, 18 on 26.04
```

Ensure these settings:
```
listen_addresses = 'localhost'
ssl = on
```

```bash
sudo systemctl restart postgresql
```

## Step 9: Monitoring Setup

### System Monitoring Script
```bash
sudo nano /opt/exsiem/monitor.sh
```

```bash
#!/bin/bash
# Basic health check script

LOG_FILE="/opt/exsiem/logs/health.log"
DATE=$(date '+%Y-%m-%d %H:%M:%S')

# Check if application is running
if pm2 status exsiem | grep -q "online"; then
    echo "[$DATE] Application: HEALTHY" >> $LOG_FILE
else
    echo "[$DATE] Application: DOWN - Restarting..." >> $LOG_FILE
    pm2 restart exsiem
fi

# Check database connectivity
if pg_isready -h localhost -p 5432 -U exsiem_user > /dev/null 2>&1; then
    echo "[$DATE] Database: HEALTHY" >> $LOG_FILE
else
    echo "[$DATE] Database: CONNECTION FAILED" >> $LOG_FILE
fi

# Check disk space
DISK_USAGE=$(df / | awk 'NR==2 {print $5}' | sed 's/%//')
if [ $DISK_USAGE -gt 85 ]; then
    echo "[$DATE] Disk: WARNING - Usage at ${DISK_USAGE}%" >> $LOG_FILE
fi
```

```bash
chmod +x /opt/exsiem/monitor.sh
```

### Add to Cron
```bash
crontab -e
```

Add:
```
*/5 * * * * /opt/exsiem/monitor.sh
```

## Step 10: Backup Strategy

The **Backup & Recovery** dashboard's backups are tenant-scoped *application
exports* of a fixed table list (users, roles, API keys, connectors, offenses,
alerts, rules, IOCs, playbooks, compliance reports, login and audit events, IP
rules). They are not a disaster-recovery image: they do not contain the audit
checkpoints that seal the audit trail (or the key that signs them), the tenant
hierarchy, configuration outside that list, raw or cold logs, or any key
material, and a backup missing a table fails rather than completing. Each
archive and create response carries a `recoveryScope` manifest saying so.

What a secure archive does carry towards recovery, and what restore does with
it: the tenant's content opt-outs are restored with its rows. The signatures of
the audit checkpoints that sealed its audit events are carried, and an event
keeps its seal mark only where this deployment still holds that same signed
checkpoint (the original history then verifies again); otherwise the mark is
cleared and the live sealer re-seals the event, and the restore response's
`recovery.warnings` says how many. The tenant's parent and child links are
carried and compared but never written — moving a tenant is superadmin-only, so
a superadmin re-applies them with `PUT /api/tenant-hierarchy/:id/parent`.
Fingerprints (never the keys) of `FIELD_ENCRYPTION_KEY`, the audit signing key
and the cold keyring ids are compared, and a mismatch is named in the
response.

### Whole-deployment recovery (`exsiem-recovery`)

Recovering a *deployment* — a lost host, a corrupted database, a move to new
hardware — needs more than any tenant export: the whole PostgreSQL database
(including `audit_checkpoints`, the tenant hierarchy and every configuration
table), the cold-storage directory, and the keys without which neither can be
read or verified (`FIELD_ENCRYPTION_KEY`, `SESSION_SECRET`, the cold master key
and the retired keys in `EXSIEM_COLD_MASTER_KEY_RING`, the TLS material and the
cluster PKI). `install.sh` installs one helper that captures and restores all of
it, `/usr/local/bin/exsiem-recovery`; `exsiem-update` keeps it current.

```bash
# A recovery secret: a key file (or --passphrase-file with a ≥12-character line).
# Keep a copy OFF this host — an archive cannot be opened without it.
sudo sh -c 'umask 077; openssl rand -out /root/exsiem-recovery.key 64'

# Capture. --offline stops the service for a quiescent point (recommended
# before a migration); without it the capture is online.
sudo exsiem-recovery backup --key-file /root/exsiem-recovery.key [--out DIR] [--offline]

# Check an archive: decrypt + manifest; --drill also restores it into a scratch
# database and directory, verifies them, and removes them again.
sudo exsiem-recovery verify /opt/exsiem-backup/exsiem-deployment-<ts>.exsiem-dr --drill --key-file …

# Restore (on a new host: run install.sh first, then this).
sudo exsiem-recovery restore /path/exsiem-deployment-<ts>.exsiem-dr --key-file … [--overwrite-live]
```

**What an archive is.** One file, `exsiem-deployment-<ts>.exsiem-dr`, encrypted
with gpg (AES-256, integrity-protected) under the secret, owner-only, with an
`.sha256` sidecar. Inside: `MANIFEST` (ExSIEM version, source host, the row count
of every table taken in the *same snapshot* as the dump, the result of an audit
chain verification at capture time, and a SHA-256 for every member), the
`pg_dump` custom-format dump, `.env`, the `EXSIEM_COLD_MASTER_KEY_FILE` key,
and tars of the cold directory (`COLD_STORAGE_PATH`), `/etc/exsiem` (without the
installer's own host records), `cluster-tls/` and `uploads/`. Archives go to the
root-only `/opt/exsiem-backup` by default; copy the archive and its `.sha256`
off the host. `gpg --decrypt` opens one by hand if the helper is ever unavailable.

**What it does not hold**, and says so in the manifest and on screen: ClickHouse
(use ClickHouse's own `BACKUP`), objects in remote buckets (S3/GCS/Azure/MinIO —
the archive carries their references and the encrypted bucket credentials, the
objects stay in the bucket), a local bucket directory outside the cold directory,
and any file an `.env` setting names outside `/etc/exsiem` and the cluster PKI.
Database roles and grants are not carried: the restore runs `pg_restore
--no-owner --no-privileges`, so the restored objects belong to the target's
application role.

**What restore does, in order.** Nothing outside its staging area is touched
until every check before the swap has passed:

1. The `.sha256` sidecar (when present) and decryption — a wrong secret or a
   corrupt archive stops here (exit 3).
2. The manifest: every member present, matching its checksum, nothing unlisted (exit 3).
3. A live target — a database that already holds tables, or a running service —
   is refused without `--overwrite-live` (exit 4). An archive from a newer ExSIEM
   than the one installed is refused (`--allow-version-mismatch` overrides); an
   older one is restored and you run `npm run db:migrate` afterwards.
4. The dump is restored into a new database `<db>_dr_staging_<ts>` and the cold
   directory unpacked beside the live one; every table's row count must equal
   the manifest's.
5. `tools/deployment-recovery-verify.ts`, run as the service account against
   the staged copy with the archive's keys: **every** audit checkpoint is
   re-derived and its signature checked, and every local cold object is read,
   size-checked and — when encrypted — decrypted under the restored keyring
   (including retired keys). Any failure: exit 5, the live install untouched.
6. Only then: the service is stopped, the live database renamed to
   `<db>_dr_previous_<ts>` and the staged one renamed into place; `.env` (the
   archive's secrets, **this host's `DATABASE_URL`**), the cold directory, the
   key file, `/etc/exsiem`, the PKI and uploads are swapped in. What was
   replaced is kept: the old database under that name, the old cold directory
   as `<cold>.pre-recovery-<ts>`, and the old files under
   `/opt/exsiem-backup/pre-recovery-<ts>/`.
7. Row counts and the verifier again, in place (exit 6 on failure, with where
   the previous state is), then the service is started and its health checked
   (exit 7 if it does not answer; `--no-start` skips this).

The application role needs `CREATEDB` (or the database must be on this host,
where the helper falls back to the `postgres` superuser) to create the staging
database and rename. Once satisfied, drop `<db>_dr_previous_<ts>` and remove
the `pre-recovery-<ts>` copies; `uninstall.sh` drops any `<db>_dr_*` databases
with the installation's own (honouring `--keep-data`) and keeps archives under
`--keep-backups`.

The nightly `/opt/exsiem-backup/backup.sh` that `install.sh` schedules is a
plaintext `pg_dump` + `.env` + uploads tarball kept 14 days — a quick local
rollback point, not the above: it has no cold tier, no key files, no
encryption and no verification. Schedule `exsiem-recovery backup` for off-host
recovery points, for example in `/etc/cron.d/exsiem-recovery`:
`30 3 * * 0 root /usr/local/bin/exsiem-recovery backup --key-file /root/exsiem-recovery.key --out /mnt/offsite`.

### Database Backup Script
```bash
sudo nano /opt/exsiem/backup.sh
```

```bash
#!/bin/bash
BACKUP_DIR="/opt/exsiem/backups"
DATE=$(date +%Y%m%d_%H%M%S)
mkdir -p $BACKUP_DIR

# Database backup
pg_dump -h localhost -U exsiem_user exsiem > $BACKUP_DIR/db_backup_$DATE.sql

# Keep only last 7 days of backups
find $BACKUP_DIR -name "db_backup_*.sql" -mtime +7 -delete

echo "Backup completed: $DATE"
```

```bash
chmod +x /opt/exsiem/backup.sh
```

### Schedule Daily Backups
```bash
crontab -e
```

Add:
```
0 2 * * * /opt/exsiem/backup.sh
```

## Step 11: Post-Deployment Verification

### Test Application
1. Visit `https://yourdomain.com`
2. Verify login functionality
3. Test file upload
4. Check the security dashboard at `/security-dashboard`
5. Verify all API endpoints respond correctly

### Monitor Logs
```bash
# Application logs
pm2 logs exsiem

# Nginx access logs
sudo tail -f /var/log/nginx/access.log

# System logs
sudo tail -f /var/log/syslog
```

### Performance Testing
```bash
# Test response time
curl -o /dev/null -s -w "total %{time_total}s  first byte %{time_starttransfer}s\n" "https://yourdomain.com"

# Memory usage
pm2 monit
```

### High-EPS ingest (staging-table mode)

When senders are being held back by index maintenance on `security_logs`
(bursts, many agents flushing at once), enable staging-table ingest in `.env`:

```bash
SYSLOG_STAGING_TABLE=true
```

COPY then lands in an index-free, write-ahead-logged staging table and a background
drain moves rows into the indexed `security_logs` table. Measured on one
4-vCPU host (BENCHMARKS.md §2): COPY accepts **41–43k rows/s** into staging
against 6.9–7.6k on the direct path, so a 100k-row burst is taken in 2.4 s
instead of 13 s — but the drain then pays the index maintenance the COPY
skipped, at the direct path's rate, so **end to end the mode persisted
3.9–6.7k EPS on that host, no more than the default path**. What it buys is
burst absorption and sender latency, not a higher sustained ceiling; that
ceiling is the indexed table, and scaling it means a faster disk, fewer
indexes, or more database. (Those figures were measured while the staging
table was still unlogged; logged, the same 100,000-row load took 468 ms
against 240 ms, and 9,512 ms into the indexed table.) Nothing accepted is lost
if PostgreSQL crashes: the staging table is write-ahead logged, and the drain
moves rows in one transaction. The trade-off that remains: new rows become
query-visible after a short drain lag (≤ ~1s at defaults). Tuning knobs and
the full durability contract:
`docs/CONFIGURATION.md` → "High-Throughput Ingest".

## Troubleshooting

A pause at a package step during `install.sh` on a fresh server is the installer
waiting for the system's automatic updates to release the package lock — see
[GETTING_STARTED.md](GETTING_STARTED.md#the-installer-pauses-at-a-package-step-on-a-fresh-server).

### Database encoding

**System Health → "Database is SQL_ASCII"** (or "folds only ASCII case") means
PostgreSQL cannot fold the case of non-ASCII letters in this database, so a
case-insensitive search for an accented or non-Latin term can miss events that
contain it. It happens to an install made, before this check existed, on a
Debian or Ubuntu server with no system locale set: the PostgreSQL cluster took
`SQL_ASCII` from the environment and the database inherited it. `install.sh`
now creates the database as `UTF8` / `C.UTF-8` whatever the cluster's default.

An existing database cannot change encoding in place. Move it to a new one
(names are the installer's defaults; yours are in `.env`'s `DATABASE_URL`):

```bash
sudo exsiem-recovery backup --out /var/backups/exsiem   # a full backup first
sudo systemctl stop exsiem
sudo -u postgres pg_dump -Fc -d exsiem_db -f /tmp/exsiem.dump
sudo -u postgres psql -c "CREATE DATABASE exsiem_utf8 OWNER exsiem_user ENCODING 'UTF8' LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8' TEMPLATE template0"
sudo -u postgres pg_restore --no-owner --role=exsiem_user -d exsiem_utf8 /tmp/exsiem.dump
# point DATABASE_URL in .env at exsiem_utf8, then:
sudo systemctl start exsiem
```

If `pg_restore` reports `invalid byte sequence for encoding "UTF8"`, some text
was stored that is not valid UTF-8; nothing has changed on the live database —
keep using it and ask for help with the rows named in the error. (`exsiem-recovery
restore` deliberately recreates a backup in the encoding it was taken in, so it
does not convert.)

### Locked out of an admin account (`exsiem-reset-password`)

You can reach the sign-in page but cannot sign in: a forgotten password, or
**too many attempts** locked the account, and there is no passkey and no other
admin to reset it from **Users**. Reset it from the server's shell. Nothing is
reinstalled or restarted, **log ingestion carries on**, and no other account
or data changes.

1. **Find the account.** On the ExSIEM server:

   ```bash
   sudo exsiem-reset-password --list
   ```

   It lists every account with its role and state (`LOCKED`, `deactivated`,
   `sso-only`, `mfa`).

2. **Reset it.**

   ```bash
   sudo exsiem-reset-password admin@example.com
   ```

   It asks for the new password twice and shows nothing as you type. The
   password is checked against the same rules as the app (at least 8
   characters, not a well-known breached password, not your name or email).

3. **Sign in** with the new password. The command has already:
   - cleared the failed-attempt counter and the lockout;
   - signed that account out of every browser it was still signed in on;
   - recorded a high-severity `password_reset` event in the security audit
     log.

4. **So it cannot happen again:** enrol a passkey or an authenticator app
   (user menu → **Two-Factor Auth**) and give a second person an admin
   account.

**Docker:**

```bash
docker compose exec exsiem exsiem-reset-password admin@example.com
```

Run it from the directory with your `docker-compose.yml`.

**`exsiem-reset-password: command not found`** means the server's build
predates the command. Update first. Updating needs no one signed in:

```bash
cd /opt/exsiem && sudo exsiem-update
```

A server installed from the former private repository `ExSIEM/ExSIEM-fixed`
cannot fetch with plain `sudo exsiem-update`: upgrade it from a clone as in
[Upgrading a server installed from the private beta](#upgrading-a-server-installed-from-the-private-beta-exsiem-fixed).

Then run step 2. (See [Updating ExSIEM itself](#updating-exsiem-itself) for
everything an update does.)

**What it will not do:**
- Give a password to an account that signs in through single sign-on.
  Reset those in your identity provider.
- Turn MFA off. If the account uses an authenticator app, sign-in still asks
  for a code; use a backup code if the app is lost.
- Reactivate a **deactivated** account. It says so, and sign-in stays
  refused until an admin reactivates it from **Users**.

To automate it, pipe the password in (`--password-stdin`), so it never appears
on the command line or in shell history.

### Common Issues

1. **Application Won't Start**
   ```bash
   pm2 logs exsiem
   npm run dev  # Test in development mode
   ```

2. **Database Connection Failed**
   ```bash
   psql -h localhost -U exsiem_user -d exsiem -W
   sudo systemctl status postgresql
   ```

3. **SSL Certificate Issues**
   ```bash
   sudo certbot certificates
   sudo nginx -t
   ```

4. **Performance Issues**
   ```bash
   pm2 monit
   htop
   df -h
   ```

### Emergency Procedures

1. **Application Restart**
   ```bash
   pm2 restart exsiem
   ```

2. **Full System Restart**
   ```bash
   sudo systemctl restart nginx
   sudo systemctl restart postgresql
   pm2 resurrect
   ```

3. **Rollback Deployment**
   ```bash
   cd /opt/exsiem
   git checkout previous-commit-hash
   npm install
   npm run build
   pm2 restart exsiem
   ```

## Maintenance

### Regular Tasks
- [ ] Weekly: Review security logs and metrics
- [ ] Monthly: Update system packages
- [ ] Monthly: Review and rotate log files
- [ ] Quarterly: Security audit and penetration testing
- [ ] Annually: SSL certificate renewal (auto with Let's Encrypt)

### Updates
```bash
cd /opt/exsiem
git pull origin main
npm install
npm run db:push           # applies any schema change the release carries
npm run build
pm2 restart exsiem
```

Your ExSIEM platform is now deployed and ready for production use!