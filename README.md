# ExSIEM — Open Source SIEM Platform

> **No license key needed — ever.** ExSIEM is GPLv2 free software with no
> feature gating: every feature works in production on a bare install, from
> source, Docker, or `install.sh`. Register your admin account at `/register`
> and go. The only key ExSIEM issues is an **optional** support-access grant —
> short-lived, unlocking nothing — see [§ Licensing](#licensing) below. (The
> `EXSIEM-SUPPORT-ARKUS626` key referenced in earlier README drafts is **no
> longer accepted** — the license system was refactored to Ed25519-signed
> tokens (`EXS2-…`) and no hardcoded support key exists in the code any more.)

**Version 2.1405.0** | Free & Open Source | Enterprise-Grade Security | **3,888 Log Parsers · 1,322 Detection Rules · 42 Endpoint Agent Rules · 52 SOAR Playbooks** | **[Benchmarks](BENCHMARKS.md)**

ExSIEM is a **free, open-source (GPLv2) SIEM** built on the architecture the next
generation of security platforms is converging on: **storage decoupled from
compute**, with hot search in PostgreSQL, a ClickHouse long-range tier, and a
columnar Parquet cold tier on S3-compatible object storage — so keeping **years
of searchable logs costs dollars, not licenses**. No feature gates, no ingest
pricing, no license key.

**The receipts** ([full methodology + honesty caveats](BENCHMARKS.md), reproducible with one command):

| | Measured |
|---|---|
| Sustained ingest (one node, 4-vCPU container sharing its box with PostgreSQL, zero loss verified) | **7,363 events/s** (~640M events/day; the 2.583.0 VM measured 19,025 — different hardware, see BENCHMARKS.md) |
| Cold-tier footprint (encrypted Parquet, BROTLI) | **41.5 bytes/event · 17.6× compression** |
| Cost of retaining **1 billion events for a month** (S3 list price) | **$0.95** (Glacier IR: $0.17) |
| 95-day investigation across all three tiers (download + decrypt + merge) | **458–661 ms p50** |
| Recent-window search | **15 ms p50** |
| Detection latency, event in → alert queryable (unloaded) | **13.7 ms p50 · 21.6 ms p95**, 150/150 detected |
| Single-event false positives over a benign day | **0.00 %** over 105,100 events, 1,307 rules loaded; threshold rules: 0 of 214 fire |
| 50 analysts working the case queue at once (humanlike pace, 4 vCPU shared with PostgreSQL) | 25 analysts open a case in **28 ms p50 / 81 ms p95**, 50 in 201 / 481 ms; 0 errors; 50 simultaneous "Take next" → 50 distinct cases. The per-tenant API quota that capped this at ~40 analysts is skipped on single-organisation installs and defaults to 10,000/min where tenants share a server |

Writing a spec sheet or an SLA from these? [docs/WHAT-TO-PROMISE.md](docs/WHAT-TO-PROMISE.md)
says which of them are properties you can promise on any hardware, which are floors measured
on a weaker box than yours, and what to measure before quoting anything about a GPU.

Need more than ~25k EPS on one node? `SYSLOG_STAGING_TABLE=true` switches batch
ingest to an unlogged staging table with a background drain — measured 7.6×
ingest throughput on the same host, at the cost of a bounded crash-loss window
(see `docs/CONFIGURATION.md` → "High-Throughput Ingest" for the contract).

**In the box:** 3,888 log parsers · 1,322 detection rules mapped to MITRE ATT&CK
(1,249 out-of-box · 42 cloud · 31 AI/MCP), of which **1,307 are enabled on a fresh
install** — 15 ship switched off because they need tuning to your environment
before they are anything but noise · plus 42 endpoint agent rules ·
52 SOAR playbooks with a visual builder · 1,068 built-in data fields aligned to
Elastic ECS with Splunk CIM cross-mappings, all queryable in ExQL · **ExNorm**, the
normalized data model — `ip_src`, `src_ip`, `SourceAddress` and `sourceIp` all mean
`source.ip` to search, to the rule engine and at ingest, because one model says so
(see [docs/EXNORM.md](docs/EXNORM.md)) · named
**reference sets** (allow/deny/watch lists) that correlation rules test with
`in_referenceset` / `not_in_referenceset`, ExQL queries with the same operators
(`sourceIp in_referenceset "Known scanners"`), and a **Reference Sets** page
maintains — tune the list, not the rule · one ExQL Boolean grammar
(`NOT` > `AND` > `OR`, nested parentheses) for the search bar and `| where`, answered
the same on every storage tier; a typed query's zero is an exact zero, and widening
it to raw text evidence is an explicit **Broaden to raw evidence** choice
([docs/EXQL_REFERENCE.md](docs/EXQL_REFERENCE.md#boolean-or--and--not)) ·
statistical UEBA (self-baseline **and**
peer-group cohort analysis) · agentic AI triage (bring your own model — local LLMs
supported; when the model does not return a usable write-up the investigation
report is built deterministically from what was actually collected, and is
labelled as such rather than attributed to the model) · a **Dashboard Hub** for
custom dashboards you build by hand or have your configured AI model design from a
prompt (local model or API; falls back to a deterministic generator — and says so —
when no model is configured); every built-in dashboard is listed once, under the
single **DASHBOARD HUB** sidebar section (no tab strip or gallery repeating the same
buttons), and every sidebar section collapses to keep the menu short · multi-tenancy with per-tenant isolation · **per-tenant SAML/OIDC SSO** —
each tenant's stored IdP configuration now drives the login itself, so one install
can serve several organisations each signing in against their own identity provider,
with the tenant taken from the configuration rather than from the request (the
process-wide `SAML_*`/`OIDC_*` env config still works and is unchanged) · **passkeys
(WebAuthn)** for console login — passwordless and phishing-resistant, because the browser
will only sign for this install's real address, so a convincing copy of the login page gets
nothing (pin `WEBAUTHN_RP_ID` before registering any: a passkey is bound to the address it
was created for) · **a tenant's MFA requirement that federated logins cannot skip** —
the policy is enforced on the session, so a SAML/OIDC login into an MFA-required tenant
is admitted only when the IdP's signed assertion says a second factor was used (OIDC
`amr`/`acr`, SAML `AuthnContextClassRef`); otherwise the user steps up with the
authenticator they enrolled here, and a user-verified passkey counts on its own
(`SSO_ACCEPT_UPSTREAM_MFA=false` demands the step-up regardless of what the IdP claims —
see [docs/CONFIGURATION.md → Single sign-on](docs/CONFIGURATION.md#single-sign-on-from-the-environment)) · SCIM 2.0 user
provisioning, so Okta or Entra ID can create, update and deactivate accounts under a
per-tenant role ceiling (`SCIM_ENABLED=true`; see
[docs/USER_MANAGEMENT_GUIDE.md](docs/USER_MANAGEMENT_GUIDE.md#scim-provisioning-okta--entra-id)) ·
Sigma import **and export** (a rule leaves as portable Sigma YAML with a lossless native block, so a library can live in git and come back exactly) · every rule edit, disable, delete and engine auto-disable is an immutable **version** with a field diff and an actor, restorable from the rule list (a deleted rule comes back under its original id) · AES-256-GCM encryption at rest · a 1,609-invariant
security-regression gate run on every change.

**Ingest surfaces:** syslog (UDP/TCP/TLS, with log sources auto-discovered on a
device's first event — point a firewall at the port and it registers itself, and
unlike most SIEMs a badly-parsed row is not forever: stored logs with an unknown
source are re-run through the current parsers by a slow background sweep and
recover their real identity) ·
OTLP over HTTP **and** gRPC · NetFlow
v5/v9 + IPFIX · Kafka/Redpanda · a zero-dependency endpoint agent (Windows/Linux/
macOS/AIX, with eBPF and ETW add-ons) · **Splunk HEC receiver** · **Elastic Beats /
Lumberjack v2** · **server-side file tailing** (configured from the console under Admin → File Watch, with a dry-run that shows which files a pattern matches) · 18 EDR/SaaS pull integrations
(CrowdStrike, SentinelOne, Defender, Okta, Entra, GCP, M365, …) · a
**reported-phishing mailbox** (Microsoft Graph or Gmail, no IMAP — every message a
user forwards to `phishing@` becomes one `email_reported` event with the sender,
the reporter, SPF/DKIM/DMARC verdicts, every link with Safe Links and URL Defense
wrappers unwrapped, and attachment hashes the IOC matcher reads; setup in
[docs/LOG_INGESTION_GUIDE.md](docs/LOG_INGESTION_GUIDE.md#reported-phishing-mailbox)) ·
**AWS CloudTrail**
(S3 + CloudWatch Logs) · **Azure Event Hub** (via its Kafka endpoint) — and OTLP /
HEC / webhook / CEF / LEEF **egress**, so it can run in shadow mode beside your
current SIEM.

**Threat intelligence you don't have to assemble:** 16 free public feeds ship as a
catalogue — botnet C2 (abuse.ch Feodo, SSLBL), malware distribution (URLhaus,
ThreatFox), attacker reputation (Blocklist.de, CINS, Emerging Threats), hijacked
networks (Spamhaus DROP, FireHOL), phishing (OpenPhish, Phishing Army) and OSINT
(DigitalSide, Botvrij) — with eight enabled on a fresh install across five
independent publishers. Each entry records its publisher, licence, indicator kind
and its **own** confidence, so an alert says who vouched for the indicator and how
much that is worth; a curated C2 list and a high-volume scanner list are not the
same evidence and no longer score the same. Feeds whose licence restricts
commercial use, or that need a free account key, are catalogued but never enabled
for you. Browse them at `GET /api/threat-intel/catalogue`, enable one with
`POST /api/threat-intel/catalogue/:key/enable`
([guide](docs/THREAT_INTELLIGENCE_GUIDE.md#free-feed-catalogue)).

**Response that actually responds:** SOAR containment dispatches to real effectors
in priority order — the endpoint agent's own host firewall (HMAC-signed action
queue), then EDR/identity write-back (CrowdStrike network-contain, Defender
isolate, SentinelOne disconnect, Entra disable, Okta suspend), then the perimeter
firewall (PAN-OS, FortiGate, OPNsense/pfSense). When nothing can enforce an action
it **fails loudly** rather than recording a phantom containment. The **SOAR Quick
Actions** on an alert, offense or case — Block IP, Isolate Host, Disable User — take
that same path and show its answer: what carried the action out, or which effector
is missing (they used to say only "Action failed. Please try again."); taken from a
case, the attempt lands on the case's timeline. Tickets are raised from a case's
Ticket card and files quarantined from an agent's response actions. The 52 out-of-box
playbooks address *your* IdP, WAF and mail gateway by relative path, so point
`SOAR_INTEGRATION_BASE_URL` at the host serving that API before enabling them —
until you do, those steps fail naming the endpoint they wanted instead of
reporting a containment that never happened
([configuration reference](docs/CONFIGURATION.md#soar-integration-endpoints)).
Ticketing is two-way: a Jira issue or ServiceNow incident raised for a case
stays linked to it — the service desk's status changes flow back into the case
through a token-authenticated webhook (or a poll fallback), and resolving the
case posts the resolution to the ticket
([two-way ticketing](docs/CONFIGURATION.md#two-way-ticketing-jira--servicenow)).

**AI playbooks obey the boundary you set:** ask the generator for something
local-only — "do not contact external systems", "no containment", "read-only" —
and that becomes an enforced policy, not a sentence in a prompt. Steps that would
reach outside are removed from the draft and named in the response, and the
boundary is re-checked from the saved playbook on every run, so approval (which
governs *when* a playbook executes) is never mistaken for a control over *what*
it can reach. Set `SOAR_AI_DEFAULT_POLICY=restrictive` if you want requests that
say nothing at all to be deny-by-default too.

**Interop & assurance:** OCSF 1.1 export with real per-class mappings
(Authentication 3002, Network 4001, HTTP 4002, DNS 4003, Process 1007, …, not a
catch-all) · ECS normalization on every ingest path · compliance reporting for
SOC 2 / ISO 27001 / PCI / HIPAA / NIST CSF **with a control→detection-rule
coverage matrix** · data-source-aware ATT&CK coverage that separates *covered*
from **blind** (a rule exists but its telemetry is not arriving), and exports
as a MITRE ATT&CK Navigator layer as well as CSV so the shared picture carries
the same verdict · a rule test
harness with positive **and** negative corpora · a multi-node cluster benchmark
with an automated kill-the-leader failover drill.

## Why ExSIEM exists

ExSIEM is designed and maintained by a SIEM practitioner and threat researcher —
someone who spent years inside the consoles and invoices this project replaces,
watching teams drop log sources to make renewal math work and learning that
"search last quarter" is a budget question before it's a technical one. ExSIEM is
the SIEM I always wished I had in front of me during an investigation: judged on
investigation workflows rather than feature checklists, retention priced like
object storage instead of a license, detection content treated as first-class,
and egress (OTLP/HEC/CEF/LEEF) built so it can run in shadow mode beside your
current SIEM — so you can judge it on behavior, not slides.

**How it gets built:** practitioner-designed, AI-accelerated, adversarially
verified. Development uses AI assistance heavily, under a process most
hand-written software never gets: 500+ adversarially reviewed pull requests, a
1,219-invariant security-regression gate on every change, reproducible published
benchmarks, and a public changelog where every defect found is root-caused in
writing — including the embarrassing ones. Don't take the process on faith
either: the receipts are all in this repo.

**The receipts, most recent first.** Every external audit and internal sweep is
triaged in writing against the code as it stood: each finding is reproduced
before it is touched, fixed with a gate in `tests/`, and the gate is shown to
fail with the defect reintroduced. Findings that do not reproduce are recorded
as not reproducing, with the evidence.

| Document | What it covers |
|---|---|
| [V17_SECURITY_DEFECT_SWEEP.md](V17_SECURITY_DEFECT_SWEEP.md) | Six-surface internal sweep (September 2026): LDAP broken in production by an ESM interop trap, SSRF/port-scan test endpoints, ingest DoS bounds and auth-before-body, boot-time master-key strength, atomic MFA backup codes, plus what was reviewed and found clean |
| [V16_AUDIT_REMEDIATION.md](V16_AUDIT_REMEDIATION.md) | External codebase scan (September 2026): whole-file backup encryption (format 4.0), 16-byte AES-GCM tags everywhere, dependency advisories, proxy/HSTS/lint hardening, native add-on builds |
| [V15_AUDIT_REMEDIATION.md](V15_AUDIT_REMEDIATION.md) · [V14](V14_AUDIT_REMEDIATION.md) · [V13](V13_AUDIT_REMEDIATION.md) · [V12](V12_AUDIT_TRIAGE.md) · [V11](V11_AUDIT_TRIAGE.md) · [B50](B50_AUDIT_REMEDIATION.md) | Earlier SOC-acceptance and build audits, same method |
| [CHANGELOG.md](CHANGELOG.md) | Every release, every root cause |

## Quick Start

**Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS** (installs and configures everything, including PostgreSQL, and serves HTTPS from the first boot). ExSIEM is in **private beta**: the repository is private, so install from a clone made with your beta access — the installer runs from the clone and needs nothing else from GitHub:

```bash
git clone https://github.com/ExSIEM/ExSIEM-fixed.git && cd ExSIEM-fixed
sudo bash install.sh --tls-self-signed
```

**After the private beta**, when the repository is public, the same install is one command — until then `raw.githubusercontent.com` answers 404 for it:

```bash
curl -fsSL https://raw.githubusercontent.com/ExSIEM/ExSIEM-fixed/main/install.sh | sudo bash -s -- --tls-self-signed
```

`--tls-self-signed` generates a certificate so the first admin's password never
crosses the network in clear; replace it later from **System Health → TLS
Certificate**, or pass `--tls-cert`/`--tls-key` with your own. The installer will
not run a standalone or manager install without a transport choice — plain HTTP
exists only as `--allow-plaintext`, for a lab. Its own scratch files go in a
private directory under `/tmp`, or under a `TMPDIR` only root can change: a
`TMPDIR` that `sudo -E` or `su` carried in from an account that owns or can write
it is ignored, with a warning, because that account could swap the directory
root writes into ([details](docs/CONFIGURATION.md#the-installers-scratch-directory-and-tmpdir)).

**Docker Compose** (any host with Docker — generates secrets for you):

```bash
git clone https://github.com/ExSIEM/ExSIEM-fixed.git && cd ExSIEM-fixed
bash scripts/quickstart.sh        # writes .env with fresh secrets, then: docker compose up -d --build
```

The quick-start stack keeps its data: alongside PostgreSQL, ClickHouse and Redis
it declares `exsiem_backups` and `exsiem_ingest_spool` and points `BACKUP_DIR` and
`INGEST_SPOOL_DIR` at them. The spool holds events this node has **already
acknowledged** to their sender while they wait for storage, so leaving it in the
container's writable layer meant an image update or a forced recreate threw
acknowledged events away. `docker compose down` and a recreate keep both volumes;
`bash scripts/quickstart.sh destroy` deletes them with everything else. It is a
lab stack, not a production one — nothing terminates TLS in front of it, which is
why the web port binds `127.0.0.1` and why [DEPLOYMENT.md](DEPLOYMENT.md) lists
`deploy/docker-compose.yml` plus the TLS overlay as the production topology.
Settings the guides tell you to put in `.env` — `PUBLIC_BASE_URL`, the AI keys,
`SYSLOG_TRUSTED_NETWORKS`, the GeoIP switches, `EXSIEM_OFFLINE` — reach the
container: the compose file passes each one through by name (it has no
`env_file`, so one it does not list never arrives; `PUBLIC_BASE_URL` was silently
ignored this way until 2026-10-12).

Then open the URL the installer printed (`https://<your-server>`; a self-signed
certificate warns once) — or `http://localhost:5000` for the Docker quick start —
and register the first admin at `/register` (local network only, by design).
The registration form also asks for a **bootstrap token**: a one-time value
the server prints to its own console/log output the first time it sees a
setup request — look there (`docker compose logs`, `journalctl`, or the
terminal you started it from), not a browser tool. Requiring it closes a gap
locality alone leaves open: on a shared LAN or VPC, "local network" can mean
more than just you. Then follow **[First Steps After Install](#first-steps-after-install)**
to point a syslog source at port 5514 and watch detections fire. **Beats (Filebeat,
Winlogbeat) is off on a fresh install** — the installer writes `BEATS_ENABLED=false`
into `.env` because that listener accepts events from any sender until a shared token,
client CA or source match is configured; `sudo bash install.sh --enable-beats`, or
`BEATS_ENABLED=true` with one of those, turns it on (an upgrade keeps your value).
The installer opens 5044 in ufw only for `--enable-beats`, and a re-run that leaves
Beats off closes the 5044 it opened — so the firewall never holds a port open for a
listener that is off ([details](docs/CONFIGURATION.md#beats-lumberjack-receiver)).

**Vulnerability data.** A fresh install — the installer, either Compose stack, the
Helm chart — starts downloading Linux advisories (OSV: Ubuntu 22.04/24.04/26.04,
Debian, Alpine, Rocky Linux, AlmaLinux, Red Hat, SUSE, openSUSE; about 1 GB on the
wire, in the background, smallest first) shortly after the manager first starts,
so Linux detection is ready when your first agent registers rather than starting
its first download then. **Vulnerability Overview → Vulnerability data** says how far
it has got and when each archive was last refreshed; until a distribution has
finished, its hosts are checked online as before. A Red Hat, SUSE or openSUSE host
is matched against its own release's advisories (RHEL 9's, SLES 15 SP5's, Leap
15.5's), not every release its vendor publishes — the vendor-wide match flagged
fully patched hosts with other releases' fixes
([why](docs/CONFIGURATION.md#which-hosts-the-vulnerability-scanner-can-assess)) — and
a mirror narrowed to one release (`OSV_MIRROR_ECOSYSTEMS=Red Hat:enterprise_linux:9`)
answers that release's hosts. Budget the disk
([docs/CONFIGURATION.md](docs/CONFIGURATION.md#the-local-vulnerability-data-mirror)
has the sizes), set `OSV_MIRROR_ENABLED=false` to switch it off, and on an
air-gapped install (`--offline`) nothing is fetched — copy the archives to
`/var/lib/exsiem/osv-import`. Agents' application dependencies (npm, PyPI, Maven, Go,
RubyGems, Packagist, crates.io, NuGet) are checked from the same mirror: `auto`
downloads each ecosystem an agent's dependency scan reports (npm is the large one,
219 MB), so a manager that cannot reach `api.osv.dev` still assesses them. The scan
also reads what is installed with no lockfile at all, because what is installed is what
runs: virtualenvs and other `site-packages`/`dist-packages` (system-wide and per-user
`pip install`s — never the distribution's own `/usr/lib/python3/dist-packages`, which
the OS-package scan covers) and a `node_modules` with no lockfile beside it, global npm
prefixes included. A deployed Java application is
read too: the scan opens each .jar, .war and .ear it finds (and the jars nested in
them, such as a war's `WEB-INF/lib` or a Spring Boot jar's `BOOT-INF/lib`) for the
pom.properties Maven builds into it, without extracting or running anything, so a
`log4j-core-2.14.1.jar` on disk is Log4Shell (CVE-2021-44228) with its fix; a jar
without one is counted, not guessed at ([agent/README.md](agent/README.md#java-archives-jar-war-ear)). A removed app's dependency findings close on the agent's next full
walk, once it has confirmed every lockfile, installed tree or Java archive that listed them is gone.

**Every agent checks its own host for vulnerabilities from the first day.** The
asset inventory — the installed packages the server matches against that data — is
**on by default**: an agent sends it a few minutes after it starts and then once a
day, and remembers when it last did, so a laptop shut down every evening or a
server rebooted for patching is still assessed (it used to wait a full day of
uptime, which such hosts never reached). On Windows that includes software
installed for a single user — the Chrome, Zoom, Slack or VS Code a user installed
for themselves, which the agent (running as SYSTEM) used to miss — whether or not
they are signed in: a signed-out user's is read from a copy of their registry
hive, never the live file ([agent/README.md](agent/README.md#asset-inventory)).
It includes the Store and MSIX apps too — the new Teams, the Store's Python,
Windows Terminal — which neither the registry nor Get-Package lists. Turn it off per
agent or group under **Configure → Asset inventory**. A finding is marked fixed only by an inventory
that was read whole: a package listing cut off at its time limit, or a Mac
inventory without versions, records what it shows and closes nothing, and the
Agent Hub shows it as *(partial)* — or as **No software listed**, not
"Assessed", when the listing returned nothing at all. Windows and Mac software is
matched against NVD by its own product, version and platform: an updater is not
the product it updates, and a CVE NVD records for another platform's build is not
filed against your laptop
([docs/CONFIGURATION.md](docs/CONFIGURATION.md#installed-software-on-windows-and-macos-nvd)).
A Mac's own macOS release is matched as well, not only its applications;
Oracle Java by its release line and update; python.org's Python on Windows at
the release its installer's version encodes (`3.12.7150.0` is 3.12.7, where it
used never to be matched); Adobe Acrobat and Reader on
their own track, Continuous or Classic; and Zoom Workplace and Docker Desktop
under every CPE NVD files them under
([what each install is matched as](docs/CONFIGURATION.md#what-each-install-is-matched-as)).
A Mac's Homebrew formulae and MacPorts ports are inventoried and matched too,
and each finding names the formula or port to update
([agent/README.md](agent/README.md#asset-inventory)).
A Linux host's snaps and Flatpaks are inventoried and matched too — on a
current Ubuntu desktop the browser itself is a snap, which no distribution
advisory covers — and each finding names the snap or Flatpak to update
([what each install is matched as](docs/CONFIGURATION.md#what-each-install-is-matched-as)).

A syslog sender with no Log Sources row is unauthenticated — UDP source
addresses are trivially spoofed — so ExSIEM accepts unmatched senders only from
private and reserved networks, where a collector normally lives. That closes
forged-telemetry injection on an internet-facing 5514 without breaking a LAN
deployment. If your devices send from public addresses, list their ranges in
`SYSLOG_TRUSTED_NETWORKS`, or add a Log Source for each; `SYSLOG_REQUIRE_SOURCE_MATCH=1`
refuses every unmatched sender everywhere. Refusals are counted and logged, never
silent — see **[docs/CONFIGURATION.md](docs/CONFIGURATION.md)**.

IP geolocation comes from a locally synced MaxMind database, which never leaves
your host. The public ip-api.com fallback is **off by default**: its free tier is
HTTP-only, and the country/ISP fields it returns feed threat scoring — so anyone
on the network path could both read the lookups and steer analyst prioritisation
by rewriting the answers. Without it, an IP the local database cannot place simply
has no geo data. Turn it on with `GEOIP_PUBLIC_FALLBACK=on`, or point
`GEOIP_PROVIDER_URL` at a TLS provider — see
**[docs/CONFIGURATION.md](docs/CONFIGURATION.md)**.

More: **[full Ubuntu / multi-node install](#install-on-ubuntu)** (manager/ingest/DB
roles, air-gapped mode, TLS) · **[Kubernetes with Helm](DEPLOYMENT.md#kubernetes-helm)**
(`deploy/helm/exsiem` — bring your own PostgreSQL; the three secrets, `PUBLIC_BASE_URL`,
the web-push key pair and the data volume are what you must decide) · **[Development setup](#development-setup)** ·
**[Benchmarks](BENCHMARKS.md)** · **[What you can promise](docs/WHAT-TO-PROMISE.md)** (which
figures transfer to your hardware, which to measure first) ·
**[Become a design partner](docs/DESIGN-PARTNERS.md)** · **[Changelog](CHANGELOG.md)**

---

> **Latest (2.1405.0)** — **Round three: everything still fixable here, fixed — and the gates that had stopped giving verdicts give them again.** Two tenant-admin boundaries closed: a local storage path must sit inside the tenant's own storage area (checked when saved and on every use), and routes that act on deployment-wide state — log cleanup and integrity, maintenance checks, GeoIP, installing an AI model into the shared Ollama, LDAP sync — are superadmin-only. A new `exsiem-recovery` backs up and restores a whole deployment (database, cold archive, keys, cluster TLS), encrypted and manifest-checked, verifying a staging copy before it replaces anything. Semgrep's 287 sites are triaged in `docs/SEMGREP_TRIAGE.md`; four ReDoS paths, raw bidi characters and a dev-server crash on a refused path are fixed. The dependency graph is down to one unpatchable Low (vite 6.4.5, puppeteer 25). launchd and Windows-task agents adopt the rollback bootstrap, and the MSI's task argument is quoted. The lint and comment-only gates finish again — and the lint gate's first verdict caught 13 findings the 2.1403.0/2.1404.0 work had added, now cleared.

> **2.1404.0** — **Assessment 110, round two: the partials closed where they could be, and ten long-failing tests explained.** PostgreSQL now reads a path through an array of objects exactly as the in-memory evaluator does (Q12); every tier breaks timestamp ties by one id order and an ordered cold read stops early only when no unread file can still rank (Q-R01, Q15). SOAR `kill_process` is containment and `agent_query` a governed read, both carrying their approver and honouring cancellation; a playbook that refused containment but allowed external calls could previously kill processes. eBPF setuid events report the kernel's verdict from `sys_exit` (verified on a live 6.18 kernel). Installed Linux systemd agents adopt the rollback bootstrap after a confirmed upgrade, and the single-file exe boots through it. npm and pnpm now resolve identical direct versions (53 → 0). Backups carry checkpoint signatures and exact audit timestamps so a restored trail verifies honestly. A new opt-in `tools/kafka-raise-replication.ts` raises replication on existing topics. DET-26 does not reproduce as reported: a batch secret read is logged per secret. Six of the ten long-failing tests were host-timezone harness faults; the server already pins UTC, and `bootTimezone` is again its first import.

> **2.1403.0** — **External Assessment 110 remediated: 186 findings across eight domains, every fix behind a gate shown to fail without it.** Exact search is exact again: the search bar and `| where` share one Boolean grammar on hot, cold and ClickHouse tiers, and a typed zero stays zero unless the analyst asks to broaden. WebSocket and SSE now enforce the same MFA, lifetime, SSO-expiry, idle and IP-binding checks as HTTP; MCP tools honour API-key scopes; aggregated rows re-check permissions in their own tenant. Automated response acts as its real approver and stops when cancelled. The shipped 4625 burst raises its brute-force alert and offense on a fresh install (two root causes: readiness latched before the library loaded, and JSON events stored category `ingested`). Ingest acknowledges only what it retained. The uninstaller no longer aborts when Docker is present; updates fail closed on a failed migration and roll back to an archived release. Release assets are built from the tagged commit and the MSI receives its signing secrets. Partial items (Q12, Q-R01, DET-26, AGT-07, AGT-15, OPS-19, OPS-20, RG-09, RG-11, R08 `cases`) are listed in the changelog with what remains.

> **2.1402.0** — **a critical rule fired on every CI deploy, and nobody had ever seen it.**
>
> Thirty-three rules sat unproven under Credential Access — 31 of them high, the
> densest concentration of untested high-severity rules left in the library. Probed
> against real vendor records before anything was edited, only **seven fired on their
> own record**. Thirteen reached nothing. Thirteen more were silent while some *other*
> rule caught the event, which is not the same as being covered: four were duplicates,
> and the rest were a different finding — three brute-force rules fired on an SNMP
> authentication failure while nothing at all read the `running-config` being pulled
> along with it.
>
> Then the **benign twins** were probed, and that is where the worst defect in the
> batch was: `Cross-Cloud Lateral Movement` matched `AssumeRoleWithWebIdentity`
> together with `token.actions.githubusercontent` and asked for nothing else — at
> **critical**, with a threshold of 1. Every ordinary GitHub Actions deploy raised a
> critical alert, one per CI run. Federating from Actions into AWS is the designed
> deployment path; the benign corpus had no such record, which is why no bench had
> ever caught it. Another cloud's identity plane assuming an AWS role is what that
> rule is for, and Entra and Google are still read.
>
> A second critical rule, `Group Policy Object Modification for Persistence`, fired on
> a **read** of `SYSVOL\…\Groups.xml` — which is GPP credential theft, not persistence
> — while the rule actually named for that stayed silent. And the GitHub parser filed
> a **leaked credential as a CodeQL finding**: code scanning, secret scanning and
> Dependabot share one webhook shape, only code scanning carries `alert.tool`, and the
> parser defaulted the tool to CodeQL and discarded `secret_type` — the one field that
> says what leaked.

> **2.1401.0** — **The CASB told you a file was shared externally and not with whom.** `user.target.name` — the account acted upon — was written by the Windows pair alone, on 46 of 1,277 records. An Office 365 `MemberAdded` dropped the outside contractor added to a Teams channel; a MVISION CASB `AnomalousShare` dropped `outside@evil.test`, the address the file went to. Five cloud parsers now lift the target their own schema declares, each gated on the vendor's own type marker, because bare `target` holds a person on 2 of 16 real records.

<!-- release-history-pointer -->
Earlier releases: **[docs/RELEASE_HISTORY.md](docs/RELEASE_HISTORY.md)** holds every earlier release banner, most recent first, and **[CHANGELOG.md](CHANGELOG.md)** the full notes.

ExSIEM is a **free and open-source** (GPLv2) Security Information and Event Management platform built to rival commercial SIEMs like Splunk, QRadar, and Palo Alto XSIAM — run, modify, and redistribute it freely, with optional managed hosting and support available for teams that want them (see [§ License](#license)). It runs on anything from a single laptop to a multi-worker cluster processing millions of events per second.

---

## Install on Ubuntu

**Prerequisites — you do NOT need to install PostgreSQL (or Node.js) yourself.** The only things required up front are:
- **Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS**, with `sudo`/root. These three releases are the whole supported set — no interim releases, no "or newer" — see the note below.
- **Internet access** so the installer can `apt-get` its dependencies (or a configured local APT mirror on air-gapped hosts).

The installer fetches and configures **PostgreSQL** for you — it is **not** bundled in the release zip and you should **not** install it beforehand. Just extract the archive and run `install.sh`; there is no separate "download SQL" step. (The one exception is the from-source **[Development Setup](#development-setup)** path below, which runs the app directly against a database you provide — that path *does* require PostgreSQL installed and running first — 16 on 24.04, 18 on 26.04, whichever the release ships.)

**Ubuntu 22.04 / 24.04 / 26.04 LTS — fully automated, from a clone** (during the private beta the repository is private, so clone it with your beta access):

```bash
git clone https://github.com/ExSIEM/ExSIEM-fixed.git && cd ExSIEM-fixed
sudo bash install.sh --tls-self-signed
```

**After the private beta**, when the repository is public, the same install is one command — until then `raw.githubusercontent.com` answers 404 for it:

```bash
curl -fsSL https://raw.githubusercontent.com/ExSIEM/ExSIEM-fixed/main/install.sh | sudo bash -s -- --tls-self-signed
```

Or from a downloaded copy (extract the release zip first, then run the script with `sudo` — no `chmod +x` needed when you invoke it via `bash`):
```bash
unzip ExSIEM-fixed-main.zip     # or: tar -xzf ExSIEM-fixed-main.tar.gz
cd ExSIEM-fixed-main
sudo bash install.sh --tls-self-signed      # or --tls-cert/--tls-key; --allow-plaintext is lab-only
```

Use GitHub's download **as it comes** — don't extract it and zip it up again before passing it on. GitHub's zip is already compressed, so re-packing saves almost nothing, and a re-pack that stops part-way leaves a zip that opens fine but is missing files: the 2.1399.0 copy an assessor received was GitHub's complete zip re-packed, with 563 of its 2,701 files gone (`tools/`, `tsconfig.json`, `uninstall.sh` among them). Before you send or install from a zip, `node tools/check-release-zip.mjs ExSIEM-fixed-main.zip` (from a clone) says whether it is a whole release — see [CONTRIBUTING.md → Sending a release archive](CONTRIBUTING.md#sending-a-release-archive).

The installer automatically sets up everything: **Node.js 22**, **PostgreSQL** (16 on Ubuntu 24.04, 18 on 26.04, + optional TimescaleDB), **Nginx** reverse proxy serving HTTPS, **PM2** process manager, and a **systemd** service. It takes ~5 minutes on a clean server. When done, open `https://<your-server>` (the summary prints it; a self-signed certificate warns once) and register your admin account. A standalone install binds the app itself to loopback, so nginx is the only way in — see [All Install Flags](#all-install-flags) for the transport choice it insists on.

For day-to-day upgrades, use **`exsiem-update`** (installed automatically) — it rebuilds, migrates, and restarts with a rollback point. **During the private beta** it cannot pull from the private repository on its own: download the new release zip (or `git pull` in your clone), then run it from the install directory, `cd /opt/exsiem && sudo exsiem-update --source ~/ExSIEM-fixed-main` — see [Updating ExSIEM](#updating-exsiem). The Update Center checks ExSIEM's public release repository ([`Arkus626/EXSIEM-Agents`](https://github.com/Arkus626/EXSIEM-Agents) — release files and a `latest.json`, never source) for a newer version, and says *no release published yet* rather than "latest" until the first one is ([docs/CONFIGURATION.md → The public release repository](docs/CONFIGURATION.md#the-public-release-repository)). The installer is also **safe to re-run** for infrastructure changes (nginx, systemd, kernel tuning): it detects an existing install, preserves the database and all secrets (`SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, `EXSIEM_INSTALL_ID`), and only re-applies what changed.

> **Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS required — and nothing else.** The interim releases (22.10, 23.04, 23.10, 24.10, 25.04, 25.10, 26.10), every LTS older than 22.04, and a future LTS are all refused. The installer matches an explicit list of releases rather than accepting "22.04 or newer": a floor silently claims support for releases nobody has tested, and the interim ones ship newer glibc/Node/PostgreSQL combinations and reach end-of-life nine months after release. Every point release (22.04.x, 24.04.1 … 24.04.4, 26.04.x) is the same release and is accepted. **22.04 was dropped once and is back on measurement, not on optimism.** The reason recorded for dropping it — TimescaleDB / glibc / Node mismatches — was re-checked against a real 22.04 image: NodeSource serves the release-agnostic `nodistro` channel, 22.04's glibc 2.35 clears Node 22's 2.28 floor, every package the installer needs is in the 22.04 archive, and its nginx 1.18 takes the `listen 443 ssl http2` form the installer writes. What is genuinely different is **PostgreSQL 14** (24.04 ships 16, 26.04 ships 18), so the schema push, the 44 SQL migrations and a server boot were run against a live PostgreSQL 14 first — see [docs/UBUNTU_24_COMPATIBILITY.md](docs/UBUNTU_24_COMPATIBILITY.md) for exactly what was and was not verified on each release. The one thing that may be missing on 22.04 is TimescaleDB, which is optional: a channel or package Timescale has not published for a release is reported by name and the install continues on plain PostgreSQL. 26.04 was added deliberately: it ships **PostgreSQL 18** (24.04 ships 16), and the schema push, the SQL migrations, the fresh-database smoke test and a server boot were exercised against PostgreSQL 18.3 from the 26.04 archive before the release was accepted — see [docs/UBUNTU_24_COMPATIBILITY.md](docs/UBUNTU_24_COMPATIBILITY.md) for exactly what was and was not verified. The installer detects the running PostgreSQL major version and selects the matching TimescaleDB package automatically. TimescaleDB is optional: when Timescale has not yet published an apt channel for the host's release the installer tries the previous LTS channel (same PostgreSQL builds) and warns that it did; when no channel or package exists it says so and continues on plain PostgreSQL; and after preloading the library it proves PostgreSQL came back, restoring `postgresql.conf` if it did not. `EXSIEM_SKIP_TIMESCALEDB=1` skips the step and `EXSIEM_TSDB_CODENAME=<codename>` pins the channel (see [CONTRIBUTING.md](CONTRIBUTING.md#installer-environment-overrides)). A database credential smoke test runs after setup and auto-repairs missing GRANT privileges if needed. Hostname resolution and Nginx port-80 reachability are both verified before the installer exits.

> **Minimal images work — there is nothing to install first.** The installer identifies the host from `/etc/os-release`, which every Ubuntu image carries. It previously relied on `lsb_release`, an *optional* package that cloud, container and debootstrap images leave out, so a genuine Ubuntu 24.04 host was refused with "Ubuntu 24.04 LTS or newer required" and pointed at an `EXSIEM_ALLOW_UNSUPPORTED_OS` override — on a fully supported OS. You do **not** need to `apt install lsb-release` before running `install.sh`.
> The same applies to the tools the installer itself shells out to. A minimal server image need not carry `sudo` (how the installer drops privilege to the service user and to postgres), `openssl` (which issues the self-signed and per-node certificates), or `psmisc`/`fuser` (which waits for the apt lock rather than racing it) — so the installer checks for all of them in **one** list and `apt-get`s whatever is missing before it changes anything. On an **`--offline`** host it cannot, so the offline preflight names them up front, with their packages, and exits with the host untouched: `git rsync curl iproute2 sudo openssl psmisc msitools`.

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
sudo bash install.sh --mode standalone --tls-self-signed

# Manager node
sudo bash install.sh --mode manager --tls-self-signed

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
| `--offline` | `false` | Air-gapped: no network call at all (no apt, clone or download — prerequisites must be present), phone-home off, and `EXSIEM_NETWORK_OFFLINE=true` recorded so `exsiem-update`/`exsiem-rollback` stay offline too. Refused together with `--pull`. |
| `--no-phone-home` / `--phone-home` | — | Turn only the phone-home ping off; `--phone-home` is how a re-run turns an existing `EXSIEM_OFFLINE=true` back off (otherwise it is kept) |
| `--dir <path>` | `/opt/exsiem` | Installation directory |
| `--port <n>` | `5000` | App port (Nginx proxies to this) |
| `--service-user <u>` | `exsiem` | System service account name — a dedicated account: `root`, shared system accounts, human (UID ≥ 1000) accounts and an existing account whose home is not the install directory are refused |
| `--db-name <name>` | `exsiem_db` | PostgreSQL database name |
| `--db-user <user>` | `exsiem_user` | PostgreSQL user name |
| `--db-host <host>` | `localhost` | Remote database host: an `ingest` node's (default `--manager-ip`), or a `manager` that should use a `database` node instead of a local PostgreSQL — no local PostgreSQL is then installed or tuned |
| `--db-port <n>` / `--db-password-file <f>` | `5432` / — | The remote database's port and the file holding its user's password (or `EXSIEM_DB_PASSWORD`; a re-run reuses the previous `.env`'s). The exact URL is smoke-tested before anything depends on it. Never pass the password on the command line. |
| `--enrollment-token <t>` | — | Ingest: binds the node to a tenant (otherwise it registers unbound) |
| `--cluster-tls` | — | Manager: generate the cluster CA and require TLS + mTLS. Ingest: the manager uses it — then `--cluster-ca`, `--cluster-cert` and `--cluster-client-key` are required |
| `--ingest-node-ips <list>` / `--allowed-db-clients <list>` | — | Manager: ingest IPs to pre-authorize. Database: Manager/Ingest addresses allowed to connect |
| `--manager-ip <ip>` | — | Manager node IP address (required for `ingest` mode) |
| `--manager-port <port>` | `5000` | Manager node port (for `ingest` mode) |
| `--node-name <name>` | `ingest-<hostname>` | Ingest node name shown in cluster view |
| `--cluster-key <key>` | — | Shared cluster secret from manager's `.env` (required for `ingest` mode) |
| `--tls-self-signed` | `false` | Generate a 10-year self-signed cert + key into `/etc/exsiem/tls/` and serve HTTPS from the first boot (the recommended default; the interactive prompt's option 1). It names **every** address and hostname this box answers on — so administering it from another computer, by IP or by name, raises no certificate-name error and an agent pointed at any of them still verifies. Replace it later from **System Health → TLS Certificate**. Agents refuse it until pinned (`SERVER_FINGERPRINT=<sha256>`, printed in the summary) or trusted. |
| `--tls-cert <path>` | — | PEM-encoded X.509 server cert (full chain). Enables HTTPS on port 443 via nginx. |
| `--tls-key <path>` | — | PEM-encoded private key paired with `--tls-cert`. |
| `--allow-plaintext` | `false` | **Lab only.** Serve plain HTTP: logins, session cookies, API keys and every log record cross the network unencrypted. Every address the installer prints is labelled `PLAINTEXT — lab only`, and `ufw` opens only port 80. |
| `--tls-server-name <host>` | `_` | ServerName for the HTTPS vhost (also a SAN of the self-signed cert). |
| `--enable-cert-ui` | `false` | Install a scoped sudoers helper so admins can replace the TLS cert from the **System Health** page in one click (no SSH / nginx editing). See [System Health & Maintenance Alerts](#system-health--maintenance-alerts). |
| `--yes`, `-y` | `false` | Non-interactive: accept defaults / use `--mode` without prompting (CI/IaC). |

**A standalone or manager install must choose exactly one of `--tls-self-signed`, `--tls-cert`+`--tls-key` or `--allow-plaintext`.** With none of them the installer asks on a terminal and refuses everywhere else — a pipe, CI, `--yes` — *before* it changes anything on the host, naming the three. It used to default to plain HTTP: `COOKIE_SECURE=false`, an HTTP-only nginx site, `Nginx Full` opened in `ufw`, and `http://<ip>` printed as the address to use. Ingest and database nodes have no web front door and take no transport flag.

With either TLS choice, nginx listens on 443, redirects HTTP→HTTPS (except `/api/health` which stays plaintext for load-balancer probes), enables HSTS, and the app sets `COOKIE_SECURE=true` so session cookies are HTTPS-only. The generated `.env` also pins the listener: `TRUSTED_PROXY_HOPS=1` (the nginx it configured is the one trusted hop, so rate limits, API-key IP allowlists and the first-admin registration gate see real client addresses) and, on a **standalone** host, `HOST=127.0.0.1` — nginx is the Node port's only client, so nothing on the network can reach the app directly and skip the proxy. A manager keeps `HOST=0.0.0.0` because its ingest nodes dial the port directly (restrict it to them: `ufw allow from <ingest-ip> to any port 5000 proto tcp`); an ingest node gets `TRUSTED_PROXY_HOPS=0`, having no proxy at all. Both values are preserved across re-runs once set. With `HOST=127.0.0.1` ExSIEM no longer prints a LAN address as reachable at the Node port, because nothing is listening there: it says the listener is loopback-only and asks for `PUBLIC_BASE_URL`, which is then the only address installers, QR codes and emailed links are built from. Reference: [docs/CONFIGURATION.md → Reverse Proxy and TLS](docs/CONFIGURATION.md#reverse-proxy-and-tls).

**Examples:**

```bash
# Custom directory and port
sudo bash install.sh --dir /srv/exsiem --port 8080

# HTTPS now, generated certificate; replace it from System Health later
sudo bash install.sh --yes --mode standalone --tls-self-signed

# Fully secure install with your own cert + key
sudo bash install.sh --yes --mode standalone \
  --tls-cert /etc/letsencrypt/live/siem.acme.com/fullchain.pem \
  --tls-key  /etc/letsencrypt/live/siem.acme.com/privkey.pem \
  --tls-server-name siem.acme.com

# Lab only: plain HTTP, every printed address labelled PLAINTEXT
sudo bash install.sh --yes --mode standalone --allow-plaintext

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

1. Checks the Ubuntu version (22.04 LTS, 24.04 LTS or 26.04 LTS, nothing else) and root access
2. Installs system packages: `curl`, `git`, `jq`, `ufw`, `certbot`, `nginx`
3. Installs **Node.js 22** via NodeSource APT, falls back to Snap, then binary download for air-gapped
4. Installs **PM2** globally for process management
5. Installs **PostgreSQL** (the release's own major: 16 on 24.04, 18 on 26.04) and attempts **TimescaleDB** for that major — non-fatal: if Timescale has not published a channel for the release yet it tries the previous LTS channel and says so, and if the library will not load it restores `postgresql.conf` and restarts PostgreSQL rather than leaving it down
6. Creates PostgreSQL user and database; applies performance tuning to `postgresql.conf`
7. Creates a dedicated `exsiem` system user and sets up `/opt/exsiem`
8. Copies app files, runs `npm install --production`, runs `npm run db:push`
9. Writes `.env` with generated secrets (`SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, `EXSIEM_INSTALL_ID`, the Mobile App's push key pair `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY`), `COOKIE_SECURE` for the chosen transport, and the listener pins `TRUSTED_PROXY_HOPS` / `HOST` (loopback on a standalone host)
10. Generates the self-signed certificate if asked, and configures **Nginx** as the TLS-terminating reverse proxy on 443 with an HTTP→HTTPS redirect on 80 (port 80 only with `--allow-plaintext`)
11. If **UFW** is active, opens 5514 and the nginx profile matching the transport (`Nginx Full` with TLS, `Nginx HTTP` for plaintext), and records what it opened for the uninstaller
12. Creates and enables a **systemd** service (`exsiem.service`)
13. Sets kernel parameters (`sysctl`) for high-throughput log ingestion
14. Seeds out-of-box detection rules and SOAR playbooks

**On reinstall:** Steps 8–14 update the app; steps 3–7 are skipped if already done. Database and secrets are preserved.

**Install log:** `/var/log/exsiem-installer/install.log`

---

### Updating ExSIEM

**Routine updates** use the `exsiem-update` command the installer puts at `/usr/local/bin/exsiem-update`. During the private beta the repository is private, so an update is two steps: download the new release (**Code → Download ZIP** on the beta repository, as GitHub made it — or `git pull` in the clone you installed from), then run the helper against it **from the install directory**:

```bash
rm -rf ~/ExSIEM-fixed-main && unzip ~/ExSIEM-fixed-main.zip -d ~
cd /opt/exsiem && sudo exsiem-update --source ~/ExSIEM-fixed-main
```

It creates a rollback point, copies the new code over the install (keeping `.env`, the database, uploads and your custom content), reinstalls dependencies, rebuilds, runs migrations, restarts the service, verifies the new process is healthy and regenerates itself from the source it just installed. Start it from the install directory: a helper generated before October 2026 ran its npm steps in whatever directory it was started from and failed with `EACCES` on `~/Downloads/package.json`, and a helper only replaces itself after a *successful* update — so the `cd` is what gets an older server through its first one, and it is harmless after. Without `--source`, `sudo exsiem-update` clones `main` from GitHub, which works once the repository is public. Details: [DEPLOYMENT.md → Updating ExSIEM itself](DEPLOYMENT.md#updating-exsiem-itself).

To roll back a bad update: `sudo exsiem-rollback <timestamp>` (printed at the end of each run). Before changing anything, each update archives the release it is leaving (source, build, `VERSION`, `scripts/` — checksummed) in its root-only snapshot, and the rollback restores **that**, with no network; a snapshot without one is refused rather than "rolled back" onto the current code. An update **stops before restarting** if the database migration fails, and exits non-zero unless the *new* process comes up healthy (the Update button's unit reports the same status); update and rollback never run at the same time. On a host installed with `--offline` (or with `sudo exsiem-update --offline --source <dir>`), both helpers make no network call: no clone, npm from its local cache only.

**Disaster recovery is a third helper, `exsiem-recovery`.** An update's rollback point and the nightly `pg_dump` do not bring back a lost *deployment*; `sudo exsiem-recovery backup --key-file <file>` captures the whole database (audit checkpoints and tenant hierarchy included), the cold archive, `.env` and every key that reads or verifies them into one archive encrypted under a secret you keep off the host, and `restore` verifies the archive, restores into a staging database, checks row counts, the audit chain and every cold object, and only then swaps it in — refusing a live install unless told `--overwrite-live`. Without the archive *and* the secret, `FIELD_ENCRYPTION_KEY` and the cold keys are gone with the host. Details: [DEPLOYMENT.md → Whole-deployment recovery](DEPLOYMENT.md#whole-deployment-recovery-exsiem-recovery).

**Every update now prints where its time went** — rollback point, dependency install, build, database migration, service restart, health check, and a total — so "is the upgrade slower than it used to be?" is answered by the run itself rather than estimated. Before this, the only step the script timed was the `node_modules` snapshot.

**Upgrades keep ingesting, and skip work they have already done.** The service is up and recording logs for the whole of an update, so the migration step is bounded: every DDL statement gives up after `MIGRATION_LOCK_TIMEOUT` (default 3 s) instead of waiting for whatever long-running search or dashboard query is holding the table. That matters more than it sounds — PostgreSQL will not let a lock request jump an incompatible one already queued, so an unbounded `DROP INDEX` parked behind a 20 s read put *every insert on that table behind itself*; measured, a single row stalled 22.5 s, and the stall lasts exactly as long as the reader. A statement that loses the race is retried (`MIGRATION_LOCK_RETRIES`), and a migration that can never get its locks fails loudly and records nothing rather than reporting success it did not achieve. Separately, when `shared/schema.ts` has not changed since the last successful upgrade the schema push is skipped entirely: it would apply nothing, but it still dropped every index that file does not declare and rebuilt them — 41 indexes and 25 s on a 599 MB test database, far longer on a real one, on an upgrade with no schema change at all. `EXSIEM_FORCE_DB_PUSH=1` pushes anyway, for a database that was changed outside ExSIEM.

The **Update** button in the web UI runs the same helper. The service is sandboxed with `NoNewPrivileges`, so it cannot `sudo`; instead it drops a marker in `/var/lib/exsiem` and a root-owned systemd path unit (`exsiem-update.path`, installed by `install.sh`) runs `exsiem-update` and streams its output back. The same mechanism backs one-click certificate installs when the installer was run with `--enable-cert-ui`.

Three behaviours changed in the sixth review round that an operator upgrading from an earlier release should know about. **Agent upgrade manifests** are no longer signed with the master key when `AGENT_MANIFEST_SIGNING_KEY` is unset: the fallback is a key derived from it, so an agent's `UPDATE_VERIFY_TOKEN` must be that derived value (a superadmin reads it from `GET /api/agents/manifest-key`) or, better, a dedicated `AGENT_MANIFEST_SIGNING_KEY`; agents that were handed `FIELD_ENCRYPTION_KEY` stop verifying until re-issued. **Shipped SOAR playbooks that isolate hosts, block IPs, disable users or run scripts** are seeded with approval required on new installs, and automation refuses to act on the SIEM host, critical assets, ExSIEM admin accounts and anything in `SOAR_PROTECTED_TARGETS`. **HSTS `preload`** is no longer implied: set `HSTS_PRELOAD=true` once every subdomain serves HTTPS. See `docs/CONFIGURATION.md` for each setting.

Or update from the UI: **Settings → System → Check for Updates**.

**Infrastructure updates** (new nginx config, kernel tuning changes, cluster reconfiguration) — re-run the installer. It detects the existing installation, preserves the database and all secrets, and only re-applies infrastructure:

```bash
sudo bash install.sh
```

> **What a re-run keeps, and what it does not.** `.env` is regenerated from the
> template. Carried across: `SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`,
> `EXSIEM_INSTALL_ID`, `EXSIEM_COLD_MASTER_KEY`, `CLUSTER_KEY`, the push key pair
> `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY` (and `VAPID_EMAIL`),
> `PUBLIC_BASE_URL`, `HOST` and `TRUSTED_PROXY_HOPS`. **Anything else you added
> by hand — SMTP credentials, Slack webhooks, AI provider keys, a custom
> `BACKUP_DIR` — is not.** The old file is copied to `.env.bak.<timestamp>`
> beside it first; diff the two afterwards and put your own settings back.
>
> The database keeps its data, but the app user's **password is rotated on every
> run**. If the rotation does not take, the installer now **stops at the
> credential smoke test** rather than writing a `.env` the database rejects —
> it used to print the error and carry on, producing a SIEM that boots and
> cannot reach its own database, with the cause hundreds of lines up the scroll.

> **A local source tree always wins.** That is deliberate — it is what lets an
> air-gapped or private-repo install work with no network — but it means running
> `install.sh` out of an **old download** reinstalls that old code, and GitHub is
> never contacted. The installer now prints the version it is about to install
> (`Installing ExSIEM 2.681.0 from …`) and stops for confirmation if that is a
> downgrade. To ignore any local tree and take the latest instead:
>
> ```bash
> sudo bash install.sh --pull
> ```

For a cluster, update the manager first, then each ingest node:

```bash
# On manager
cd /opt/exsiem && sudo exsiem-update --source ~/ExSIEM-fixed-main   # or: sudo bash install.sh --mode manager

# On each ingest node
cd /opt/exsiem && sudo exsiem-update --source ~/ExSIEM-fixed-main   # or: sudo bash install.sh --mode ingest --manager-ip 10.0.0.1 --cluster-key YOUR_KEY
```

### Licensing

#### No feature gating — a key is never required

ExSIEM is GPLv2 free software: **every feature works without a key, in
production, forever.** There is no evaluation mode, no trial clock, no
paywall, and no activation step — the license middleware is a documented
pass-through and the UI never blocks on license state. The from-scratch
install → use → uninstall cycle works straight through, and CI proves it on
every push (the HTTP integration job boots the production bundle with no key
and no bypass flags and exercises the core API).

Two paid offerings exist alongside it: **managed hosting on ExSIEM Cloud**,
metered by that infrastructure rather than by anything in this repository, and
the **ExSIEM ULA** ([ULA.md](ULA.md)). If you run it yourself, you pay nothing
and there is nothing to activate.

**Running one tenant? None of this applies to you.** A single-tenant operator —
your own organisation, at any scale — gets every feature, with no key, no support
subscription, and no limit on users, agents, log sources, events per second,
retention or data. Forever, for free. The ULA has nothing you need.

The ULA matters most to MSSPs, and the honest version is worth stating plainly:
**running ExSIEM for clients, with as many tenants as you like, is already free
under the GPLv2** — GPLv2 §6 forbids adding restrictions on recipients, so no
agreement could take that away. What the ULA sells is what the GPLv2 does not
give you: keeping your own modifications private while operating for third
parties, a support relationship with response commitments, and a limited warranty
instead of the GPLv2's none. Within that agreement the default tenant is included
and each additional tenant needs licensed capacity — its pricing scope, not a
gate. **Nothing in the software checks it**, which is why the no-license-wall and
fresh-install-no-license gates below still pass unchanged.

#### The one key ExSIEM issues: optional support access

There are no tiers. There is exactly one kind of key — a short-lived
**support-access grant**, issued when a customer wants hands-on help with
their install. It unlocks nothing. It is a consent record: Ed25519-signed,
always expiring, and audit-logged like any other activation, so "someone from
ExSIEM had support access to this deployment, from this time to that time" is
answerable from the audit log rather than from memory.

Only the verification public key ships in the source tree; the matching
private key is held offline by the operator and is the **only** way to mint a
valid grant. The format is `EXS2-base64url(payload).base64url(signature)`,
where the payload carries just `type: "support"`, `iat`, `exp`, and an
optional free-text `company` label.

If you are given one, add it any time:

```ini
# /opt/exsiem/.env
EXSIEM_LICENSE_KEY=EXS2-eyJ0eXBlIj…
```

…or activate it under **Platform → Support Access** in the sidebar
(`https://<your-host>/license`). Activation is **superadmin-only**
(`POST /api/license/activate`); any authenticated user can read the resulting
status for the banner, but only an admin sees the `company` label on it.

Activated keys are persisted in `system_settings.license_key` and take
precedence over a stale or expired `EXSIEM_LICENSE_KEY`; a *valid* env key wins.
Restart with `systemctl restart exsiem`. When the grant expires — or if you
remove it — nothing changes about how the product runs.

#### Seeing and withdrawing support access

Granting access creates a question the operator must be able to answer: **is
anyone able to see this deployment right now, on whose behalf, and until when.**
The Support Access page answers it — active/inactive, the `company` label, and
the time remaining — and lets a superadmin end a grant early with **End support
access now** (`DELETE /api/license/activate`), rather than editing
`system_settings` by hand or waiting out up to 7 days.

All three transitions are written to the **durable** audit table
(`security_audit_events`), not just the rotating log files, so "who could see
this deployment, and when" survives log rotation and is queryable from the audit
UI:

| Event | When |
|---|---|
| `support_access_granted` | a valid key is activated (records the `company` label and expiry — never the key) |
| `support_access_revoked` | a grant is ended early (records whether a stored key was actually removed) |
| `support_access_rejected` | a key is submitted and refused (repeated attempts on a superadmin-only endpoint look like probing) |

A key supplied through `EXSIEM_LICENSE_KEY` lives in the environment rather than
the database, so the page reports that and points you at the `.env` instead of
offering a button that could not remove it.

#### What was removed, and why

The licensing code used to carry a full commercial-tier apparatus that the
product never honoured. It is gone:

- **Tiers** `enterprise` / `professional` / `starter` / `airgap`, and the
  payload fields `features[]`, `maxTenants`, `maxEps`. **Nothing in the
  product ever read those fields** — they were a promise the code did not
  keep, and a trap for anyone who later assumed they were enforced.
- **`EXSIEM_STATIC_KEY`**, an operator-chosen string that validated as a
  perpetual "enterprise" license with no signature check at all. With no tiers
  it grants nothing, and a key-shaped bypass would be a live backdoor the
  moment anything is gated.
- **The legacy `EXS1-` HMAC scheme**, whose verifying secret was also its
  signing secret, and which only ever verified commercial-tier keys.

A pre-existing key of a removed type still verifies as authentic but now
reports honestly as **no active support grant** — which is what it always was
in practice, since nothing was gated.

#### Minting a support grant (for the operator with the private key)

```bash
# Support access — 24 h, auto-expires (7 days is the hard maximum)
node tools/mint-license.cjs --key ~/.exsiem-license-private.pem \
  --company "Acme support call #4711" --hours 24
```

There is no `--type` flag to get wrong and no perpetual option: every grant is
`type: "support"` with an expiry that is always set.

If the private key is lost: generate a new Ed25519 pair, replace the public
key constant in `server/licenseService.ts`, rebuild, and reissue. The public
key rotates with the binary.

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
- Docker containers, volumes and networks of the ExSIEM Compose project — found by **Compose label**, so the documented `deploy/` stack's `deploy_postgres_data`, `deploy_app_backups`, … are covered; anything that only *looks* ExSIEM-named is listed and confirmed, never removed unasked (volumes unless `--keep-data`)
- UFW firewall rules added by the installer, including the nginx profile it opened (kept if another nginx site on the host still uses it), Beats' 5044 when the installer opened it, and — on a database node — the per-client rules on the database port (those, unless `--keep-data`)
- ExSIEM's PostgreSQL configuration, unless `--keep-data`: the managed tuning block in `postgresql.conf` (on a database node it also set `listen_addresses = '*'`; it reverts at PostgreSQL's next restart), the `pg_hba.conf` client lines the installer marked as its own, and `pg-tune.sh`'s systemd drop-in. A copy of each edited file is left beside it as `*.exsiem-uninstall.bak`
- `sysctl.conf` kernel tuning entries
- `/etc/security/limits.conf` entries
- `/var/log/exsiem*` log directories, and nginx's `exsiem.access.log` with its rotated copies
- SysV init scripts (for old-version compatibility)

`uninstall.sh` removes a Compose stack only when it can prove the stack is yours:
the `com.exsiem.stack` label ExSIEM's own compose files write, or a project name
together with a verified install or config path. A project that merely happens to
be named `exsiem-something` on a shared Docker host is reported, never removed
unasked.

**Uninstall flags:**

```
sudo bash uninstall.sh [OPTIONS]
```

| Flag | Description |
|------|-------------|
| `--keep-data` / `-d` | Keep the PostgreSQL database and all data — including every Docker volume: with it no `docker volume rm` runs at all, and the summary lists the volumes kept by name |
| `--force` / `-f` | Skip interactive confirmation prompts |
| `--remove-deps` | Also remove Node.js, PM2, PostgreSQL, and Nginx packages from the system |
| `--remove-backups` | Also delete any ExSIEM backups found on disk — except, with `--keep-data`, the final backup this run made (see below) |
| `--dir <path>` | Override install directory if it differs from `/opt/exsiem` (absolute, no `..`) |
| `--service-user`, `--db-name`, `--db-user` | Override what `.env` detection found; each needs a value |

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

Before removing anything the uninstaller writes a **final backup** — a database dump, `.env` with its keys, `/etc/exsiem/cold-master.key` if there is one, and the nginx and systemd configuration — to a root-only directory under an unpredictable name, `/opt/exsiem-backup/final-backup-<time>.<random>` (or under `/var/backups/exsiem` when that is not usable), and the summary prints where. It is skipped only by `--remove-backups` without `--keep-data`. It used to go to `/opt/exsiem-backups`, which belongs to the service account — still running when the backup is taken — so that account could plant a symlink there for root to write the dump and `.env` through. With `--keep-data` it survives `--remove-backups`: `/opt/exsiem` and `/etc/exsiem` are deleted in every mode, so its `.env` is the only copy of the keys (`FIELD_ENCRYPTION_KEY`, the cold-tier key) that read the database and cold tier you kept. It is compatible with both current and older ExSIEM versions — including installs that ran under PM2: only the PM2 apps whose working directory or script is inside the install directory are deleted, and the dump is re-saved without them *before* the process kill, so nothing of ExSIEM's resurrects while root's other PM2 apps, its daemon and its boot unit are left alone; a surviving ExSIEM PM2 app is reported in the final verification. The database it dumps is the one `DATABASE_URL` names (host and port included), and every key file `.env` references is copied too. **With `--keep-data` the backup is mandatory:** if `.env` or a referenced key file cannot be copied and verified, the uninstall stops before removing anything.

What it will and will not touch: `--dir` must be an absolute path with no `.`/`..` segments and not a system directory, and the directory is deleted only when it is an ExSIEM installation (its `package.json`, or the installer's `.env`). The service account is killed, crontab-cleared and deleted only when it is the dedicated account the installer made (a system UID whose home is the install directory) — never `root` or a shared account. `--remove-deps` removes only the `/opt/node22` and `/usr/local/bin/node|npm|npx` links the installer recorded creating. UFW rules the installer recorded are removed even while UFW is inactive (without enabling it). **Exit status:** `0` everything removed and verified, `1` refused before removing anything, `2` finished but something is still present or a step was refused — the summary then says *INCOMPLETE* and lists it.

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

### Self-Healing Production Front Door

The real SIEM pipeline calls the model provider directly (`aiModelProvider.chat()`),
and that path is now the single **instrumented, governed, self-healing** entry
point for AI:

- **Self-healing (opt-in).** Pass `selfHeal: true` and a failed inference (SDK
  error, timeout, or empty response) **auto-escalates to the next enabled
  model** — local-first, then by priority — instead of throwing and losing the
  result. The chain is built from the tenant's own enabled, credentialed models
  and respects the per-user model allowlist, so a down or flaky model never
  takes a high-value task offline.
- **Governed end to end.** Every attempt still passes the same per-user task
  ACL, monthly token-budget check, per-task system prompt, and cybersecurity
  domain lock as a single-shot call. Resilience, not an escape hatch around
  governance.
- **Hot paths stay single-shot.** `selfHeal` defaults off, so high-volume
  per-log calls keep their original single-call cost and latency. It is enabled
  only on structured, low-volume, high-value tasks — BLADE anomaly auto-triage,
  incident narrative generation, and autonomous investigation.
- **Full observability.** Every `chat()` call records an `ai_inference_events`
  row (`strategy=single_shot`, or `strategy=self_heal` + `escalated=true` with
  the failed models in `previousModels`). The harness dashboard, the analyst
  feedback loop, and the maintenance **AI model health** probe are all driven by
  this real production telemetry.
- **Bounded telemetry.** The retention engine prunes `ai_inference_events` /
  `ai_health_events` older than `EXSIEM_AI_TELEMETRY_RETENTION_DAYS` (default 30)
  hourly, in batches — so per-log inference logging can't grow the tables without
  bound. Recent data is untouched, so the probe (15 min) and dashboard (24h)
  stay accurate.
- **One governed path.** The tier-based router (`aiSmallFirstRouter`, behind the
  admin `/api/ai/harness/route` endpoint) is held to the same governance as
  `chat()`: domain lock applied, token usage recorded against the tenant budget,
  monthly-budget gate, and per-user model-allowlist filtering of candidates.

### Closing the loop — applying recommendations

Harness recommendations aren't just advisory. From `/ai-harness` (or
`POST /api/ai/harness/recommendations/:id/apply`, admin), a `use_stronger_model`
or `use_weaker_model` recommendation can be **applied** in one click — it
reassigns the task to the next-tier-up enabled model (or the named model) by
writing a task assignment that takes effect on the next inference and marks the
recommendation `applied`. Recommendations that need a human prompt/threshold
edit (`add_context`, `revise_prompt`, `adjust_threshold`) are reported as manual
rather than silently doing nothing.

### Dashboard

Navigate to `/ai-harness` in the UI to see:
- Detected hardware profile and tier badge
- Per-task routing policy table (strategy, min/max tier, confidence threshold)
- 24h performance metrics (total inferences, escalation rate, **self-heal
  recoveries**, **failed inferences**, avg confidence/latency)
- Recent inferences with a per-call status (OK / Escalated / **Recovered** /
  Failed) and the fallback chain (`from: A → B`)
- Analyst feedback stats and pending recommendations, each with **Apply** /
  Approve / Reject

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

After any AI-assisted analysis, analysts can rate results (correct / partial / incorrect) via `POST /api/ai/harness/feedback` — against one inference event (`inferenceEventId`), or against what an AI agent run or an AI playbook step concluded (`subjectType` of `agent_run`, `ai_triage` or `ai_investigate` with a `subjectId`; the SOAR executions tab offers this as **Review AI steps**, see [Telling the AI it was wrong](#telling-the-ai-it-was-wrong)). The system accumulates feedback and automatically generates improvement recommendations:

| Pattern | Recommendation | Threshold |
|---|---|---|
| >30% incorrect for a model+task | Use stronger model | 10 events |
| >50% false positives for a task | Add context (known-benign patterns) | 10 events |
| Small model achieves ≥95% correct | Use weaker model (save compute) | 20 events |
| Repeated invalid JSON from a model | Revise prompt for that task | 5 health events |

View and approve/reject recommendations at `/ai-harness` or via `GET /api/ai/harness/recommendations`.

### Per-task model assignment, testing & cost controls

Open **PLATFORM → AI Tasks** to wire a model to each security task (log identification, severity scoring, BLADE anomaly triage, threat-hunt analysis, …). The page makes the control plane self-documenting and safe to run on a budget:

- **What each task controls** — hover the ⓘ on any task for a one-line summary, or click it for a popup describing the phase it drives and what happens if no model is assigned. The popup also says when **nothing requests that task yet**: every one of the 21 task types is assignable and health-testable, but 11 are driven by a code path today and 10 are configuration you can fill in ahead of time. An assignment that will never be called should say so rather than look like it is working.
- **Starting prompts for every task** — pick a template or write your own. A task's system prompt is a **prefix**: ExSIEM sends it, then the feature's own instructions — the exact JSON shape, the widget catalogue, the single line of ExQL. So a good prompt sets standards (what counts as evidence, when to say "unknown", what not to guess) and leaves the output format to the contract that follows it. A prompt that invents its own format does not add instructions, it argues with them, and the answer gets discarded.
- **Per-task connection test** — a **Test** button on each assignment runs the real task → model routing with a tiny prompt and reports success, the model used, and round-trip latency. Works for cloud APIs, local runtimes (Ollama/vLLM/llamafile), and remote GPU VMs alike. Models also have their own connection test on the **AI Models** page (local runtimes are now actually contacted, not faked).
- **Per-call token cap** — each assignment's *Max Tokens* limits output size per request.
- **Monthly token budget** — set a per-tenant monthly token ceiling for cost control on token-based API plans. When usage reaches the cap, AI calls pause and features fall back to rule-based logic until the next month. Email + notification-channel alerts fire at **80 %** and **100 %** of the limit.

ExSIEM runs the same AI control plane on-premise, in the cloud, or against **separate GPU AI VMs** — register a model with the VM's endpoint and assign tasks to it; ExSIEM ships the work out to it.

### Three-phase AI pipeline

- **Phase 1 — Identify logs.** Unknown logs that the built-in parsers miss are parsed and identified by the model assigned to `log_ingestion` (auto-normalizer + ingestion AI gate, which can auto-promote a discovered format into a reusable parser). `POST /api/logs/identify` returns just the detected format/vendor.
- **Phase 2 — Severity & offenses.** Correlation rules and the BLADE/UEBA engine create offenses. BLADE now **auto-triages** high/critical anomalies with the LLM on detection (threat vs. false-positive + recommendations), creates offenses (not just alerts), and queues AI incident narratives for them.
- **Phase 3 — On-the-fly hunting.** The agentic **AI Analyst** (`/ai-analyst`), threat hunts, and hunt workbench drive on-demand investigations; all hunting paths use the assigned model via the phasing layer.

---

## Development Setup

> **Unlike the `install.sh` path, running from source does NOT install PostgreSQL for you.** PostgreSQL is not part of the
> repo/zip, so install and start it **before** `npm run db:push` (which connects to the DB to create the tables), then point
> `DATABASE_URL` at it. On Ubuntu:
> ```bash
> sudo apt-get update && sudo apt-get install -y postgresql postgresql-contrib   # PostgreSQL 16 on 24.04, 18 on 26.04
> sudo systemctl enable --now postgresql
> sudo -u postgres psql -c "CREATE USER exsiem WITH PASSWORD 'exsiem';"
> sudo -u postgres psql -c "CREATE DATABASE exsiem OWNER exsiem;"
> # → DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem
> ```
> You also need **Node.js 22+**. (macOS: `brew install postgresql@16 && brew services start postgresql@16`.)

```bash
git clone https://github.com/ExSIEM/ExSIEM-fixed.git
cd ExSIEM-fixed
cp .env.example .env   # fill in DATABASE_URL (points at the Postgres above) + SESSION_SECRET
# SESSION_SECRET and FIELD_ENCRYPTION_KEY must each be >= 32 characters with >= 8 distinct
# characters (openssl rand -base64 48), and must be two DIFFERENT values: one signs the
# session cookie, the other encrypts stored credentials and seals the audit trail, and
# sharing them means a leaked cookie secret decrypts every stored credential. Production
# refuses to boot on a weaker value, a missing FIELD_ENCRYPTION_KEY or two equal keys, and
# names the variable; see docs/CONFIGURATION.md#field_encryption_key.
# For offense alerts on phones (the Mobile App) also set VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY
# (npx web-push generate-vapid-keys) — unset, the pair is ephemeral and every restart makes
# each phone re-enable alerts; see docs/CONFIGURATION.md → Web push.
npm install
npm run db:push        # creates required extensions (pg_trgm) + all tables
npm run dev            # hot-reload dev server on http://localhost:5000
```

Before you push: `npm run lint` checks the files you changed (type-aware ESLint, no formatting rules) and `npm run lint:ratchet` is the CI gate — no rule and no file may gain a finding over the committed baseline. See **[CONTRIBUTING.md → Linting](CONTRIBUTING.md#linting)**.

Three more gates meet a push before any test does, and each is cheap to run first:

| Gate | Where it runs | What it refuses |
|---|---|---|
| Secret scan | `.github/workflows/security-scan.yml`, every push and PR on any branch | A credential in **any** commit of the push, not just the tree — `.gitleaks.toml` allowlists the intentional test corpora and `.gitleaksignore` pins the reviewed placeholders, so a new hit is a real one. |
| SAST | same workflow | An ERROR-severity semgrep finding from the Node, Express, TypeScript and secrets rulesets (a tainted SQL string, a shell built from a request field, a hard-coded key). |
| Every test runs somewhere | first steps of `security-gate` in `ci.yml` | A `tests/*.test.ts` file that no CI lane names. It used to be possible to add a test, watch CI go green, and have it never execute; now the build fails and says which file. |

A new test is reached one of three ways — a workflow step names it, the `unwired-gates` lane runs everything no step names, or `destructive-gates` runs the files that DROP core tables — and the gate fails the build, naming the file, when one lands in none of them or in more than one.

Two more `.env` settings matter on a **from-source** install, because `install.sh`
normally handles both and a `git clone` does not:

| Setting | Why it matters from source |
|---|---|
| `BACKUP_DIR` | Where the Backup & Recovery dashboard writes. Unset, it defaults to `/var/lib/exsiem/backups`, which nothing has created for the account you are running as — the dashboard blocks **Create Backup** until it is writable. |
| `PUBLIC_BASE_URL` | The address other devices reach you at — **endpoint agents and phones both**. Unset, ExSIEM works it out per request: it uses the address you are browsing at when that is one another machine can dial, and otherwise falls back to this host's own LAN address, so an installer downloaded while you are on `http://127.0.0.1:5000` is never given an address that resolves to the endpoint itself. Set it and the guessing stops. **Set it if this host is on more than one network** — a server with wired *and* Wi-Fi up has two addresses, only one can be handed to agents, and ExSIEM picks the one its routing table uses to leave the network, which is not always the one your endpoints are on. **System Health → Reachability** names every network this host is on and marks which one agents are being given. |
| `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` | The server reaches feeds, the update check, AI providers, webhooks and cloud collectors **through your egress proxy** when these are set — https via a `CONNECT` tunnel with TLS still verified against the real server, `NO_PROXY` for loopback and peers, `EXSIEM_PROXY` to override the environment. The proxy is asked for the destination's checked **address** (IPv4 when it has one), not its name — a proxy that allows destinations by name needs their addresses allowed too. The boot line `Egress: …` says which is in effect. `EXSIEM_OFFLINE=true` for an air-gapped install. Details: [docs/CONFIGURATION.md → Egress proxy](docs/CONFIGURATION.md#egress-proxy-server). |

Both are documented with the exact commands in **[docs/CONFIGURATION.md](docs/CONFIGURATION.md)**.

**Using pnpm?** `pnpm install --frozen-lockfile` is supported and needs no manual
`pnpm approve-builds` step — the dependency build-script policy is committed in
`pnpm-workspace.yaml` as the `allowBuilds` map both pnpm 10 and 11 read, and
`package.json`'s `engines.pnpm` names exactly the pnpm range CI installs under —
every major from 10.33.0 up to, not including, 12 — so a version inside it has run
this install (pnpm enforces the range and tells you to upgrade rather than failing
obscurely). See
**[GETTING_STARTED.md → Installing with pnpm](GETTING_STARTED.md#installing-with-pnpm)**.

---

## Theming & Accent Color

> **Typography is now actually shipped.** `client/src/index.css` always *requested*
> Inter and JetBrains Mono, but nothing loaded them — every install rendered in
> `system-ui`. The app now bundles both as self-hosted variable fonts
> (`@fontsource-variable/inter`, `@fontsource-variable/jetbrains-mono`, imported in
> `client/src/main.tsx` — woff2 subresources in the Vite bundle, no CDN, offline-safe),
> and `tailwind.config.ts` exposes them as `font-sans` / `font-mono`. The browser
> theme-color meta and PWA manifest now match the dark canvas (`#070b14`) instead of
> the old red `#dc2626`. Enforced by `tests/ui-theme-foundation.test.ts`.

> **The `--sidebar-*` token group now actually drives the shell.** It was defined and
> wired into Tailwind but dead: `AppShell`/`SIEMNavigation` hardcoded `bg-[#080d1c]`
> and per-mode gray pairs. The shell now runs on `bg-sidebar`/`bg-background`/
> `border-border`/`text-muted-foreground` (token values were set to match the previous
> look, so the switch itself changed nothing visually), a `--success` token pair
> replaced the scattered hardcoded greens (button/badge success variants, status
> dots, glow/pulse utilities), and the dark theme gained a real elevation ladder
> (canvas 5% → card 8% → popover 11%) with hairline borders. Overlay-bearing shadcn
> primitives (dialog, popover, select, dropdown, input…) dropped their literal
> `bg-white dark:bg-gray-*` pairs for `bg-card`/`bg-popover`/`bg-background` tokens.
> Also enforced by `tests/ui-theme-foundation.test.ts` — including that the shell
> stays free of arbitrary `[#hex]` classes.

> **Chart colors are now token-driven too.** `client/src/lib/chartTheme.ts` is the one
> chart-color surface — `CHART_SERIES` (ten `--chart-*` tokens, both themes),
> `SEVERITY_COLORS` from `--sev-*`, shared grid/axis props — and the chart-bearing
> components/pages read it instead of the seven local hex palettes they used to
> declare, so recoloring from `index.css` finally reaches the charts. New layout
> primitives `PageContainer`/`PageHeader` (`client/src/components/layout/`) give
> migrated pages one canvas and one header row instead of 74 hand-rolled page shells.
> A **ratchet gate** (`tests/ui-theme-baseline.json`) pins every page's hardcoded-color
> count at **zero**: the migration is complete (the baseline started at 1,703
> occurrences across 86 pages and is now empty), so any page that reintroduces a
> hardcoded dark-only class goes red in CI.

The UI accent (buttons, links, focus rings, active nav, badges, chart accents) is
driven by a **single source of truth** — an 11-step accent scale — so you can
recolor the whole app, both light and dark themes and every page, from one place.

### Change the accent for the whole app (one edit)

Edit the `--accent-*` scale in **`client/src/index.css`** (the `:root` block):

```css
:root {
  /* ACCENT SCALE — single source of truth for the brand color.
     Bare "H S% L%" triples so hsl() can consume them and Tailwind opacity
     modifiers (e.g. bg-brand-500/20) keep working. */
  --accent-50:  214 100% 97%;
  --accent-100: 214 96% 93%;
  --accent-200: 213 93% 86%;
  --accent-300: 213 90% 77%;
  --accent-400: 213 87% 70%;
  --accent-500: 213 84% 64%;   /* base — cornflower #569bf0 */
  --accent-600: 214 74% 55%;
  --accent-700: 215 70% 46%;
  --accent-800: 216 66% 38%;
  --accent-900: 216 60% 31%;
  --accent-950: 217 58% 21%;
}
```

Change those values and rebuild (`npm run build`, or hot-reload in `npm run dev`).
That's the only edit needed — no page-by-page hunting.

### How it's wired (why one edit is enough)

- **Theme tokens reference the scale.** In `client/src/index.css`, both the light
  `:root` and the `.dark` block set `--primary`, `--ring`, `--accent-foreground`,
  and the dark sidebar's `--sidebar-primary` / `--sidebar-ring` to
  `var(--accent-…)`. Each theme picks the shade that keeps contrast correct for its
  background — **light mode uses `--accent-600`** (darker, for text/buttons on a
  light ground), **dark mode uses `--accent-500`** (brighter, for the deep-navy
  ground). So a single scale drives both themes without a contrast regression.

- **Tailwind utility classes reference the same scale.** `tailwind.config.ts`
  defines a shared `accentScale` that maps to `hsl(var(--accent-N) / <alpha-value>)`
  and applies it to three color names:
  - **`brand-*`** — the semantic name to use in **new** components
    (`bg-brand-500`, `text-brand-400`, `ring-brand-500`, …).
  - **`cyan-*` / `sky-*`** — remapped so the many existing hardcoded usages across
    pages (headers, icons, badges, gradients, the app shell) follow the same knob
    instead of literal colors. Opacity modifiers (`bg-cyan-500/20`) still work.

Because every accent surface — token-driven shadcn components **and** raw
utility-class usages — resolves through `--accent-*`, editing that one scale
recolors the entire product.

### Change ANY color (the full palette is variable-driven too)

Beyond the accent, **every Tailwind color family** the app uses
(`gray`, `slate`, `zinc`, `neutral`, `stone`, `red`, `orange`, `amber`, `yellow`,
`lime`, `green`, `emerald`, `teal`, `blue`, `indigo`, `violet`, `purple`,
`fuchsia`, `pink`, `rose`) is remapped to CSS variables. So the ~10,000 hardcoded
color utilities across the pages (`text-red-500`, `bg-gray-800`, `border-green-600`,
gradients, badges, icons…) are **all** driven from one place. In
`client/src/index.css` (`:root`) there is a **FULL PALETTE** block:

```css
:root {
  /* space-separated "R G B" channels so rgb(var(--x)/<alpha-value>) keeps
     opacity modifiers (e.g. bg-red-500/20) working. Seeded to Tailwind's
     defaults, so it's a no-op until you change a value. */
  --red-500: 239 68 68;
  --green-500: 34 197 94;
  --gray-800: 31 41 55;
  /* …every family × 11 shades (50–950)… */
}
```

`tailwind.config.ts` maps each family to `rgb(var(--<family>-<shade>) / <alpha-value>)`,
so changing e.g. `--red-500` recolors every `*-red-500` usage app-wide. This means:

- **Rebrand a whole hue** — e.g. make every `green` mintier — by editing that
  family's shades.
- **Global dark/contrast tweaks** — nudge the `gray`/`slate` ramps once.
- **No call-site edits** — the 10k existing usages already point at the vars.

> **Rule of thumb:** to recolor the app, edit `client/src/index.css` only —
> `--accent-*` for the brand accent, the FULL PALETTE block for any other hue, and
> the semantic tokens (below) for severity/charts. `tailwind.config.ts` is just the
> plumbing that points class names at those vars.

**Not yet variable-driven (small residual):** ~100 one-off *arbitrary* values
(`bg-[#123456]`) and some inline `style={{ color: '#…' }}` / SVG `fill` hex —
mostly in a few charts and decorative graphics. Those are literal by design; if you
want them under the palette too, replace the arbitrary hex with the nearest
`brand-*`/family class.

### Per-theme override (optional)

If you want a *different* accent hue in dark vs light (not just a different shade),
override the specific tokens inside the `.dark` block — e.g. point `--primary` /
`--ring` at a different value there. The scale stays the shared default; the
`.dark` overrides win for dark mode only.

### What is intentionally NOT part of the accent scale

Semantic colors are kept on their own tokens so they never move when you re-brand
the accent:

- **Severity** — `--sev-critical` / `--sev-high` / `--sev-medium` / `--sev-low` /
  `--sev-info` (red/orange/amber/blue) encode alert severity and must stay stable
  for at-a-glance triage.
- **Charts** — `--chart-1 … --chart-5` are the distinct data-series colors used in
  legends; recoloring them to the accent would collapse series that need to look
  different.

To retheme those too, edit their tokens directly in `client/src/index.css`.

---

## First Steps After Install

### 1. Register your admin account

On first visit to `http://localhost:5000` you'll be taken to the registration page. Create your account — it becomes the system admin.

Registration is followed by an **eight-step setup wizard**: a welcome, then Company Information, Team Setup, Notification Preferences, AI Model Configuration, Network Assets and Security Policies, ending at Launch Platform. The wizard follows the **industry** you pick on the first step — a managed service provider is asked about clients and client networks; an internal or public-sector SOC is asked about monitored business units, with "single organization — no external clients" as an answer. Each step is saved as you complete it, and **Launch ExSIEM** records the final one before taking you to the dashboard. Nothing there is irreversible — the answers are kept as setup context, and the live configuration behind each area (models, notification channels, policies) is edited on its own page afterwards.

Finishing the wizard means your organisation profile is recorded — **it does not mean the platform is monitoring anything.** The wizard ingests no log, sends no alert and contacts no AI model, so it cannot certify any of them; the four things that turn an installed platform into an operating one are a log source that has actually delivered events, an alert channel that has passed a send test, an AI model that has answered its probe, and a completed backup. Each is verified on its own page (`/log-sources`, `/notifications`, `/ai-models`, `/backup-dashboard`), and **System Health** (`/system-health`) reports what has been verified rather than what has been configured — an install that has never received an event is reported as such, not as green.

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

### 2a. Watch the readiness checks, not the wizard

Finishing the setup wizard records an organisation profile; it does not make the
platform *monitoring*. The dashboard (and the wizard's last step) shows a
**readiness card** with the conditions that do: a real source delivered an event
(demo data does not count), an alert channel passed a send test, a backup
completed, every administrator has MFA — each verified by measurement, each linking
to the page that makes it true. The sidebar carries a one-line setup strip until
all four are green. The wizard itself now writes through: its team step creates
real accounts (a one-time password, emailed when `SENDGRID_API_KEY` is set,
otherwise shown once), its alert step creates a channel *and sends the test*, its
AI step saves a model and runs its test, its assets step creates asset records, and
its organisation question sets the deployment shape (a single organisation gets no
tenant switcher).

### 3. Connect a log source

**Log Sources → "How to send logs"** shows where *this* install listens — syslog
UDP/TCP/TLS ports, OTLP, the HEC endpoint, Beats, NetFlow, the agent installer —
read from the running configuration, with copy-paste snippets for rsyslog,
syslog-ng, appliances, Filebeat and curl. A configured source reads *waiting for
first event* until something arrives.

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

**No real log sources yet?** Use the bundled generator to stream realistic synthetic
security logs for hours or days at a controlled rate — see
[Soak Testing — `generate_seclogs`](#soak-testing--generate_seclogs).

### 4. Configure an AI model (optional but recommended)

Go to **Settings → AI Models** and add one of:

| Provider | What you need |
|----------|---------------|
| **Anthropic Claude** | `ANTHROPIC_API_KEY` in `.env` |
| **OpenAI** | `OPENAI_API_KEY` in `.env` |
| **Ollama** (free, local) | `docker run -d -p 11434:11434 ollama/ollama` |
| Any OpenAI-compatible | Endpoint URL + API key |

Without an AI model, ExSIEM works fully — correlation rules, BLADE detection, alert stitching, and SOAR all run without AI. AI adds agentic investigation, file analysis, and natural language dashboard generation.

Installing a recommended model into the local Ollama instance is a **superadmin** action: every tenant shares that instance. (So is **Sync Users from LDAP** on the SSO page, which copies the deployment-wide directory's users into a tenant.)

### 5. Use the AI Analyst

Navigate to **AI Analyst** and type a natural language query:
- *"Investigate the SSH brute force from 192.0.2.45"*
- *"Show me all critical alerts from the last 24 hours"*
- *"What accounts were targeted in the ransomware scenario?"*

### 6. What a search hands back

A search answer opens with **what matched**, not just how many rows did.

The old answer was a count and a level tally — *"Found 12 log entries. 12
error-level events detected. Sources: sshd."* Twelve failed logins, one service
account, one source address, inside eleven minutes: all of that was in the rows
and none of it in the sentence, so an analyst got it by scrolling two hundred
cards and tallying by hand.

Now every search carries **facets** computed from its own results — top users,
source and destination IPs, hosts, actions, categories, sources and levels, each
with a count — plus the real time span of the events (first → last, not the
window you asked for). The summary sentence names the account, the address and
the span. **Clicking any facet value narrows the search** to it rather than
making you retype it.

Three things it will not do:

- **It never presents a partial answer as the whole one.** A long-range search is
  answered by PostgreSQL, ClickHouse and the cold archive; when one of them failed
  or was not read, rows could not be evaluated, or the count is a floor, Log Search
  says so above the numbers — *Partial result*, the tiers that did not answer, and
  **at least N** instead of a bare Total Logs — the same receipt the ExQL Explorer
  shows (*The completeness receipt* in [docs/EXQL_REFERENCE.md](docs/EXQL_REFERENCE.md)).
- **It never presents a sample as the whole result.** Facets are counted from the
  returned page, so when the result set is larger the panel says
  *"counted from the 200 rows returned of 40,000 — a sample, not the whole
  result"*, and the summary repeats the caveat. A top talker drawn from the first
  page of a large result is a sample, and calling it anything else is how a panel
  lies quietly.
- **An absent field is never a value.** A `table`/`fields` projection legitimately
  strips columns; those rows are skipped for that facet and a facet with nothing
  behind it is not rendered at all — the same rule the row badges already follow
  for a missing level.

**Every row shows the evidence.** The parsed summary is the headline and the
**verbatim device line** sits underneath it. That raw line used to be hidden
behind the Parsed/Raw toggle, which defaults to Parsed — so the default view of
every search showed the parser's *derivation* and the actual event cost a click,
on every row. Both are present now; the toggle only decides whether the raw line
starts expanded. A row whose payload was not retained says so plainly rather than
letting a summary read as evidence.

**And every field the parser extracted is on the row with it.** ExSIEM normalises
each event into a full ECS document — process name, pid, parent and command line;
file and process hashes; the DNS question; HTTP method and status; the URL; the
Windows event id and *named* logon type; cloud account; host OS; source geo; the
MITRE tactic and technique. All of it was stored and sent to the browser, and the
row rendered four fields of it. The rest now sits under the raw line, filterable,
in reading order: who and where, then what happened, then whether it is
known-bad, then the platform bookkeeping.

**Clicking any value narrows the search to it** — `process.name = "powershell.exe"`
— and so does clicking one in the detail dialog, which closes and re-runs.
A field the query engine cannot filter on renders as text rather than as a button
that would error, and a value long enough to be cut for display offers no filter
at all, because half a command line silently matches nothing. Same two honesty
rules as the facets: an absent field is never drawn as a blank, and when the list
is capped it says how many it did not show.

**One search across many customers (MSSP).** Tenant Scope → *Choose tenants…*
sweeps the same query over the tenants you pick — "this IOC hit Customer A,
check the others" — with hits counted per tenant. How many one sweep may name
scales with the deployment: **20 tenants per data node, so a single all-in-one
box sweeps 20 and each added data node adds 20** (ClickHouse counts too; a read
replica relieves dashboards and reports but does not raise the limit, because
searches read the primary). The picker shows the limit and how it was computed, and has a
filter, *Select all* and *Clear* for long tenant lists. Tenants are searched a
few at a time, never all at once, inside a time budget; any the budget does not
reach are listed as *not searched*, the result says *partial*, and **Search the
remaining N tenants** finishes the job in the same view. The knobs —
`SWEEP_TENANTS_PER_NODE`, `SWEEP_MAX_TENANTS`, `SWEEP_CONCURRENCY`,
`SWEEP_TIME_BUDGET_MS` — are in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md#cross-tenant-sweep-log-search).

### 7. Work the case queue from the top

**The shift starts on the landing page.** The Operations Center opens with three
questions answered from the live queue — **Mine** (your open cases, highest
triage score first), **Waiting** (how many open cases nobody owns, counted in
SQL rather than by the rows on screen) and **SLA at risk** (what breaches in
the next four hours) — with a **Take next** button that claims the top of the
pool with the same locking statement the queue uses and opens it. Each panel's
**All …** link opens the case queue on that exact tab. The raw offense list is
still there, below; it is no longer the first thing you see.

**Cases** is ordered by a **triage score**, 0-100, highest first — not by when the
case arrived. Start at the top and work down; that is the whole design.

The score is two halves, because both are real and either one alone makes a
queue people learn to ignore:

| | What it reads | Worth |
|---|---|---|
| **Threat** | severity, the linked offense's own risk score, evidence volume (log-scaled, so one noisy source cannot own the queue), IOC count | up to 60 |
| **Workflow** | SLA runway and breach, nobody assigned, no activity for days, age | up to 40 |

So a **medium twenty minutes from breaching its SLA with no owner outranks a
high nobody has to touch today** — which is the ordering a chronological list
gets exactly backwards.

**Every score shows its arithmetic.** Hover a score in the queue, or open the
case, and you get the factors that produced it with their points; they sum to
the number. A score you cannot interrogate is one you either ignore or trust
blindly, and both are worse than no score.

**You still win.** Set a case's **Priority** by hand and the score is held to
that band — critical 75-100, high 50-74, medium 25-49, low 0-24 — in *both*
directions, so marking something low genuinely quiets it and the queue shows it
as set by hand. Until someone sets it, the priority column is ignored entirely.

Scores refresh on every write to a case and once a minute in the background, so
the clock-driven half does not go stale. `?sort=created` on the list restores
the old newest-first order.

**Escalation is automatic, and there is nothing to switch on.** When a case
climbs a band on its own — its SLA ran down, nobody picked it up, its offense
got worse — the platform, on its own:

- **marks it**, raising the case to that band so the queue badge agrees,
- **records it** on the case timeline with the factors that carried it over, so
  the escalation is part of the chain of custody rather than a notification
  somebody deleted,
- **tells you**, one digest per tenant per sweep through whatever integrations
  you have connected (Slack, Teams, email), and pushes a live event so an open
  queue reorders itself.

Three rules keep that from becoming noise:

- It fires on the **crossing**, once. A case that sits at 80 for a week is one
  message, not ten thousand.
- **Cooling off is not news.** A case that drops back down says nothing, and can
  escalate again later if it climbs again.
- It **never overrules a person**. A case whose priority an analyst has set is
  held in that band, so it never becomes an escalation candidate and the
  platform stays quiet about a case a human has already judged.

Escalation only ever comes from the background sweep, never from your own edits
— raising a case's severity and then being told the platform escalated it is
how a notification channel gets muted.

**And the queue remembers itself.** The tab, the filters, the search and the
page live in the URL — `/cases?tab=mine&priority=critical&page=2` — so Back
from a case returns to exactly the view you left, a refresh keeps it, and a
filtered queue is a link you can send a colleague. The offense queue does the
same. The default view is the bare path; a URL only carries what you changed.

### 8. Find any case, by anything that is in it

The queue's search used to match three columns: the title, the description and
the id. None of those is what an analyst remembers. What they remember is the
comment where somebody wrote *"escalated to IR"*, the evidence record naming
mimikatz, the filename of the `.eml` that started it, the answer that came back
from the asset owner, the Jira key on the ticket.

**A bare word now searches all of it** — the case row, its tags, every timeline
entry, every piece of evidence, attachment names, information requests and their
answers, and the linked external ticket. Type `mimikatz` and you get the case
whose evidence mentions it, even though the word appears nowhere on the case
itself.

Add `field:value` to narrow:

```
status:open assignee:me severity>=high      what is mine and serious
is:unassigned due:<4h                       nobody owns it and it breaches today
tag:ransomware -tag:test created:<7d        this week, real, tagged ransomware
comment:"escalated to IR" has:ticket        we escalated it and raised a ticket
score>=75 OR is:breached                    everything that should already be open
```

`-` excludes, `OR` joins alternatives, quotes keep a phrase together, and
`created:<7d` means the last week while `created:>30d` means older than a month.
The **?** beside the box lists every field with an example you can click to
insert — that list is generated from the parser's own vocabulary, so the console
cannot suggest syntax the server rejects.

**A query it cannot run is refused, not silently emptied.** Mistype a field and
you get *"Unknown field \"assigne\""* under the box; a bad value names the values
that would work. Returning zero rows for a typo would say "you have no such
cases", which is a lie about the estate rather than a message about the query.

### 9. Tune it out, and see what that costs first

Suppression already worked: a matching event never becomes an alert, so it never
becomes an offense and never becomes a case. What did not exist was a way to
reach it from an investigation — tuning meant leaving the case, opening a
settings page, and retyping a field, an operator and a value from memory. The
person who *knows* a pattern is noise is the person with no spare five minutes,
so the noise stayed.

**Tune this out** now sits in a case's Quick Actions, and on the offense
underneath it. The options are built from that object's own event — not typed —
and **each one is measured against real history before it exists**:

| | |
|---|---|
| **Events it would have matched** | over a stated window, so the number is a decision rather than a statistic |
| **Other open cases that would not exist** | the number that separates a tuning from an outage |

The case you are tuning *from* is excluded from that second count — it is always
hit, so counting it would make every option read "1 affected" and tell you
nothing. A different live case resting on the same events is counted **and
named**. The rule it creates **expires in 30 days by default** — 7, 90 or
"permanent" are explicit choices in the dialog — and can be extended, shortened
or disabled later from Suppression Rules; a tuning made mid-investigation used to
become a permanent rule without saying so.

Three things it will not do:

- **It will not call an option safe.** `narrow` and `broad` are derived from
  those counts; the counts are printed beside them.
- **It will not hide an option that matched nothing.** Zero usually means a
  field is empty on these events, so the rule would be *inert*, not safe — and
  it says exactly that.
- **It will not cross the role line quietly.** An analyst can propose; applying
  needs a content developer, and when the server says so the dialog offers the
  proposal to hand over instead of a bare error. One write path, one audit
  trail.

And the object you tuned from **says so afterwards**: the case gets a timeline
entry naming the rule and the exact conditions it silenced, the offense gets a
note, and both are written by the request that creates the rule rather than by
the browser — so an entry of that kind always corresponds to a rule that really
exists. Without it, an alert that stops arriving six weeks later reads as an
environment that went quiet.

### 10. Work it without the mouse

Ordering the queue correctly only helps if getting into the work is cheap. The
old loop was six interactions per case — read the queue, pick a row, open it,
find assignment, choose yourself, confirm — and all six land inside the
analyst's own mean-time-to-acknowledge.

**Take next** (the button, or press `t`) is the whole loop in one action: the
server claims the highest-scoring *unassigned, not-yet-closed* case in your
workspace, assigns it to you, and opens it. Two analysts pressing it at the same
moment get two different cases — the claim is a single locking statement
(`FOR UPDATE SKIP LOCKED`), so nobody silently starts work somebody else already
owns. An empty queue says so; it is not an error.

Everything else on the queue is a key, so eyes stay on the screen:

| Key | What it does |
|---|---|
| `t` | Take the next case — claim the top of the queue and open it |
| `j` / `k` (or `↓` / `↑`) | Move down / up the queue; the focused row is highlighted — and it stays on the same case when the list reorders under it (after `a` the rescored queue re-sorts; the cursor used to be a row number and could land on a different case) |
| `Enter` | Open the focused case |
| `a` | Assign the focused case to me, without leaving the queue |
| `x` | Select the focused case for a bulk action |
| `/` | Jump to search |
| `Esc` | Clear the cursor and the selection |
| `?` | Show this list |

Keys are ignored while you are typing in a field or a dialog is open. The `/`
here and the ⌘K palette's own `/` used to answer the same keypress in whichever
order React happened to mount the two listeners — sometimes the palette popped
open on top of the search box this page had just focused. The queue now claims
`/` first (a capture-phase listener, which always runs before the palette's
default one), so it reliably reaches the queue's own search box instead.

**The case page speaks the same alphabet**, so the loop never passes back
through the queue:

| Key | Inside a case |
|---|---|
| `t` | Take the next case — claims it and *replaces this page with it* |
| `r` | Resolve (opens the disposition dialog — a resolution keeps its conclusion) |
| `i` | Mark in progress |
| `a` | Assign to me |
| `s` | Search the logs for this case's first observable |
| `u` | Back up to the queue |
| `?` | Show this list |

So a shift is `t` → work → `r` → `t`, without the pointer and without the list.
And opening a different case is a new page: nothing typed into the previous one
— a half-written resolution, a comment draft, a question for HR — follows you
to the next. (It used to: the router re-pointed one page at the new id and
every draft on it survived, so one Enter could write case A's verdict onto B.)
Every key also has a button, because a shortcut nobody is told about is a
shortcut nobody uses — and those buttons are the **first card** on the case,
not the sixth: status, assignee, Take next and Tune sit at the top of the right
column, above the briefing, the observables and the linked offense, so a state
change never starts with a scroll.

### 11. Give the issue an owner, from the issue

A case has had an owner since the beginning — the queue's `a` key, Take next,
the assignee picker. The **offense underneath it did not**, and the button that
looked like it did was worse than nothing: it opened a message reading *"Open
the Offenses list to assign an analyst"*, and the Offenses list has no assign
control either. So nothing in the product could set an offense's owner, and the
SOC command centre's **Analyst Workload** strip — which buckets open offenses by
exactly that field — read *Unassigned, 100%* on every install by construction.

The assignee picker is on the offense now, next to its case. It writes through
the same route an API client uses, which resolves a name or an email to a user
and **refuses a user from another tenant** — that check matters because the
column is a bare user reference with no tenant of its own, so without it an
offense could be handed to somebody who cannot even open it. Both places that
show an owner now print the analyst's name; they used to print the raw user id.

**And the list works in bulk.** Select a page of offenses — one noisy detector's
whole night — and acknowledge, close, or assign them in one action. Closing in
bulk keeps each offense's *first* resolution time, so it cannot inflate
mean-time-to-resolve; anything already closed is not reopened, and the
confirmation tells you when fewer rows changed than you selected rather than
claiming them all.

**And the state is set where the offense is read.** The same row on the offense
page now carries its status — acknowledge, resolve, close, or mark it a false
positive — next to the owner picker, so working an offense no longer means going
back to the queue to say what happened to it. The page sends only the new
state; the server stamps the time-to-resolve on the first resolution, keeps it
if you close later, clears it if you reopen, and refuses any change at all to a
closed or false-positive offense. Both controls disable there rather than fail.

**And the offense page answers the keys the case page taught you.** `a`
assigns it to you, `i` marks it investigating, `r` opens a settle picker (resolve, false positive or close — the case page's `r` opens its disposition dialog, so the key means the same thing on both), `s` searches
the logs for its first observable, `t` opens Tune, `c` opens its case or
creates one, `u` goes back to the queue, `?` lists them. Nothing is stolen
from a field you are typing into, and a closed or false-positive offense
answers `i` and `r` with why it will not change rather than with a request
the server refuses. The offense **queue** answers the case queue's keys too:
`j`/`k` move a cursor, `Enter` opens the offense, `a` assigns it to you, `i`
acknowledges it, `x` selects it for a bulk action, `/` jumps to search, `?`
lists them.

**And a click on the row opens the same place `Enter` does.** The queue used to
open a second, different copy of the offense on row click — its own timeline,
its own tabs, its own dialogs, nothing in common with what `Enter` or the
row's own **Investigate** button opened. One record, one page now: the modal
is gone, and everything it had that the page did not carries over — a
**severity** control beside status (frozen on a closed offense exactly like
status is), **Add Artifact** for registering an indicator by hand, and the
**live kill chain**, which reads this offense's own alerts and logs against
MITRE tactics rather than inferring a single stage from its category.

The page also carries two separate AI investigation panels — **Threat
Investigation** and **AI Investigation** — and until now nothing on either
said how they differed. They now do: Threat Investigation correlates IOCs,
MITRE technique mapping and playbook picks fresh on every visit and does not
save; AI Investigation is grounded in the offense's own evidence and writes
its result into the record, so it is still there next time you open the
page.

**SIEM Alerts' own per-alert "Investigate with AI" button carried a third,
unrelated copy of this same panel** — and when its call failed for any
reason (an expired session, the provider down, a timeout), it silently
substituted a plausible-looking write-up built from the alert's own fields,
with nothing to say the AI never actually ran. It now names the real failure
the same way the offense page's panels do — not permitted, timed out, a
service error, or genuinely unconfigured — and opens with "Manual
investigation required" so the fallback reads as one. The Artifacts page's
two links back to an offense (the "Offense: …" badge and a closed offense's
**View** button) pointed at `/offenses?id=…`, a query param the offense
queue never read; both now open the offense itself.

**And when it lands on you, you are told.** The bell in the top bar used to be
a link to the offense queue with a dot on it whenever *any* offense was active —
the same dot for everyone on the shift, saying nothing about you. It is a
personal inbox now: a case or an offense assigned to you, an answer to an
information request *you* raised, and a case of yours inside four hours of its
SLA (or past it) each put one row in it, with a link to the record. The count on
the bell is your unread; opening a row marks it read and takes you there, and
**Mark all read** clears the lot. The actor is never told about their own
action, the same event never lands twice, and nobody can read or clear anyone
else's rows. The queue's active-offense count is still there, as the last row
of the menu. Served by `GET /api/me/notifications` and the two `…/read` routes
beside it.

### 12. Pivot from a case straight into the logs

The first question anyone asks about a case is *what else did this touch?* — and
answering it used to cost five interactions: select the address, copy it, open
the palette, paste, enter. ExSIEM ships Log Search, ExQL, saved searches, a hunt
workbench and federated search, and the ⌘K palette was the only thing in the
product that could put a value into any of them.

**A case now reads its own words and offers them.** Open a case and the
**Observables** panel lists every IP address, file hash, domain, mailbox and CVE
named in its title, description and evidence:

- **Click a chip** → Log Search runs for that value.
- **Click the terminal button beside it** → ExQL opens pre-filled, for when the
  answer needs a query rather than a lookup. Refine, don't retype.

Offense pages carry the same panel. A record with nothing to pivot on shows no
panel at all rather than an empty one.

**And every chip carries a verdict.** The Observables panel asks the threat-intel
enrichment for its addresses, hashes and domains, and a chip that is
**known bad** says so in red with the number of sources; hover it for which feeds and
which tags. That enrichment now consults your *own* threat-intel feeds — the
indicators the platform ingested for exactly this question — so a match on a
subscribed feed is a verdict on the case page, not a lookup one page away. It
used to answer only from VirusTotal and AbuseIPDB when keys were configured, and
from a local heuristic when they were not, and never from the feeds.

The extraction is deliberately conservative, because a chip that leads nowhere
teaches people the whole row is noise: IPv4 octets are range-checked (so
`999.1.1.1`, and this product's own `2.1341.0` version string, are not
addresses), and a "domain" whose last label is a file extension is a filename —
`evil.exe`, `invoice.pdf` and `dump.zip` never become chips. A 64-character hash
is offered once, not also as the shorter runs inside it.

**And the way back is one click.** A search opened from a case carries the
case with it: Log Search names it at the top, and any result's detail view has
**Attach to case**, which saves the line as log-snippet evidence — the raw line
the device sent when the row still has one, the parsed message only when it
does not, with the query that surfaced it recorded alongside — and rescores the
case. A search that did not start from a case offers your open cases instead.
That used to be copy, back, Add Evidence, Log Snippet, paste, title, save.

**And the ⌘K palette knows your records.** It searched pages and offered to hand
your text to Log Search or ExQL; it never looked at your own cases and
offenses. Now a word from a case or offense title — "beaconing", the host, the
detector — lists the matching records under **Cases** and **Offenses** as you
type (after a short pause, at least two characters), and Enter opens the one you
meant. The lists come from the same search the queue pages run, so a case is
found by anything hanging off it: a comment, an evidence record, a Jira key.
A record you open from the palette is remembered under **Recent records**, its
own group above the recent pages — it used to be pushed into the six-slot page
list, where it could never be shown and only evicted a page.

**Every tab is named for what it shows.** The browser tab reads "Cases ·
9f3c1a2b · ExSIEM", "Log Search · ExSIEM", and so on — the same name as the
page header, with the record id where there is one — so a case, an offense and
a search open side by side are three tabs you can tell apart, and history and
bookmarks say what they are. Every tab used to carry index.html's one static
title.

**One search bar, not three tabs.** Log Search used to split Filters and ExQL
into their own tabs — both exact, neither ever touching a model, yet an
analyst had to pick one before typing anything, and the quick-filter fields
vanished the moment you were looking at the ExQL box. They now live under one
**Search** tab: the ExQL bar on top, the same allowlisted quick filters
(source IP, message contains, user, plus the shared level/category/source/time
range controls) always visible beneath it, never hidden behind a tab of their
own. The bar is authoritative the instant it has text and runs verbatim; an
empty bar falls back to whatever the quick filters compile to, so you never
need the syntax just to use the fields. **Ask AI** stays a second, clearly
labeled tab of its own — natural language needs a different box and different
affordances, so it stays a deliberate choice instead of folding into the same
input. Two tabs now, not three.

**Log Search remembers its last run.** The query that ran, its time range and
which of the two tabs — Search, Ask AI — it ran from all go into the
URL when you run a search — not as you type — so Back from a row, an
offense or a case returns to the results you had **on the tab you were
reading them from**, a refresh keeps them, and the URL is a search you can
hand to someone. The search that came from a case keeps the case with it. An
"Ask AI" question used to re-run correctly but reopen on the Search tab, so
the box actually holding what you asked was never the one on screen — now the
mode rides along with the query. (A link saved from before the two tabs
merged still opens on the Search tab — the view it would have shown anyway.)

The URL used to stop at the query and time range: Back or a shared link reset
the Level/Category/Source filters to "all" and a superadmin's tenant sweep
back to your own tenant, so a filtered, scoped search read back as its own
broader, unscoped one. They now ride along too — and three OTHER places that
had quietly drifted to reading the live search box instead of the query that
actually ran (narrow-to, the case-evidence "Attach to case" button, and a
sweep digest's tenant drill-down) now read the same one receipt a single
shared function builds, so all three agree with what's on screen rather than
each keeping a partial, independent copy of it.

**Ask AI only shows up once it can actually answer.** The tab used to render
for every tenant regardless of whether a model was configured, so an analyst
with no AI provider set up saw a natural-language box that could only ever
degrade to a keyword guess — and only found out after running a search.
`GET /api/logs/ai-search-available` now resolves the same model a real
question would use (task assignment, per-user access, tenant lock, a usable
credential) and the tab, its input, the Learned Searches card and the sample
natural-language queries are hidden entirely until that resolves true. With
no model configured, Log Search is just the one search bar and its quick
filters — the same deterministic search QRadar, Splunk or XSIAM analysts
already know — until a model is added under **Settings → AI Models**.

That check used to stop at *could a client be resolved* — a tenant that had
exhausted its monthly AI token budget still saw the tab lit, since the budget
is enforced separately, on the call itself, and every "AI" search would then
silently downgrade to the keyword heuristic with no hint why. The check now
asks the same budget question the real call does. It was also blind to a
superadmin's own page-local tenant sweep: viewing the cross-tenant aggregate
while sweeping specific tenants asked only about the aggregate (platform-wide
models only), not the one tenant the sweep's own natural-language translation
would actually run against — it now asks about that tenant instead.

**A plain-English question has two readers, and the page says which one
answered.** The first is the model you configured. The second is the
built-in translator (`server/nlHeuristicTranslator.ts`), which answers when
no model is configured, when the tenant is over its monthly AI budget, when
the model's own query fails validation twice or drops an indicator you typed,
and whenever prose goes into the **Search** tab, whose promise is "never a
model". That translator used to be a private function inside the routes file
that nothing exercised, and measured against the page's own twelve sample
questions it handed nine of them to the engine verbatim — the English word
"and" read as a boolean operator — while "brute force" became a category no
parser writes, "the last 15 minutes" silently widened to 24 hours, and "top
10 domains" grouped by source IP. It now reads a topic as the engine's own
fuzzy source for it (`bruteforce`, `ransomware`, `c2`, `lateral`, `ssh`,
`winlog`, …), keeps every literal you typed (hosts, hashes, domains, event
ids, tool names, quoted phrases), passes time through in the engine's grammar
(`last 15m`, `last 2w`, `yesterday`, `this week`), and resolves a field named
in prose through the ExNorm model, so "top 10 destination ports" groups by
the destination port. The classifier that decides typed-ExQL-versus-prose no
longer calls a sentence ExQL because it opens with a source word ("firewall
denies in the last 2 weeks") or a ranking phrase ("top 5 processes by host")
— those used to run verbatim with the model never consulted. The result strip
now names the reader and the reason: **AI model unavailable** (no model
answered), **its query was rejected** (your model answered; the server
refused the query and the built-in translation ran instead — the old banner
told that analyst to go and configure a model), or **Search mode never calls
a model**. A superadmin's cross-tenant aggregate view, which the availability
check lit but the search then quietly refused, asks the platform-wide model
like any other view. The **Time Range** dropdown now wins over a window the
model invented: the prompt tells it to always include one, so a question
that names no time came back as `last 24h` and the dropdown set to seven
days was silently ignored — a time you type into the question is still
yours, and "between 2026-07-01 and 2026-07-02", "since" and "until" dates
now pass through as explicit bounds. Prose typed into the Search tab is
metered on the ordinary search budget, not the ten-per-five-minutes AI
allowance it could never spend. **Threshold hunts validate now.** `stats count by
sourceIp | where count > 50` runs exactly as written — the engine aggregates in
memory and filters the groups — but the validator read `count` against the base
columns and called it unknown, so 26 of the engine's own 352 syntax-help examples
failed its validation and Ask AI refused every model answer of that shape, the
commonest shape of a detection question. The validator now knows what `stats`,
`count`, `top`, `rare`, `timechart` and `ioclookup` produce, and a gate runs every
help example through it. And **Learned Searches** store the model's own query
again: they had been storing the query as executed, with that day's dropdown
filters and custom date bounds baked in, so an exact repeat replayed a stale
window and inserted a new row each time instead of counting a reuse. The
gate for all of it runs the page's sample questions through the translator
and reads every answer back through the engine's own parser
(`tests/nl-search-heuristic.test.ts`).

**A keyword finds the events it appears in — anywhere in the event, with no
AI.** Type `fin-db-07`, `jsmith`, `evil-login.example` or `Firewall` into the
search bar and you get every event where that text occurs: in the message,
the source (the sending host or product), the user, either IP address, the
category or the action, or **any value in the event's payload** — the
normalized fields and the raw record the sender posted, including keys
ExSIEM does not map. Field *names* never match (`host` does not match every
event that has a host), nor does ExSIEM's own bookkeeping. Several words must
all appear (`jsmith failed`); `"quoted text"` is one exact phrase; `a OR b`
takes either; `NOT x` excludes. A word that also names a log family —
`firewall`, `auth`, `blocked`, `dns`, `fortigate` — matches that family's
logs **or** the events that mention it, so `Firewall` finds the pfSense block
and the "Windows Firewall has blocked…" event alike, and `Firewall blocked`
applies both words. Before this a bare word searched the message text only:
a host name in the event's source and payload, a user, a URL in the payload
returned nothing, with or without a model. Plain English works the same way
without AI — "payload contains ZX-4411", "logs containing fin-db-07" and
"hostname fin-db-07" search for the thing named, `user jsmith` asks for that
user's events (it used to search the user directory) — and a plain-English
search on a server with no model is charged to the ordinary search budget,
not the ten-per-five-minutes AI one, which used to answer the eleventh
keyword search with *429 Too many AI search requests*. `message:x` still
looks only at the message, and is the faster choice over a very large window:
the message has an index, the payload does not. The rule is the same on the
hot store, ClickHouse and the cold archive; the full reference is
[docs/EXQL_REFERENCE.md § Keyword search](docs/EXQL_REFERENCE.md#keyword-search)
(`tests/keyword-search-finds-a-word-anywhere.test.ts`).

**The search bar suggests the hosts this tenant has seen, as you type.** Type
`host:fin` and a dropdown lists `fin-db-07.corp.example`, `fin-app-01` and the
rest, each with when it was last seen; type a bare word like `fin-d` and the
hosts it could be the start of are offered as `host:<name>`; `user:js` offers
the users. ↑/↓ and Tab or Enter pick one. The **Host** and **User** quick
filters drop down the same lists — an empty box shows the most recently seen.
The names come from the tenant's own logs as they are stored, from its
registered agents and from its network assets, and the logs already stored are
read the first time anyone asks, so it works on an existing install straight
away. No AI involved. Details:
[docs/EXQL_REFERENCE.md § Suggestions as you type](docs/EXQL_REFERENCE.md#suggestions-as-you-type)
(`tests/search-suggests-hostnames-it-has-seen.test.ts`).

**The other plain-English surfaces were audited the same way, and five of
them were not doing what their pages said.** An AI-drafted **SOAR playbook**
could never auto-fire: the generator's own prompt taught a trigger of
`"severity": ["critical","high"]` and the engine compared that list to a
string, so it never matched — the engine now reads a list as "any of", the
prompt uses the engine's own keys (`alertSeverities`, `minSeverity`), and a
draft's conditions are rewritten onto them. The generate dialog saved drafts
through a route that had no field for the execution policy the draft was
generated under, so the boundary this README says is "re-checked from the
saved playbook on every run" was never stored from the UI, and it never read
the server's verdict, so a draft with blocking errors saved like any other —
the route stores the policy now and the dialog shows the errors and refuses
to save an invalid draft. **Correlation-rule generation** invented field
names, listed no operators, had no way to say "per source IP" (its own
placeholder, "five failed logins from the same IP", produced a tenant-wide
threshold), never named its time unit, used a rule type the save route
refuses, and taught an example that matched nearly every event; the prompt is
now grounded in the typed columns, the ExNorm field names and the engine's
operator list, carries `groupBy` / `uniqueField`, and the response carries
the save route's own verdict so the page can show what would be refused
before you apply — and an applied draft starts disabled, like an AI SOAR
draft. A **generated dashboard's** widgets threw on render because the
generator writes severity as a string and the renderer called `.join` on it.
The **AI Analyst** named the configured model as the planner when its
keyword fallback had chosen the actions — on the page, in the history record
and in the signed provenance — and silently dropped every response action it
had proposed but refused; it now says who planned, why the model did not,
and what was proposed and not executed, and both of its model calls name the
user so per-user model restrictions apply. The older `/api/siem/ai-log-search`
route said "no model was invoked" in the same response as `modelInvoked:
true`, and matched `severity:high` against a column that only holds
error/warn/info/debug. All of it is pinned in
`tests/nl-surfaces-contracts.test.ts`, with the model mocked.

**The second pass over those surfaces.** A **General** question in the AI
Analyst was silently scoped to whichever offense was last selected (the
selection is restored from the browser session), and its actions wrote
"AI: …" entries to that offense's timeline — the offense now rides along only
for an Offense analysis. A **threat hunt's** "Analyze Evidence" said "AI
analysis has been generated" whether a model wrote it or the built-in
rule-based summary did, and never named the user, so per-user model
restrictions did not apply there; the response now says who wrote it, the
toast says so, and a rule-based analysis carries a notice when the hunt is
reopened. A **SOAR refinement** was generated and validated with no execution
policy at all, so a playbook saved as "local only" could be refined into one
that notifies or reaches out — the stored policy governs refinements now —
and an **alert-triggered** draft that read a field alerts never hydrate
(`{{triggerData.sourceIp}}`) reported itself valid because the trigger
contract was only checked for offense-seeded drafts. The **BLADE** "Ask in
natural language" card ignored everything the search route says about how it
read the question, and called log rows "anomalies" when the query had not
reached the anomaly store; it shows the fallback reason and says which store
answered. The older `/api/siem/ai-log-search` route treated ANY colon — a
time, a URL, a MAC address — as a structured token and switched the model
off; only its known token names do now, and an intent may name a 90-day
window (a 30-day cap silently turned "last 90 days" into a literal search).

**The ExQL box fixes its own missing colons.** Type `sourceip 8.8.8.8` — the
natural way to write it, muscle memory from another SIEM — and it used to
just fail with no hint why. The box now recognizes a known field the moment
you finish typing the value next to it and offers `sourceip:8.8.8.8` back,
one Tab away; typing a partial field name (`sourc`) completes it
(`source:`, `sourceip:`, `source_ip:`) the same way. No AI involved — the
suggestions are read from the exact field list and shortcut aliases
`server/exqlEngine.ts` accepts, so nothing is ever suggested that the query
would then refuse.

**One result-status strip, not up to six stacked banners.** A single search
used to be able to surface its AI-interpretation box, its exact-search
receipt, its AI-unavailable notice, its evidence-store-fallback explanation,
its unverified-zero fault warning and its non-fatal-warnings list as up to
three independently bordered, independently colored boxes, stacked with
their own padding before a single result row rendered. They now share one
strip: its border and background are set by the single most severe signal
present (an unverified-zero fault outranks everything; a non-fatal warning
or an AI-unavailable fallback outranks a plain exact-search receipt or an
AI-interpreted answer), and every signal that applies for this result
renders as a row inside it, divided by a hairline rather than a border of
its own. Nothing about what any individual signal says changed — only what
wraps them.

**The quick-filter text box runs the predicate it claims to run.** Typing a
bare word or phrase into the Filters text field used to compile to a quoted
fragment with no field name (`logs "ransomware" | head 200`), which never
reaches a `message` predicate at all — the engine's free-text parser silently
dropped an unrecognized single word entirely (0 of 412 logs actually
matched, yet every row came back) and truncated a multi-word phrase to its
last term (`"Failed password"` became `message contains password`), all
while the receipt above the results still read "Exact search — ran verbatim."
The field now compiles to the explicit `message:"..."` predicate, so the
query that runs is always the query the receipt claims ran, in full.

**The result summary is titled by how it was produced, not always "AI."**
Every search used to render a card titled **AI Analysis Summary**, whether
the result came from an exact Filters/ExQL query or a natural-language one —
but the summary text and risk labels underneath it are always generated by
the same deterministic, rule-based scoring (no model call, ever, for this
card). It's now titled **Deterministic Result Summary** for an exact query
and **Heuristic Summary** for a natural-language one, each with a one-line
note underneath saying so, so the card never implies a model judgment that
didn't happen.

**AI Analyst keeps what you were doing.** Your question, its settings, and
the last investigation you ran are restored if you leave the page — an
offense link, the sidebar, the search palette — and come back, instead of
starting over blank every time something else catches your eye mid-thought.

### 13. The scoreboard keeps itself

ExSIEM scores analysts — points, ranks, badges, streaks, a leaderboard and a
team summary — and the point of that is to make people faster, not to decorate a
page. So **the work paths award the points themselves**. There is no button to
press and nothing to remember:

| Finish this | and this is credited, to whoever did it |
|---|---|
| Resolve or close a **case** | `case_resolved` — 15 |
| Resolve or close an **offense** | `offense_resolved` — 15, plus a speed bonus under 30 min (10) or under 5 min (25) |
| Conclude a **threat hunt** | `threat_hunt_completed` — 12 |
| Complete a **SOAR playbook run** you triggered or approved | `playbook_executed` — 3 |
| Submit a **false-positive** verdict on an alert | `false_positive_identified` — 3 |
| Submit a **true-positive** verdict on an alert | `true_positive_found` — 8 |

Three properties make that safe to leave switched on:

- **Nothing is taken on trust.** Every award re-reads the product's own record —
  the case's `closed_by` or its chain-of-custody timeline, the offense's audit
  event, the hunt's assignee, the execution's trigger — and credits only the
  person that record names. Closing something an automation closed earns
  nothing.
- **The same work is never paid twice.** Each (analyst, action, entity) is
  written to a ledger; a repeat is a no-op, so a retried request or a second
  cluster worker cannot inflate a score.
- **Scoring never breaks the work.** The credit is fire-and-forget: an
  investigation is never rejected because a leaderboard failed.

MTTR comes from each entity's own timestamps, never from a request body, and the
streak is derived from consecutive days of *verified* activity.
`POST /api/soc-metrics/record` still exists for an explicit claim, and goes
through exactly the same verification.

### 14. One clock, and it says which one

Every timestamp in the UI comes from one formatter, in one layout, with the zone
named on the value — `2026-10-07 14:05:09 UTC`, or `2026-10-07 10:05:09 EDT`. A
row can be put beside a raw UTC log line, or beside a colleague's screen in
another zone, and read without guessing which clock it is on. The user menu
(top right) holds the preference: **local or UTC**, and **24-hour or 12-hour**.
It is kept per browser, takes effect on every open page at once, and defaults to
local time on a 24-hour clock. A missing or unparseable timestamp renders as `—`,
never as `Invalid Date`. Chart axis ticks are the one place the suffix is left
off; the tooltips and rows beside them carry it.

---

## Soak Testing — `generate_seclogs`

`./generate_seclogs` streams realistic, randomly generated security logs into a
running install over syslog (UDP or TCP) at a controlled rate, for minutes or
for days. It exists for **long-run soak tests**: proving ingestion, correlation,
alerting, and retention hold up over a full day of continuous traffic without
wiring up real log sources first.

It also seeds the **IOC store** on request and then salts the generated logs
with those exact indicators, so IOC matching fires and raises real offenses.

```bash
# 2-hour soak at 50 EPS with IOC-driven offenses
./generate_seclogs --2hrs --eps 50 --iocs --email admin@corp.local --password '...'

# 24-hour overnight soak, backgrounded, output kept for review
nohup ./generate_seclogs --24hr --eps 100 --iocs \
  --email admin@corp.local --password '...' > /var/log/exsiem-soak.log 2>&1 &

# See exactly what it emits without sending anything
./generate_seclogs --30s --eps 5 --dry-run
```

The installer copies it to the install directory, so on a deployed host it is
`/opt/exsiem/generate_seclogs`. It needs Node.js 20+, which every install
already has.

### Options

| Flag | Meaning |
|------|---------|
| `--2hrs` `--24hr` `--30m` `--45s` `--7d` | Duration shorthand — `--<number><unit>` |
| `--duration 2h` | Explicit duration (`s`/`m`/`h`/`d`, or bare seconds) |
| `--forever` | Run until interrupted |
| `--eps <n>` | Events per second (default `20`, ceiling `100`) |
| `--force-eps` | Allow a rate above the 100 EPS ceiling |
| `--burst-rate <0..1>` | Per-second chance of starting an attack campaign (default `0.02`; `0` disables) |
| `--host <ip>` / `--port <n>` | Syslog target (default `127.0.0.1:5514`) |
| `--proto udp\|tcp` | Transport (default `udp`) |
| `--dry-run` | Print to stdout instead of sending |
| `--iocs` | Seed indicators via the API, then salt logs with them |
| `--ioc-count <n>` | Indicators to seed (default `24`) |
| `--ioc-rate <0..1>` | Fraction of events carrying an indicator (default `0.04`) |
| `--api <url>` | API base URL (default `http://127.0.0.1:5000`) |
| `--email` / `--password` | API login for IOC seeding (or `$EXSIEM_EMAIL` / `$EXSIEM_PASSWORD`) |
| `--require-iocs` | Abort if IOC seeding fails (default: warn and keep streaming) |
| `--seed <n>` | Deterministic generation |
| `--stats-interval <s>` | Throughput line cadence (default `15`, `0` = off) |
| `--quiet` | Suppress the periodic stats line |

The **100 EPS ceiling is deliberate**: the generator runs beside the SIEM during
a soak, and a runaway rate competes for CPU with the very thing being measured.
`--force-eps` is the explicit opt-out.

### What it generates

Background traffic models a mid-size enterprise — firewall (UFW and JSON), Linux
`sshd`/`sudo`/`cron`, Windows security events (4624, 4625, 4672, 4688, 4720,
4768, 5140), web access logs, DNS, EDR detections, VPN, and CloudTrail.

On top of that noise, six **multi-stage attack campaigns** fire as coherent
bursts so correlation and threshold rules have real patterns to match:

| Campaign | Shape |
|----------|-------|
| SSH brute force | Repeated failures from one source → occasional success → `sudo` escalation → new user → `/etc/shadow` read |
| Password spray | One source, many accounts, single attempt each → occasional 4624 → 4672 → Domain Admins enumeration |
| Port sweep | Sequential blocked connections across 12–20 ports from one source |
| Web attack chain | Scanner UA → traversal → SQLi → shellshock → web-shell upload |
| C2 beacon | Repeated DNS lookups of a bad domain + small periodic egress → EDR detection |
| Data exfil | Share access → large sustained outbound transfers |

All external addresses come from the RFC 5737 documentation ranges
(`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`), so synthetic traffic can
never be confused with — or attributed to — a real host.

### Watching it land — `watch_seclogs`

`./generate_seclogs` reports what it **sent**. `./watch_seclogs` shows what the
SIEM actually **stored** — a live dashboard of ingest rate, alerts and offenses,
read straight from PostgreSQL. Run the generator in one terminal and this in
another:

```bash
./watch_seclogs                  # live dashboard, refreshes every 2s
./watch_seclogs --interval 5     # slower refresh
./watch_seclogs --once           # one snapshot, then exit
./watch_seclogs --once --json    # machine-readable snapshot for scripts
```

```
╔══════════════════════════════════════════════════════════════════╗
║  ExSIEM — live log ingest                 2026-08-11 06:27:51    ║
╚══════════════════════════════════════════════════════════════════╝

  INGEST RATE
    now (10s)       36.3 EPS  ████████████████████████  peak 36 EPS
    last 60s       1,641 logs
    last 5m        2,201 logs
    last 1h        2,201 logs      last 24h 3,601 logs

  TOTALS
    logs stored    3,601         alerts        73  (+41 in 5m)
    IOCs              24         offenses      42  (+15 in 5m)

  TOP SOURCES (5m)              TOP CATEGORIES (5m)
    unknown           380          authentication       978
    fw-edge-01        321          firewall             610
    fw-core-01        289          application          201
```

| Flag | Meaning |
|------|---------|
| `--interval <s>` | Refresh interval (default `2`) |
| `--once` | Print one snapshot and exit |
| `--json` | JSON output (implies `--once`) |
| `--no-clear` | Append instead of redrawing — use when piping to a file |
| `--top <n>` | Rows in the top-sources/categories tables (default `5`) |
| `--db <url>` | PostgreSQL URL (default `$DATABASE_URL`, else the `.env` below) |
| `--env <path>` | Read `DATABASE_URL` from this `.env` (default `/opt/exsiem/.env`, then `./.env`) |

It finds the database on its own from the install `.env`, reading only the
`DATABASE_URL` line rather than sourcing the file — an install `.env` also holds
session secrets and the cold-master key, and none of that belongs in a monitor's
environment.

Above a million rows the stored-logs total switches to PostgreSQL's row
estimate and is marked `~`: an exact `count(*)` walks the whole table, and a
monitor must not become the load it is measuring. Windowed counts stay exact —
they ride the `(tenant_id, timestamp)` index.

To record throughput across an overnight soak instead of watching it:

```bash
./watch_seclogs --no-clear --interval 60 >> /var/log/exsiem-soak-rate.log &
```

### Built for multi-day runs

Constant memory (the campaign queue is hard-capped), carry-over pacing that
stays accurate even at low EPS, a throughput line every 15 s, automatic TCP
reconnect if the SIEM restarts mid-soak, and a clean summary on `SIGINT`/`SIGTERM`.

```
[soak] 00:00:40 elapsed | 1,592 sent | 39.8 EPS now | 39.8 EPS avg | campaigns 1 |
       ioc-salted 61 | queued 0 | errors 0 | remaining 00:00:20
```

Expect the stored event count to be **lower than the sent count** — that is the
log gate doing its job (dedup, noise filtering, per-source rate limits), not
lost data.

---

## Load & Chaos Testing — `mock_seclogs`

`generate_seclogs` is a soak tool, deliberately capped at 100 EPS so it never
competes with the SIEM it is measuring. `mock_seclogs` is the opposite tool: an
EPS-adjustable firehose for **capacity, backpressure and parser-robustness**
testing, with a malformed-input generator attached. It runs as a service until
you stop it, or for a duration you set.

```bash
./mock_seclogs -h                                   # every setting, with defaults
./mock_seclogs --host 10.0.0.10                     # 100 EPS until Ctrl-C
./mock_seclogs --2h --eps 50000 --proto tcp --workers 4
./mock_seclogs --host 10.0.0.21,10.0.0.22 --eps 30000   # two collector nodes
./mock_seclogs --eps 2000 --malformed-rate 0.2      # 20% of events corrupted
./mock_seclogs --duration 10m --profile ramp --eps 100 --ramp-to 100000
./mock_seclogs --sample 20                          # see what it emits, send nothing
```

The default port is **5514** — the port ExSIEM itself binds (`SYSLOG_PORT`), so
a stock standalone install needs no `--port` at all. Use `--port 514` for a
collector or relay on the well-known syslog port. Run `--check` first if you are
unsure which one is open: a wrong UDP port sends perfectly and lands nowhere.

| Area | Flags |
|------|-------|
| Target | `--host <ip[,ip...]>` `--port` `--target host:port` `--proto udp\|tcp` `--balance rr\|random` `--connections` `--framing lf\|octet` `--mtu` `--check` `--dry-run` `--sample <n>` |
| Rate | `--eps <n>` `--max-rate` `--workers <n\|auto>` `--profile constant\|ramp\|sine\|burst\|step` `--ramp-to` `--ramp-time` `--steps` `--wave-min` `--wave-period` `--burst-every` `--burst-for` `--burst-mult` `--jitter` `--max-events` `--tick-ms` |
| Duration | `--forever` (default) `--duration 90m` `--30s` `--2h` `--7d` `--1w` |
| Content | `--families` `--exclude-families` `--formats` `--parsers` `--corpus` `--no-corpus` `--mutate full\|light\|none` `--hosts` `--users` `--attack-rate` `--wrap` `--wrap-rate` `--facility` `--severity` `--seed` |
| Malformed | `--malformed-rate <0..1>` `--malformed-kinds <a,b>` `--malformed-size` `--malformed-only` |
| Performance | `--pool auto\|off\|<n>` `--pool-ttl` `--no-pool` `--max-inflight` |
| Service | `--stats-interval` `--json-stats` `--quiet` `--log-file` `--pidfile` `--print-systemd` |

**What it sends.** Every event is drawn at random from the fixture corpus
(~3,150 labelled vendor lines covering the whole parser library, re-timestamped
and re-addressed on every send) and ~80 built-in vendor templates that render
from scratch — so it still works with no corpus present. Measured with the real
`parseLogLine()`: **100% of generated events reach a real parser, across ~1,290
distinct parsers per 3,000 events.** Firewall, EDR, cloud, identity, IDS, email,
container, OT, DLP, WAF, VPN, database, DNS, SaaS, vuln, threat-intel and AI
control-plane logs, in syslog/CEF/LEEF/JSON/KV/CSV/TSV shapes.

**Malformed logs, on purpose.** 17 individually selectable corruption kinds —
`truncate`, `overlong`, `bad-pri`, `bad-timestamp`, `json-broken`, `kv-broken`,
`csv-broken`, `huge-field`, `null-bytes`, `invalid-utf8`, `newline-injection`,
`empty`, `unicode-abuse`, `ansi-escapes`, `dup-delims`, `header-only`,
`binary-blob` — applied to the finished wire bytes, so the syslog header is in
scope too. `./mock_seclogs --list-malformed` explains each one.

**Run it as a service.** It writes its own systemd unit, options included:

```bash
./mock_seclogs --eps 5000 --host 10.0.0.10 --forever --print-systemd \
  > /etc/systemd/system/mock-seclogs.service
systemctl enable --now mock-seclogs
```

Measured on a 4-vCPU container against a local sink: **40k EPS with 2 workers,
zero loss end to end** (319,420 sent = 319,420 received), and **297k EPS from a
single worker** with `--max-rate`. Full guide:
[docs/MOCK-SECLOGS.md](docs/MOCK-SECLOGS.md).

---

## The ExSIEM Endpoint Agent is XDR

Yes — technically ExSIEM's endpoint agent is **XDR** (Extended Detection &
Response), not just EDR. A single zero-dependency Node.js agent (v1.29.7, 28
capability modules) reports across **endpoint, network, cloud, container, and
identity** into one correlation pipeline — which is precisely what puts the
"extended" in XDR:

- **SIEM** — server-side log aggregation, 1,249 correlation rules, MITRE mapping
- **+ EDR** — endpoint telemetry & response: FIM, process-exec lineage,
  credential-theft (T1003), rootkit checks, YARA/hash scanning, active response
- **+ NDR** — network detection: live-connection monitoring, C2 beaconing
- **+ CDR** — cloud & container: AWS/GCP/Azure IMDS enrichment, docker/podman
  runtime risk
- **= XDR** — one agent, one console, cross-domain correlation

![ExSIEM XDR Endpoint Agent capabilities](docs/exsiem-xdr-agent-capabilities.jpg)

The 28 capability modules span eight domains — Endpoint Integrity, Threat
Detection, Network & Cloud, Vulnerability & Compliance, Response, Reliability &
Trust, Fleet Operations, and Foundation — every one off by default, opt-in per
capability, remotely toggled from the server, and live-verified in CI. See
[§ What Makes ExSIEM Different](#what-makes-exsiem-different) for the per-capability
detail, [docs/AGENT_SPECS.md](docs/AGENT_SPECS.md) for the full agent
specification (size, requirements, capability × MITRE matrix), and
[CHANGELOG.md](CHANGELOG.md) for the wave-by-wave build history.

> **⏳ Gated — kernel telemetry (consumer half built; compiled sidecars deferred):**
> The userland modules are poll/tail based. Event-driven, real-time **kernel-level
> telemetry** (Linux **eBPF** + Windows **ETW**) is now integrated on the *agent
> side*: `exsiem-ktelemetry.js` supervises an optional native **sidecar** and
> streams its normalized kernel events into the detection pipeline in real time —
> **off by default, a clean no-op when no sidecar is present.** What remains
> **intentionally deferred / gated** is the **compiled sidecars themselves** (the
> Go-eBPF and .NET-ETW binaries) and **inline kernel prevention** — because those
> introduce compiled binaries (the pure-JS agent core stays intact, but the agent
> would no longer be strictly "zero external binaries") and, for prevention, real
> BSOD/stability risk. Full design, trade-offs, and open decisions:
> [docs/KERNEL_TELEMETRY_SCOPING.md](docs/KERNEL_TELEMETRY_SCOPING.md) — the
> bookmark to build the sidecars once this userland round is validated in the field.

### Deploying the Endpoint Agent

Deploy an agent from the **Agents** page in three steps — **no prerequisites on
the endpoint**:

1. **Download Agent** (one click) — creates the agent record + API key and opens
   the installer dialog. (Or **Register Agent** first if you want to name it or
   assign it to a group.)
2. **Pick your OS** from the dropdown — Windows (`.exe`, `.msi` or PowerShell),
   Linux, Debian/Ubuntu, macOS (`.pkg` or a Terminal script), or Docker. It
   starts on the double-click installer for the computer you are browsing from —
   the `.exe` on Windows, the `.pkg` on a Mac. Each generates a ready-to-run
   installer with this agent's server URL and API key already baked in.
3. **Download and run** it on the endpoint (the dialog shows the exact command).
   The agent registers, applies its config, and starts reporting.

**On Windows that is an executable.** `ExSIEMAgent.exe` is one self-contained
file with the agent's server URL and key already inside: double-click it, click
**Yes** when Windows asks for Administrator rights (it asks itself — no
right-click needed), and the agent installs itself as a SYSTEM scheduled task
with nothing to type and **no Node.js on the endpoint** — the runtime is in the
file. If SmartScreen shows "Windows protected your PC", choose **More info → Run
anyway**: the file is built by your server and is not code-signed.

**It carries your server's certificate.** The agent runs on Node, which never
reads the Windows certificate store — so on the default self-signed install, and
behind any private CA, every Windows agent used to fail its first TLS handshake
and importing the certificate into Windows did nothing. The server now reads its
own certificate from a handshake with the address it bakes in, and every Windows
installer (`.exe`, `.msi`, PowerShell) carries it; the install dialog shows what
it decided (**Server certificate: …**). Nothing to configure unless your root CA
is one the server cannot see — then point `AGENT_SERVER_CA_FILE` at it — or
agents reach the server at an address that is not its own (NAT, a load balancer,
the Docker TLS overlay): it connects only to `PUBLIC_BASE_URL` or to an address of
its own on a port it serves, so a typed or forwarded address cannot point that
handshake at another machine — set `PUBLIC_BASE_URL` to it. Details:
[Agents and the server's certificate](docs/CONFIGURATION.md#agents-and-the-servers-certificate).

**Behind a proxy it finds Windows' own.** When a direct connection fails, the
installer tries the machine's WinHTTP proxy and the installing user's proxy
setting, and writes the one that works into the agent's config — the SYSTEM task
could never see either. `--proxy http://host:port` sets it outright.

Your ExSIEM server builds it, on demand, from the official Windows `node.exe`
(public, checksum-verified against `SHASUMS256.txt`, cached after the first
build). That is the whole supply chain: no Windows machine, no `msitools`, no
GitHub Release, nothing to pre-cache. **The first download takes about 15
seconds** while the base runtime is fetched; later ones take about 12. The file
is ~80 MB because the Node runtime travels inside it, and it ships **unsigned** —
Authenticode-sign it with your own certificate if your fleet requires that.

**It proves it can reach ExSIEM before it changes anything.** The installer calls
`/api/health` on your server and then makes an **authenticated** call with this
agent's own key, from that machine, over that network. If the server is
unreachable — wrong URL, DNS, a firewall, an untrusted certificate — or the key
is rejected, it says which of those happened and **installs nothing**, leaving
the endpoint exactly as it was. An agent that cannot reach ExSIEM is worse than
no agent: it looks installed, reports nothing, and nobody finds out until someone
needs the logs. For a machine being imaged before it can see the server, `--force`
installs anyway and says plainly that the server was not reached.

It then starts the task and waits to confirm the agent is **actually running**,
because starting a task proves the scheduler accepted it, not that the process
survived.

**How to tell it worked.** A console-subsystem executable launched from Explorer
gets a window that closes the instant it exits — so on the first build a
successful install and a failed one looked identical: a flash of white. Now the
window **stays open** until you press Enter, every run **appends to
`install.log`** beside the agent (or in `%TEMP%` if the install directory could
not be created), and you can ask at any time:

```
"C:\Program Files\ExSIEM Agent\ExSIEMAgent.exe" --status
```

which reports the executable, the config, how the agent verifies the server, a
live connection and key check, the **actual state of the scheduled task read back
from Windows** — not an assumption that registering it worked — and the last
lines of the agent's own `agent.log` (the task has no console, so that log is
where a rejected key or certificate now shows up). A failed install says so in
words, leaves nothing running, and exits non-zero.

**Every installer says what it is doing.** The `.exe`, the PowerShell script and
the Linux and macOS scripts announce six numbered steps as they run — checking
the machine, checking the connection to the server *before anything is written*,
the Node runtime (which one it found, or how much of the download has arrived),
downloading the agent with each file named, configuration and service
registration with each file it wrote, and starting the agent — and then read the
service's state back rather than assume it started, ending with `DONE`, the
version and how long it took. Everything said is also appended to `install.log`
beside the agent (`/opt/exsiem-agent/install.log`, `C:\ExSIEM-Agent\install.log`,
or next to `ExSIEMAgent.exe`), so a window that closed still left a record, and a
failure names the step it died at. Before this the scripts downloaded a Node
runtime and forty-odd files behind `curl -s` and printed nothing in between,
which on a slow link was indistinguishable from a hang. The `.msi` and the `.pkg`
are driven by Windows Installer and Apple's Installer, whose own progress bars
are all they show; the `.pkg` writes the same step log to `/var/log/install.log`.

**Re-downloading replaces the key.** The key is minted at download time and
never stored readable, so a new installer for an agent that is already
connected cuts the running copy off until the new file is run there. The dialog
warns before you click; to add a different machine, create a new agent.

For unattended deployment add `--silent` (`/S`, `/quiet` and `/qn` also work), so
no window is held open.

Two other Windows options remain in the dropdown:

- **Windows (MSI, for GPO)** — `ExSIEMAgent.msi`, for GPO/SCCM/Intune rollouts
  that require an `.msi`. It is built and signed by CI, published to ExSIEM's
  public release repository
  [`Arkus626/EXSIEM-Agents`](https://github.com/Arkus626/EXSIEM-Agents), and
  cached on your server by `bash tools/fetch-agent-msi.sh` (which `install.sh`
  and `exsiem-update` run for you), then customised per download with `msitools`. If either piece is
  missing the page **says so** and hands you the PowerShell script under its own
  name — never a script disguised as an MSI.
- **Windows (PowerShell)** — the same install as a readable script.

**On a Mac that is a package.** **macOS** — the option a Mac browser starts
on — is `ExSIEMAgent.pkg`, an Installer package your server builds for that
agent: double-click it, and the first time macOS says it cannot verify it (it is
not signed by Apple) allow it in **System Settings → Privacy & Security → Open
Anyway**, then **Install**. **macOS (Terminal script)** is the same install as a
script, run from **Terminal**:
`bash ~/Downloads/exsiem-agent-install-macos.command` (a downloaded script cannot
be double-clicked: the browser saves it without permission to run).
`sudo installer -pkg ExSIEMAgent.pkg -target /` installs the package from
Terminal or an MDM with no prompt. **On Linux**, `sudo bash exsiem-agent-install-linux.sh`
or the `.deb`. If the endpoint cannot reach the server, the Linux and macOS installers stop
within 15 seconds and say whether the address was refused, never answered or does not resolve,
what to check on the server, and that `--url` re-points the same file
([details](docs/CONFIGURATION.md#public-address)). Like the Windows installers, these **carry your server's
certificate**, so they install and connect on the default self-signed setup;
before, they stopped at their first download with curl's certificate error.

**No Node.js required on the endpoint.** The Windows/Linux/macOS installers check
for Node 18+; if it's absent they download the official prebuilt Node runtime
(architecture-detected), verify it against `SHASUMS256.txt`, and install a
private copy next to the agent. The Debian package pulls `nodejs` via apt; the
Docker image bundles it.

**Air-gapped endpoints.** Installers fetch Node from the **ExSIEM server first**
(`/downloads/node/`) and only fall back to `nodejs.org`. To serve Node from your
own server for hosts with no internet, run once on the server (then restart
ExSIEM):

```bash
bash tools/fetch-node-dist.sh    # caches the pinned Node build under node-dist/
```

**Live fleet status.** The Agents page shows each agent's connection state derived
from its last heartbeat — **Online / Stale / Offline / Never connected** — using
the tenant's Fleet Health SLA as the boundary (so it never contradicts the Fleet
Health page), plus search, Online/Offline filters, worst-first sort, per-agent
CPU/RAM/disk usage, and bulk revoke.

### Removing an agent

Two different jobs, kept apart because conflating them is what leaves a fleet
full of entries nobody can explain:

- **Uninstall & remove** takes the agent off the machine. It unregisters the
  service or scheduled task, deletes the install directory, and — crucially —
  **reports the outcome before it removes itself**, so the console can tell
  "uninstalled cleanly" from "went offline". The record here disappears once the
  endpoint confirms.
- **Delete record** removes the entry from this console only, for a machine that
  is already gone: reimaged, scrapped, or a duplicate left by a re-enrolment.
  The server **refuses** while the agent is still checking in unless you
  explicitly override — deleting a live agent's record would leave it installed
  and reporting under an id nothing can resolve.

**Revoke first and you can never remove it.** An agent whose key is revoked is
refused on every endpoint, including the command queue, so the uninstall can
never reach it — it would sit installed and running, retrying forever against a
server that rejects it. Uninstall & remove handles this: the agent moves to a
*decommissioning* state where it may reach the command queue **and nothing
else** — not ingest, not config — for exactly as long as it takes to receive and
confirm its own removal.

**Logs are kept.** Security events carry the agent's id as a plain value with no
foreign key, so removing an endpoint never erases what it reported.

### Removing what an attacker left behind

The persistence monitor has always reported a new autorun the moment it
appeared — a cron line, a Run key, a scheduled task, a LaunchAgent. Until now
there was nothing to press. You could kill the process and quarantine the
binary, and the machine would start it again at the next boot, because the
autorun outlives both.

**Remove Autorun** takes the exact identifier from the persistence event — its
*surface* and *id*, pasted, not typed from memory. There is deliberately **no
path box**: a console that could name a file here could delete `/etc/crontab`,
or Windows' `Userinit` value, on every host it manages. The agent re-enumerates
its own autoruns and acts only on an entry it can still see with that exact
identifier; anything else is reported as not present rather than guessed at.

What it does depends on what the autorun is, and it prefers the reversible
option every time:

| Autorun | What happens |
|---|---|
| systemd service / timer, scheduled task | **Disabled, not deleted** — the definition stays for whoever investigates, and re-enabling is one command |
| Run key, IFEO Debugger | The value is written to the agent's quarantine directory, **then** deleted |
| A cron line | The whole file is backed up, then that one line is removed — and only if exactly one line still carries it |
| Startup folder item, LaunchAgent, cron.daily script | **Quarantined** like any other file, so *Restore File* is the undo |

Four surfaces are **refused** on purpose. Windows' Winlogon `Shell`/`Userinit`,
because deleting one does not remove malware — it makes the host impossible to
log in to. Windows services, because a service name is one typo away from a
boot-critical one and this command arrives in bulk. And shell profiles and
`rc.local`, because the record covers a whole file with legitimate content in it
and there is no single entry to take out; quarantine the file instead.

### Restarting an agent, or its host

**Restart Agent** bounces the agent's own service or scheduled task and touches
nothing else — the cheapest fix in the product for an agent that has got wedged,
and the one thing that previously meant opening a remote session. It reports the
outcome *before* it goes, so the console can tell "restarted as asked" from
"went offline". It rides the same switch as remote updates, not the containment
one: nobody should have to arm the most dangerous capability in ExSIEM to
un-wedge an agent.

**Restart Host** reboots the machine, with a minute's warning by default because
somebody is often sitting at it. It is a **reboot and never a shutdown** — a
console that could power hosts off could leave a site dark with nobody near the
power buttons — and it is rate-capped alongside the containment actions.

### Updating agents from the console

The fleet card counts how many agents are behind this server's runtime and puts
an **Update** link on that count. Press it and every outdated agent upgrades
itself on its next poll — or select agents and use **Update selected**, or update
a single endpoint from its **Active Response → Update Agent**. Agents that are
offline right now pick the update up when they come back, within 24 hours.

Each agent does the upgrade itself, the same way it would unattended: fetch the
**signed manifest**, verify **every file's sha256**, swap **all-or-nothing** with
a rollback copy, restart. A Windows agent installed as `ExSIEMAgent.exe` replaces
its **executable** — the `.js` runtime is compiled inside it, so replacing those
files would change nothing while looking, at every step, like a successful
upgrade. An agent already on the current version reports "up to date" and does
nothing.

The command carries **no version and no URL**: an agent upgrades only to what
this server signs, so a console cannot aim an endpoint's root-privileged
self-replacement anywhere else. It is audited like any privileged action — a
reason is required, and the outcome comes back per agent.

**This is a separate switch from auto-upgrade.** `enableAutoUpgrade` ("replace
yourself on a timer, unattended") stays **off** by default; `enableRemoteUpgrade`
("accept an admin's Update") is **on**, and does not require arming Active
Response first. Turn it off per agent, or fleet-wide via a group template, for a
host whose software must change only through your own change process.

#### Staged rollout — the canary decides whether the rest gets it

Updating a fleet in one click has no undo. If the new build installs and then
will not start, the endpoints lose their monitoring, and the channel that would
push a fix **is the agent that stopped working** — you repair it host by host.

So the update dialog offers a **staged rollout**, on by default. It sends the
update to a small **canary** first and releases the next wave only once every
canary agent has **checked back in at the new version**. "The agent reported the
upgrade succeeded" is deliberately not the gate: an agent reports success from
the process that is about to be replaced, so a build that installs and then
crashes on boot reports success too. Coming back alive at the new version is the
only thing that proves it works.

Pick a canary size and a wave size; the rest is the server's job, not the
browser's — a rollout driven from a page you closed is a rollout abandoned
half-applied. If a wave's failures reach the threshold (one, by default) the
rollout **halts**, and every agent not yet dispatched is marked *never sent*.
The blast radius of a bad build is one wave.

A machine that was simply switched off is **not** a failure. It settles as
*unreachable* — the build is not implicated by a laptop that was shut — so the
rollout carries on, and you update the stragglers afterwards with an ordinary
fleet update. Without that distinction, one person on leave halts every rollout
you ever run.

**Halt** stops it and cancels the updates that have gone out but no endpoint has
collected yet. An agent that already collected its update will still apply it;
that cannot be recalled, and the console says so rather than implying otherwise.

One rollout runs per tenant at a time — two rollouts gating on overlapping
agents would mean neither gate meant anything. Turning staging off restores the
old behaviour: every selected agent updates on its next poll, with a 24-hour
window for the ones that are offline.

### Deploying to a fleet — one token, one artifact

The three steps above bake **this agent's own key** into **this agent's own
download**, and re-downloading rotates that key ("latest installer wins"). That
is right for a handful of endpoints and does not scale: a thousand machines meant
a thousand visits to the Agents page producing a thousand *different* files, so
there was nothing a deployment system could ship.

**Enrollment tokens** replace that with one shared credential and one artifact.
Create a token on the Agents page (or `POST /api/agent-enrollment-tokens`), point
every endpoint at it, and each machine exchanges the token for **its own unique
key** on first boot and then deletes the shared token from its config.

On Windows, download the **`.exe`** from the token: one file, the shared token
inside, and every machine it runs on enrolls its own key. Double-click it, or push
it silently — it needs no installer framework and no arguments:

```powershell
# Silent, identical on every machine — Intune / SCCM / a login script
\\fileshare\ExSIEMAgent.exe
```

For a rollout that requires a Windows Installer package, the MSI takes the same
token on the `msiexec` line. It also takes
`EXSIEM_SERVER_SIGNING_KEY=<publicKey from GET /api/agents/signing-key>`
(optional; the copies the Agents page hands out carry it) so the agent verifies
from its first poll rather than pinning on first contact:

```bash
# GPO / Intune / SCCM, where an .msi is mandatory
msiexec /i ExSIEMAgent.msi /qn \
  EXSIEM_URL=https://siem.example.com \
  EXSIEM_ENROLL_TOKEN=exse_xxxxxxxx…
```

**Linux is a single line — nothing to download first:**

```bash
curl -fsSL https://siem.example.com/install-agent.sh | sudo bash -s -- --token exse_xxxxxxxx…
```

`/install-agent.sh` is served unauthenticated because it carries **no
credential** — it reads the token from `--token` (or `EXSIEM_ENROLL_TOKEN`, for
cloud-init and Ansible where flags through a pipe are awkward) at run time. That
is what lets one cached URL serve a laptop, a golden image and a config-management
push alike. It installs a private checksum-verified Node if the host has none,
writes a `0600` config, and registers the systemd unit.

The generic MSI a rollout deploys is served unmodified at
`/downloads/agent/ExSIEMAgent.msi` — no credential inside, so it is the file to
Authenticode-sign. With `msitools` on the server, the fleet download from a token
is instead an MSI with the token baked in, for the case where you want a
double-clickable fleet installer rather than an msiexec line.

The same token works with the `.deb` and the macOS installer; download a fleet
build of any of them from the token, or set `EXSIEM_ENROLL_TOKEN` in the agent's
environment.

**Give the token a group.** Every agent capability ships **off by default**, so a
thousand self-enrolled agents would otherwise sit silent until someone configured
each one — which is the problem you were trying to escape. A token carries a
`defaultGroupId`; agents that enroll with it join that group and inherit its
config template immediately, arriving with FIM, process-exec, DNS and the rest
already on.

**What bounds a shared credential.** It is multi-use by design — a rollout cannot
work otherwise — so the limits are elsewhere, and all three are enforced in a
single atomic SQL statement rather than a read-then-write, because an OU powering
on at 09:00 enrolls concurrently:

| Bound | Behaviour |
|---|---|
| Expiry | Required, 30 days by default, one year maximum. A shared credential with no end date is a permanent one. |
| Max uses | Optional cap. Scope a token to the rollout size and it cannot be replayed if it escapes the deployment package. |
| Revocation | Immediate, without waiting for expiry. |

Two properties worth knowing before you plan a rollout. The tenant an agent lands
in comes from the **token row**, never from the enrolling machine's request, so a
token holder cannot bind itself to another tenant. And enrolling **never adopts an
existing agent**: each enrollment creates a new row with a collision-safe name, so
nobody holding the fleet token can claim to be `dc01` and inherit that host's
identity and telemetry. The cost is that a re-imaged host appears as a new agent
and the stale row needs pruning — visible and reversible, which an identity
takeover would not be.

> **The MSI is built in CI, not in this repository** — see
> `.github/workflows/agent-msi.yml`. **A released MSI is Authenticode-signed or
> it is not released.** Give CI your own certificate (`MSI_SIGNING_PFX_BASE64` /
> `MSI_SIGNING_PFX_PASSWORD` secrets and an `MSI_SIGNING_SUBJECT` variable the
> build verifies the signer against) or the release publishes with **no MSI
> asset** — a package that installs a SYSTEM-level scheduled task has to
> authenticate its publisher, and a `.sha256` from the same release proves
> integrity, not origin. Push and pull-request builds still run unsigned and say
> so in the job summary; that lane exists to prove the `.wxs` compiles.
> On the server, `EXSIEM_MSI_EXPECTED_SIGNER=<certificate CN>` makes
> `tools/fetch-agent-msi.sh` refuse any package not signed by that CN, and it is
> **required** for a locally supplied `--from` package.
> Servers download the MSI from the public release repository, which CI fills
> only once the private repository holds an `EXSIEM_RELEASES_TOKEN` secret —
> [docs/CONFIGURATION.md → The public release repository](docs/CONFIGURATION.md#the-public-release-repository)
> has the one-time setup.
> Details: [docs/CONFIGURATION.md → Windows Agent MSI](docs/CONFIGURATION.md#windows-agent-msi).

> **Windows agent installs are confined to Program Files and verified.** The
> single-executable and MSI installers refuse an install directory outside
> Program Files, one reached through a junction, or one that already exists
> owned by anyone but SYSTEM or Administrators; they apply *and read back* a
> SYSTEM+Administrators-only DACL before writing anything; and no installer path
> is ever pasted into a PowerShell command. See
> [agent/README.md](agent/README.md) and
> [docs/CONFIGURATION.md → Windows Agent Executable](docs/CONFIGURATION.md#windows-agent-executable).

---

## AI Security — monitoring the systems that are becoming the attackers

Classic SIEM content assumes the actor is a human or a service account running
fixed code. An AI agent is neither: its behaviour is decided at runtime by text
it was given, which makes the *instructions* an attack surface and the *tool
calls* the blast radius. An agent under someone else's influence emits a
perfectly ordinary authentication record, an ordinary API call, an ordinary
model invocation — and then reaches for a tool it has never touched. None of the
1,800 classic rules look at that.

ExSIEM covers three layers of this, and each one is a different question:

**1. The AI control plane — who is calling which model, and what did the
guardrails say.** Parsers normalise Bedrock, Azure OpenAI, Vertex, OpenAI,
Anthropic and raw MCP JSON-RPC into the same `ai_*` fields, so a provider added
to the parser layer next year is covered by the existing rules on the day it
lands.

**2. Conversation content — what people are actually putting into AI.** Pull
Claude Enterprise activity and chat content through the Compliance API and scan
it for credentials, validated card numbers and SSNs, and bulk internal
addressing. Findings are written; the conversation text never is. A SIEM must
not become a second copy of the company's AI corpus.

**3. Agent identity — proving which agent is acting, and stopping it.** The
[Agent Identity Service](docs/AGENT_IDENTITY_SERVICE.md) gives every agent
instance an Ed25519 key pair it generates at spawn, registering only the public
half — so a verified request signature proves possession of a key ExSIEM has
never held. Per-action verification against a short-lived, capability-bound
attestation returns allow / deny / **escalate**, and one call revokes an instance
or an entire agent type with effect on the very next request. Agents verify each
other with a challenge before accepting instructions, because agent-to-agent
messaging is the channel a compromised agent uses to reach its peers. Both
sides sign that exchange — the verifier proves its own key before the peer's
owner and capabilities are disclosed — so holding a peer's challenge answer is
not enough to read its grant.

Agents sign every request over `instanceId|action|sha256(canonical params
JSON)|timestampMs`, where the params JSON has its keys sorted at every depth
and no whitespace — the exact recipe, including one for Python, is in
[docs/AGENT_IDENTITY_SERVICE.md](docs/AGENT_IDENTITY_SERVICE.md); the older
`sha256(JSON.stringify(params))` form the shipped SDK uses is still accepted
during the transition and marked as such in the audit record. The
signature-authenticated routes (`/api/ais/attest`, `/verify`, `/verify-peer`)
return one generic refusal to any caller that has not proved key possession;
the precise reason is in the audit record and `GET /api/ais/status/:instanceId`.

Every identity decision is a log event, so the identity layer is itself a
detection surface: a revoked agent that keeps trying, a signature that does not
verify, a replayed request, an attestation that no longer matches its grant.

**The detection content**, across all three layers: **31 rules mapped to MITRE
ATLAS** (the ATT&CK counterpart for AI systems, 13 techniques) and the **OWASP
LLM Top 10** (7 categories). 28 are enabled. The other **3 ship deliberately
disabled**, each carrying the reason on the rule itself — they need prompt or
completion *text*, which no first-party provider audit log exports, so on
metadata-only ingest they could never fire. Shipping them enabled would present
coverage the platform does not have, and `/api/siem/ai-security/coverage`
reports the same split rather than a single flattering number. It also reports
whether the tenant has ingested any AI telemetry at all, because rules with
nothing to evaluate are potential coverage, not actual coverage.

What this does **not** claim: it cannot attest an agent's runtime. An attacker
who already controls the agent's host can steal the key and sign valid requests.
What you get is attribution and instant containment, not proof that the runtime
is honest — and the docs say so in the same words.

## What Makes ExSIEM Different

- **100% Free** — no license fees, no EPS caps, no feature gates
- **AI-Native** — MITRE ATT&CK threat detection built into the ingestion pipeline
- **Works Day One** — 1,249 out-of-box correlation rules, 3,888 log parsers, 60 MITRE technique detectors
- **Any AI Model** — OpenAI, Anthropic, Ollama (local CPU), vLLM, llamafile, or any OpenAI-compatible API
- **Universal Log Ingestion** — syslog (RFC 3164/5424), JSON/NDJSON, CEF, LEEF, file upload, REST API — all normalized to the same schema
- **Splunk-Style Storage** — hot/warm/cold/frozen tiering with automatic data lifecycle
- **XSIAM-Style Intelligence** — alert stitching, SmartScore risk prioritization, agentic AI investigation
- **SOAR Built-In** — 16 action types, 52 out-of-box playbooks, variable interpolation, real async execution engine with per-step retry and on-failure branching
- **Real-Time Live Streaming** — SSE-based terminal log viewer with sub-100ms latency; no polling
- **Alert Auto-Enrichment** — Every alert automatically gets GeoIP, IOC match, MITRE technique, and dynamic threat score — zero analyst configuration needed
- **Sigma Rule Compatible** — Import any SigmaHQ community rule (5,000+ available) in seconds
- **Enterprise SSO** — SAML 2.0 out of the box: Okta, Azure AD, Ping Identity, any IdP
- **One-Click Compliance** — SOC2, HIPAA, PCI-DSS, NIST CSF, ISO27001 reports with live evidence
- **Cloud-Native Detection** — 50+ built-in rules for AWS CloudTrail, Azure AD, GCP Audit Logs
- **SOAR Visual Canvas** — Drag-and-drop playbook builder with ReactFlow nodes (trigger, action, condition, end) and properties panel; list view preserved
- **Case Command Center** — Every high/critical offense auto-opens a linked case from **every** creation path — correlation, alert stitching, UEBA/BLADE, AI batch, manual escalation — idempotent under an advisory lock. Case SLA deadlines come from the tenant's SLA policy (per-severity, editable via the **SLA** button on the case queue or the full `/sla-config` page; 4h/24h/72h defaults when unset), a leader-only sweeper latches newly breached cases once a minute (durable timeline entry, live `case:sla-breached` event, one digest notification per tenant through the configured channels), and every case write broadcasts a WebSocket event so the queue and detail pages update live. Evidence supports real file attachments (25MB, allowlisted types, stored in object storage, downloadable, carried through the recycle-bin snapshot/restore), a one-click **AI Briefing** summarizes the timeline, evidence, and automation runs into a hand-off brief persisted on the case record, and the whole case lifecycle (created/updated/assigned/deleted) dual-writes to the durable security-audit store. The case is the one place to see what happened *and what automation did about it*: every SOAR playbook run is stamped with its case, its outcome lands on the case timeline as an engine-only `playbook_run` entry, and case detail shows an Automation panel (live runs, per-step logs, approve/reject/cancel, run-a-playbook), the linked offense with its AI narrative, and resolve-with-disposition. The case queue has My Cases / Unassigned / SLA At Risk tabs with live SLA countdowns and a per-case SOAR digest column; the offense page has a one-click Case / Create Case button.
- **MSSP Co-Branding** — Per-tenant logo, name, primary/accent colors, and custom CSS applied at runtime; `/branding` settings page with live preview. It is co-branding, not a full white-label: a small **"Powered by ExSIEM"** mark always stays at the foot of the sidebar, for every user on every page, and custom CSS that hides, covers or restyles it is not applied (the console removes it — the tenant's logo, name and colours stay — and tells administrators why; CSS that names the mark is refused when saved)
- **MSSP Analyst Role (Tenant Grants)** — a superadmin can grant a non-superadmin account view access to specific customer tenants (Users → Tenant Access). Granted analysts get a top-bar tenant switcher limited to their granted set and can sweep-search exactly those tenants; the isolation middleware enforces every grant server-side on each request, fail-closed (a lookup error denies) and fail-loud (an ungranted selection is a 403, never a silent rescope), the all-tenants aggregate stays superadmin-only, API-key requests get no switching, and every grant change is durably audited
- **MSSP Tenant Hierarchy** — a tenant can sit under a parent tenant, at any depth (an MSSP over regional parents over customer tenants), with no cap on depth or on the number of children. A parent tenant's users work in every tenant below theirs straight from the top-bar switcher, which lists each one with its path — no per-user grant needed: with their **own role** where every link on the way down says *manage*, and **at most analyst** where any link says *triage* (the most restrictive link wins). Access flows **down only**: a tenant never reaches or reads its parent or its siblings, and nothing the hierarchy shows a child names them or gives their ids — not the overview, not the switcher, not its own audit log (a parent's user who acts inside a child is recorded there by name, like anyone who acts there). **Tenants → Tenant Overview** (`/tenants/overview`) draws the estate as a graph and a table — parents and tenants, edges styled by each link's switches, a legend with counts, collapse and search for estates of hundreds — and a details panel where a superadmin places a tenant under a parent or moves it, and an admin who manages a child edits its link. **What propagates today — detection rules, alert suppression rules, saved searches, SOAR playbooks and custom parsers**, each from the parent's ONE row, never a copy, in force for every tenant below it whose links have *policy propagation from parent* on, locked for the child and hidden from it unless the link says otherwise, with an opt-out only where the parent allows it per item (`tenant_content_opt_outs`, one table for every kind). Detection rules first: a parent marks a correlation rule *Applies to child tenants* (rule editor, or `appliesToChildren` on the API) and the engine evaluates that ONE row for every event of every tenant below it whose links have *policy propagation from parent* on (a link with it off cuts everything below it); the alert lands in the child, naming the rule. Nothing is ever copied: the parent edits the rule once and every child follows at the engine's next refresh (within two minutes; a link change is picked up at once). Inherited rules are **locked** for the child and **hidden** from it by default — evaluated, counted in its rule and MITRE totals, named on its alerts, but listed nowhere; with *parent visible to child* on along the whole path they appear in the child's rule list **read-only**, marked *Inherited from <parent name>* (the parent's name is the only thing about the parent a child's response ever carries — never its id). A child may switch an inherited rule off for itself only when the parent allows it per rule (*Children may disable it*), and the parent sees every such opt-out by tenant name. The parent's rule stats aggregate the hits across its children. The other four kinds follow the same model from their own pages (Suppression Rules, Saved Searches, SOAR Playbooks, Log Sources → Custom Parsers — the same two switches, the same *Inherited from <parent name>* badge, the same opt-out): an **alert suppression rule** silences matching alerts in every tenant it reaches at once (the child's effective suppression set is its own rules plus the inherited ones, minus its honoured opt-outs; the hit counter stays on the parent's row); a **SOAR playbook** is matched by the child's own alerts and offenses and **runs in the child** — the execution is recorded against the child, and every step resolves its connectors (firewall, EDR, ticketing, notification channels, cases) from the child's own integrations, never the parent's, so a step that needs a connector the child does not have fails the way a missing connector fails today, logged against the child, while the parent's run counters add up the estate (cooldown, concurrency and dedup are per tenant the playbook runs in; a child's analyst may also run a visible inherited playbook by hand, in the child); a **custom parser** is compiled once and parses the child's events from the same compiled object (its match counter stays on the parent's row, and the child's parser stats count it); a **saved search** is listed in the child (where visible) and runs there on demand over the child's own events, with nothing written back — its schedule, its alerting and its result cache stay with the parent's tenant (a per-child schedule needs per-child run state the table does not hold, so a scheduled, alerting search does not fire alerts in its children). A platform-global parser or playbook (no tenant) is a different thing and is unchanged. **Agent policies are not a tenant-level object** — an agent's configuration is its agent group's template under the agent's own overrides, and groups belong to one tenant — so there is nothing to propagate and the overview says so. **What aggregates today — the detection queue.** With *Detection aggregation to parent* on, a parent's users read, from their own tenant and without switching, **This tenant + N aggregated** (a toggle in the top bar, next to the tenant switcher): the offense queue and its counts, the SIEM alert list, the case queue, the dashboard KPIs and risk light, the SOC overview, and Log Search — which runs the existing cross-tenant sweep over the set (one query, the deployment's per-sweep limit honoured in chunks, "search the remaining N"). The set is the parent plus every tenant below it whose links aggregate **at every hop** (a link with it off cuts everything below it, so a reseller that does not aggregate keeps its customers out too); every row names its tenant, a tenant facet narrows a list to one of them, and the Tenant Overview shows per child whether it aggregates and how many open offenses the parent sees from it. Acting on a row — assign, close, resolve, comment, acknowledge — is authorized per row by that tenant's links (own role under *manage*, at most analyst under *triage*; an admin-only action under a triage link is refused) and lands in the row's tenant, never the parent's; a create in the aggregated view still lands at home. Nothing changes for the child, which still sees nothing of the parent. The view is refused rather than narrowed for an API key, for a request switched into a child, and for a tenant with nothing aggregating to it; it never widens the superadmin's "all tenants" view. Live streams (SSE/WebSocket), web-push recipients and scheduled reports stay single-tenant. The database refuses a cycle and refuses to delete a parent that still has children (nothing cascades); every change is durably audited with its before and after and takes effect on every cluster worker on the next request; an API key stays confined to its own tenant and cannot be minted from inside a child. Existing installs are unchanged until a superadmin sets a parent. See [docs/MSSP_BUSINESS_GUIDE.md](docs/MSSP_BUSINESS_GUIDE.md#running-a-multi-level-estate) and [docs/API.md](docs/API.md#tenant-hierarchy-parent-and-child-tenants)
- **MSSP Tenant Search** — Log Search carries an explicit tenant scope for the MSSP operator: current view, all tenants, or a **sweep** — one query fanned out across up to 20 selected customer tenants (validated against the tenant table, natural language translated to ExQL once so counts are comparable) with per-tenant hit counts and tenant-labeled result rows; a scope chip states what will be searched before it runs, cross-tenant scope is refused loudly (403) for non-superadmins instead of silently rescoped, and searches save to the team's server-backed store rather than one browser's localStorage
- **Asset Risk Scoring** — Criticality × alert-weight × exposure formula (0–100); public IPs 2× multiplier; scores updated every 15 min; top-risk API endpoint
- **EDR Pull Integrations** — Native pollers for CrowdStrike, SentinelOne, Microsoft Defender, AWS Security Hub, Okta, GitHub Audit, Cloudflare
- **Native Endpoint Agent** — Zero-dependency Node.js agent with log collection, file integrity monitoring (content *and* permission/ownership changes, with auditd who-data attribution), process monitoring, configuration assessment (SCA — per-OS Linux and Windows baselines, whose results feed the compliance coverage report), asset inventory, rootkit/anomaly checks, and a durable crash-proof disk queue; one-click per-OS installer generation from the UI; remote config push from the server. A configuration check the agent cannot evaluate is reported as `error` and excluded from pass rates — it is never counted as compliant
- **Active Response** — Direct an agent to contain a threat: block IP (iptables/netsh), kill process, disable user, or isolate host — over the authenticated channel with a signed audit trail, admin-gated, guardrailed so isolation never severs the SIEM link
- **On-Endpoint Threat Scanning** — FIM-flagged files are scanned against known-bad hashes and a built-in YARA-subset engine (pure JS, no external binary); rules managed centrally and pulled over the authenticated channel; matches raise malware events with who-data attribution
- **Agent-Side Pre-Detection** — A server-pushed rule engine runs on the endpoint, matching processes and log lines (single-shot and thresholded, MITRE-tagged) so threats are flagged even while the server is unreachable; detections buffer in the durable spool and deliver on reconnect
- **Fleet Management** — Agent groups with config templates (deep-merged with per-agent overrides) to configure a fleet at once, and signed self-upgrade: agents verify a hashed, HMAC-signed runtime manifest, swap atomically with a `.bak` rollback, and restart — with a fail-to-start rollback guard so an upgrade can't brick an agent. That guard's first half is a stable loader outside the upgrade (`exsiem-boot.js`), so a runtime that cannot even load is rolled back too; `ExSIEMAgent.exe` compiles it in, and an agent installed before it existed adopts it once after a confirmed upgrade — one verified edit of the systemd `ExecStart=`, the launchd plist's `ProgramArguments` or the Windows task's argument, reverted unless the service manager confirms it, nothing restarted (on macOS it takes over at the job's next load, since reloading a launchd job stops it). Docker needs nothing adopted: a compose file from 2.1403.0 on runs the bootstrap; regenerate an older one — see `agent/README.md`. Agents **refuse an unsigned upgrade by default**: set `AGENT_MANIFEST_SIGNING_KEY` on the server and give agents that value as `UPDATE_VERIFY_TOKEN` (it is a dedicated key, so the master encryption key never leaves the server — see `docs/CONFIGURATION.md` → *Agent Manifest Signing* and `agent/README.md`). Upgrades, add-ons and response actions are also Ed25519-signed by the server and verified on the endpoint against a pinned public key, so no server secret is copied to agents at all — and so are live queries and the centrally pushed config document, so a pinned agent runs and applies nothing its server did not sign; the key rotates without a reinstall — set `AGENT_SIGNING_SEED` and, for the window, `AGENT_SIGNING_PREVIOUS_SEED`, and pinned agents rotate on their own once the old key vouches for the new one (`signing-key-rotated` events; `docs/CONFIGURATION.md` → *Agent Manifest Signing*)
- **Network Connection Monitoring** — The agent enumerates live connections (with the owning process resolved via `/proc` socket inodes on Linux), reports new external outbound connections, flags C2 beaconing by cadence, and matches connections against detection rules (`connection` target) — the endpoint's first real network visibility
- **Agent Self-Protection** — Tamper-evident endpoint agent: it hashes its own runtime modules and reports modification/replacement, flags when a monitoring flag is disabled locally, and records stop signals and `kill -9` via the durable spool — so an attacker blinding the agent leaves evidence; a signed self-upgrade re-baselines silently
- **Live Query** — Ask a live endpoint a one-shot question (processes, connections, file-present-and-hash, find-files, package/service status, kernel modules) and get rows back within a poll interval; signed and TTL-bounded like active response, admin-gated, and read-only by design (a fixed collector allowlist, no arbitrary shell)
- **Fleet-Wide Query Broadcast** — Ask the same read-only live query across all agents, a group, or a selected set at once, and aggregate the answers per host ("which of my hosts has this file / process / connection?"); fans out to individually-signed per-agent queries over the same channel, so the agent is unchanged
- **Edge Log Pipeline** — A server-pushed pipeline runs on the agent before events ship: drop noise, sample high-volume sources (deterministic), redact secrets/PII (AWS keys, JWTs, emails, `password=`), and enrich with tags — cutting SIEM cost and bandwidth at the source; fail-open so a bad rule never drops data, and the agent's own health/audit events always bypass
- **Cloud Metadata Enrichment** — The agent detects its cloud (AWS/GCP/Azure via IMDS) and stamps instance identity — instance id, region, account/project, IAM role name (never credential keys) — onto every event and inventory so alerts are cloud-attributable, and flags the IMDSv1-enabled SSRF-to-credentials misconfig; fast-fails on non-cloud hosts
- **Process-Exec Telemetry + Lineage** — A process-execution event stream with parent→child lineage (`ppid`, `parentName`, `exe`, `cmdline`, `cwd`, `user`) via auditd execve (with a `/proc`-diff fallback), Windows Security 4688 + Sysmon — not just periodic process-list sampling — feeding the detection engine so you can write lineage rules like "Office spawning a shell"; rate-limited and offline-capable
- **Fleet Health SLA** — The server enforces a heartbeat SLA: an agent that goes silent or reports high cpu/ram/disk flips to `stale`/`degraded` and raises a transition-debounced alert (dead agents don't spam every sweep), with a Fleet Health dashboard, per-tenant SLA policy, and optional auto-quarantine of reachable tamper-flagged agents
- **Credential-Theft Detection (T1003)** — The agent detects OS credential dumping: Windows LSASS access (Sysmon EventID 10 with mimikatz/procdump access masks, benign accessors whitelisted) and SAM/registry dumps; Linux `ptrace`/`process_vm_readv`/`/etc/shadow` reads via auditd plus `/proc/*/mem` cmdline heuristics — each tagged with its precise MITRE T1003 sub-technique
- **Endpoint Detection-Rule Content Pack** — The agent's pre-detection engine ships with 42 curated, MITRE-mapped rules seeded per-tenant across all four targets: process/lineage (Office→shell spawn T1566.001, LSASS comsvcs MiniDump T1003.001, LOLBins certutil/regsvr32/mshta/bitsadmin, ransomware shadow-copy deletion T1490, sudoers-NOPASSWD / SSH-authorized_keys / UID-0 persistence), connection (C2 ports 4444/1337/31337, RDP/SMB lateral movement, shell-owned egress), container (privileged / hostPID / docker-sock / dangerous-capability escapes T1610-T1611), and thresholded log rules (SSH & sudo brute force T1110). Every rule is validated against the live agent engine so none is silently dropped; the pack works offline and a hit auto-promotes to an alert. Verified live end-to-end (an Office→shell rule fired in the real agent engine → promoted to a T1566.001 alert)
- **Agent Detection → SOAR Auto-Response** — High-fidelity endpoint detections (persistence, identity, credential-theft, container, network, process, malware) promote directly to first-class alerts carrying the agent's MITRE technique and a finding-derived severity (T1003 / T1078.003 / T1610-T1611 / T1014 escalate to critical) — no brittle free-text correlation rule required — and flow into the existing SOAR auto-trigger path so an endpoint finding can auto-fire a response playbook (block IP, kill process, isolate host, quarantine). Deduped by fingerprint, tenant-scoped, and admin-gated: the response only fires if an admin has enabled a matching `alert_based` playbook. Verified live (T1003 detection → critical alert → playbook completed)
- **Real Linux eBPF Kernel Telemetry (add-on)** — A standalone, optional add-on (`agent-addons/ebpf-linux/` v0.3.0, Go + `cilium/ebpf`) delivers genuine kernel-EDR-class telemetry: an eBPF program on **6 stable kernel tracepoints** — `sched:sched_process_exec` (every process exec, T1059), `sock:inet_sock_set_state` (every outbound TCP connect, T1071), `sched:sched_process_exit` (completes exec→exit lineage), `signal:signal_generate` (one process killing/stopping another — kernel-level tamper visibility, T1562.001 / T1489), `syscalls:sys_enter_ptrace` (credential theft, T1003), and `syscalls:sys_enter_/sys_exit_` `setuid`/`setreuid`/`setresuid` (privilege change, T1548, matched per thread so each event says whether the kernel granted or refused it, with the errno) — streams events in real time, closing the between-poll gaps of the userland modules, over a BPF ring buffer, enriched with ppid/exe/user, into the agent's kernel-telemetry consumer and pre-detection. Best-effort per-probe attach (a host missing the syscalls group still gets exec/connect/exit/kill; a missing probe never disables the others). No CO-RE/BTF required (stable-ABI tracepoints load across kernels ≥ 5.8); read-only observation (LSM-BPF prevention is a separate gated phase). Live-verified on a real kernel. Off by default; the pure-JS agent core is unchanged and degrades to polling without it
- **Real Windows ETW Kernel Telemetry (add-on)** — The Windows counterpart to the eBPF add-on (`agent-addons/etw-windows/` v0.1.0, Go on `github.com/0xrawsec/golang-etw`) opens a real-time **ETW** session on `Microsoft-Windows-Kernel-Process` (process start → `exec` T1059, stop → `exit`) and `Microsoft-Windows-Kernel-Network` (outbound TCP connect → `connect` T1071), emitting the **same KTEL NDJSON contract** as the Linux sidecar so the agent consumer needs no platform-specific code (only `source:"etw"`). The KTEL mapping is OS-independent and unit-tested on any host; the ETW consumer is `//go:build windows` and cross-compiles to a real `PE32+` binary from Linux CI. Best-effort per-provider enable; read-only observation (a signed minifilter/WFP driver for inline prevention is a separate gated phase). Requires Administrator. Off by default; the agent degrades to polling without it
- **Signed Sidecar Distribution + Verify-Before-Spawn (supply-chain integrity)** — The optional native sidecars are delivered through a signed supply chain. The server exposes a **signed add-ons manifest** (`GET /api/agents/addons`, HMAC over the canonical version + per-binary sha256, same trust anchor as the agent self-upgrade manifest) and serves the binaries at `/downloads/agent-addons/` (whitelisted, no traversal). The agent **verifies each sidecar binary's sha256 against the manifest before executing it** and **fails closed** — a hash mismatch (tamper/corruption/wrong arch) refuses the spawn and the agent stays on userland polling. A cross-arch CI workflow (`.github/workflows/agent-addons.yml`) builds + unit-tests both sidecars for amd64/arm64 and, on release, publishes **cosign keyless (Fulcio/Rekor) signatures** over the checksums + manifest for out-of-band supply-chain verification
- **Turnkey Sidecar Auto-Provisioning (zero-touch sensor deploy)** — With `kernelTelemetryAutoProvision` enabled, the agent (`exsiem-ktelfetch.js`) fetches the signed add-ons manifest, selects the artifact matching this host's **os + arch** (`process.platform`/`process.arch` → linux/windows · amd64/arm64), downloads it from `/downloads/agent-addons/`, **verifies its sha256 before installing**, chmod +x's it (POSIX), atomically moves it into place, and hands the verified path + pin to the verify-before-spawn gate — no manual binary placement. **Fail-closed**: a hash mismatch deletes the staged file and provisions nothing; idempotent (no re-download when already current); honours the optional end-to-end manifest signature. This is CrowdStrike-class zero-touch sensor delivery, with cryptographic integrity at every hop
- **Kernel-Telemetry Integration (gated, eBPF/ETW-ready)** — The agent ships the consumer half of kernel-level telemetry: `exsiem-ktelemetry.js` supervises an optional native **eBPF (Linux) / ETW (Windows) sidecar**, reads its NDJSON event stream, and normalizes each kernel event (exec / connect / ptrace / module-load / setuid / mount) into the existing detection pipeline **in real time** — feeding pre-detection so lineage / C2 / credential-theft rules fire without the between-poll gaps of the userland modules. Stream-driven (self-driven, not polled), rate-limited, restart-supervised with backoff, and **off by default with a clean no-op when no sidecar is present** (degrades to polling). The compiled sidecars and inline kernel prevention are a documented, gated future phase — see [docs/KERNEL_TELEMETRY_SCOPING.md](docs/KERNEL_TELEMETRY_SCOPING.md)
- **Cryptominer / Resource-Hijacking Detection** — The agent flags cryptojacking (MITRE T1496) two ways: a curated **miner signature** match (xmrig / cpuminer / ethminer names, `stratum+tcp://`, `--donate-level`, pool markers) or **sustained high CPU from a suspicious exe path** (`/tmp`, `/dev/shm`, a hidden dir, a `(deleted)` binary). Deliberately low-false-positive — a busy compiler or database at 100% CPU on a normal path never alerts. Linux via `/proc/<pid>` CPU deltas, Windows via `Win32_PerfFormattedData_PerfProc_Process`, macOS via `ps`. A hit auto-promotes to a `malware` alert (and SOAR). Signature list is extendable via remote config; rate-limited, read-only, off by default
- **DNS Monitoring — DGA / Tunneling / Exfil / C2** — The agent's DNS-layer visibility: it observes resolved domains and flags only the suspicious ones with pure heuristics — algorithmically-generated domains (Shannon entropy + consonant/digit ratios + length → T1568.002), DNS tunneling / exfiltration (over-long labels, hex/base32 labels, high subdomain cardinality per registrable parent → T1048.003), and a server-pushed C2 blocklist (→ T1071.004). Sources: Windows `ipconfig /displaydns`, Linux a configurable dnsmasq-style query log, macOS `dscacheutil` (best-effort). A suspicious-DNS event auto-promotes to an `intrusion` alert (and SOAR); benign lookups are never emitted (no flooding). Rate-limited, read-only, off by default
- **Kernel-Module / Driver-Load Monitoring** — The agent baselines and change-detects loaded kernel modules / drivers — the rootkit and BYOVD (bring-your-own-vulnerable-driver) vector — emitting a `kernel` event on a new load mapped to MITRE T1547.006. On Linux it reads `/proc/modules` and best-effort `/sys/module/<name>/taint`, **escalating an out-of-tree / unsigned / tainted module to error** and tagging T1014 (Rootkit) / T1068 (privilege escalation); Windows enumerates kernel drivers via `driverquery`, macOS via `kextstat`. A kernel event auto-promotes to an `intrusion` alert (and SOAR). Rate-limited, read-only, off by default
- **Host Firewall Change Monitoring** — The agent baselines and change-detects the host firewall and flags defense-evasion moves: the firewall being **disabled** (error) or a new **inbound allow-rule** opened / the ruleset flushed (warning), as `firewall` events mapped to MITRE T1562.004 (Impair Defenses: Disable or Modify System Firewall) — Linux via `ufw`/`iptables-save`/`firewalld`, Windows via `netsh advfirewall` (per-profile ON/OFF + inbound allow rules), macOS via `socketfilterfw`/`pfctl`. A firewall event auto-promotes to an `intrusion` alert (and SOAR). Rate-limited, read-only, off by default
- **Removable-Media / USB Device Monitoring** — The agent baselines and change-detects removable/USB storage and reports a newly-attached device (warning) or removal (info) as a `device` event mapped to MITRE T1091 (Replication Through Removable Media), also exposing T1200/T1025/T1052 — Linux via `/sys/block/*/removable` + `/proc/mounts`, Windows via `Get-CimInstance Win32_LogicalDisk` (DriveType=2, not the deprecated `wmic`), macOS via `/Volumes` + `diskutil`, capturing vendor/model/serial/size on a stable device id. Gives ExSIEM a first-class insider-threat / DLP / malware-via-USB dimension; a new-device event auto-promotes to a `policy_violation` alert (and SOAR). Rate-limited, read-only, off by default
- **Identity / Account & Logon Monitoring** — The agent baselines and change-detects the endpoint's local identity surface: new/removed local users (T1136.001) — with a fresh **UID-0 backdoor account** escalated to a root-equivalent alert (T1078.003) — new members of privileged groups (root/sudo/wheel/**docker**, docker flagged root-equivalent) and SSH `authorized_keys` additions (T1098), NOPASSWD sudoers grants (T1548.003), and (Windows) Security-log account/group/admin-logon events 4720/4722/4724/4728/4732/4672; macOS via `dscl`. Each is an `identity` event mapped to its precise MITRE sub-technique (highest-signal cases raised to error), fed through pre-detection; SSH key material is never logged (only a `SHA256:` fingerprint); rate-limited, read-only, off by default
- **Persistence / Autoruns Monitoring** — The agent baselines every OS autostart surface and change-detects it on a poll: Linux crontabs, `cron.*` run-parts, systemd services and timers, `/etc/rc.local`, and shell init profiles; Windows Run/RunOnce keys, the Startup folder, scheduled tasks, services, and Winlogon/IFEO; macOS LaunchAgents/LaunchDaemons and login items — emitting a `persistence` event (warning on add/change, info on removal) mapped to its precise MITRE Persistence sub-technique (T1053 scheduled task/cron, T1543 services/systemd, T1547 boot/logon autostart, T1546 event-triggered, T1037 init scripts) and fed through pre-detection; rate-limited, read-only, off by default
- **Endpoint-Agent ATT&CK Coverage Map** — A heatmap of which MITRE ATT&CK techniques the endpoint agent can surface, computed from the capabilities your agents actually report plus their detection rules, with a gaps list telling you what to enable to light up a technique — honestly framed as "can surface a signal," not a tuned detection
- **Certificate-Pinned Agent Auth** — Optional mTLS-style defense-in-depth: an agent enrolls a client certificate and the server requires a matching cert fingerprint in addition to the Bearer key, so a stolen key alone can't impersonate a pinned agent; backward compatible with Bearer-only agents
- **Container Runtime Monitoring** — The agent watches docker/podman/nerdctl: enumerates running containers, flags risky configs (privileged, host network/PID, docker.sock mounted, root user, dangerous capabilities), reports started/stopped lifecycle, and matches containers against detection rules (a `container` rule target) — read-only, off by default
- **Vulnerability alerting** — A scan that records a new critical or high finding raises an alert through the normal pipeline, one per host per scan, so a 9.8 on a production box reaches triage instead of waiting for somebody to open a page. Suppressed for 24 hours per host and vulnerability, carrying no MITRE technique because a vulnerability being present is not an observed attack. `VULN_ALERT_MIN_SEVERITY` moves the floor; `VULN_ALERT_ENABLED=false` turns it off
- **Installed software matched against NVD** — Windows and macOS software was inventoried and never matched, because no OSV ecosystem keys on "Google Chrome 118.0.5993.88". It is now matched by CPE against the National Vulnerability Database: a curated vendor/product map decides what each installed name means, a CVE is recorded only when the installed version is in an affected range, and anything the map does not cover is counted as unmatched rather than guessed at. `NVD_API_KEY` raises the request rate; an incomplete scan resolves nothing. The NVD data for exactly the products in that map is kept in a local table (`nvd_product_cache`), so a restart does not re-read NVD and an unreachable NVD — or `EXSIEM_OFFLINE=true` — is matched from the last copy, labelled stale once it is old; see [docs/CONFIGURATION.md](docs/CONFIGURATION.md#the-local-nvd-store)
- **Realtime file integrity** — The agent watches the files it protects and reacts within about a second, instead of waiting up to five minutes for the next walk. Changes are debounced per path and go through the same processing the walk uses, so there is one baseline and one event shape. The periodic walk stays as the reconciliation pass, because only it can report a deletion or recover what the kernel dropped; where a recursive watch is unavailable each directory is watched up to `FIM_MAX_WATCHED_DIRS`, and running out of inotify watches is reported with the setting to raise
- **Agent resource budget** — The heavy scans pace themselves against the CPU time they actually use (`AGENT_CPU_PERCENT`, default 40), so a file-integrity walk over a large tree takes longer instead of pinning a core, and a loop waiting on disk is never slowed. Over `AGENT_MAX_MEMORY_MB` a scan stands down rather than being killed halfway, which would read as a page of phantom deletions. `AGENT_NICENESS` lowers scheduling priority and is deliberately local-only
- **journald and macOS unified log** — Hosts without rsyslog — Fedora, RHEL, most minimal cloud images — have no syslog files to tail, and shipped no OS logs at all. The agent now reads journald from its own cursor (and the macOS unified log from a time window with a de-duplicated overlap), resuming where it stopped after a restart. Two journald queries, because `journalctl` ANDs `-u` with `-p`: warning-and-worse everywhere, plus sshd, sudo, systemd, cron and the firewall at any priority
- **Windows Event Log channels** — The agent tails whole channels, not just a handful of Security event ids: System and Application at Warning and worse, PowerShell script blocks, Defender detections, Task Scheduler registrations and WinRM sessions. Each channel has a saved `EventRecordID` cursor, so a restart resumes where collection stopped and no event is shipped twice; a fresh install starts at the newest record instead of replaying history. `WINLOG_CHANNELS` changes the list, and everything collected passes through the edge log pipeline first
- **Agent-Based CVE Detection** — Package inventory from agents is automatically correlated against the OSV.dev vulnerability feed (Ubuntu, Debian, Alpine, Rocky, Alma, openSUSE): CVE IDs, CVSS scores, fixed-in versions, and active→resolved lifecycle tracking; Windows hosts' missing security updates are mapped to the CVEs they fix, with CVSS scores, through Microsoft's monthly MSRC security-release feed (`MSRC_LOOKBACK_MONTHS`, default 6). Packages are matched by their source package (dpkg source, source RPM, apk origin) and full version including epoch, the form the advisories are written in, so findings name the source package (glibc, not libc6). An OSV outage or a scan that reads more than 1,000 new advisories records what it confirmed and resolves nothing until a complete scan
- **Local vulnerability mirror** — Linux package scans are answered from OSV's distribution advisories (Ubuntu, Debian, Alpine, Rocky Linux, AlmaLinux, SUSE/openSUSE, Red Hat) kept in the manager's own database instead of one `api.osv.dev` call per package: downloaded once, refreshed daily as a delta, and importable from zip archives carried across an air gap. An install starts it on a starter set of the mainstream distributions (see Quick Start); with plain `OSV_MIRROR_ECOSYSTEMS=auto` it mirrors only the releases your registered hosts run, so a manager with no Linux hosts downloads nothing; a release it does not hold, or an archive past its freshness window, is answered online and the **Vulnerability Overview** says which and why. The disk cost per release, the offline procedure and `OSV_MIRROR_ECOSYSTEMS` / `OSV_MIRROR_ENABLED` are in [docs/CONFIGURATION.md](docs/CONFIGURATION.md#the-local-vulnerability-data-mirror)
- **Vulnerability Reports** — The findings table as a document, the artefact Wazuh's vulnerability module is known for: for a tenant or one host, over a chosen window, the severity summary, what is new and what was resolved, the most exposed hosts, the most widespread vulnerabilities, per-host detail with the fixed version or the missing update, and a coverage statement of what the numbers do and do not assess. PDF, CSV or JSON from the Vulnerabilities page (`GET /api/vulnerabilities/report`), recorded in the Reports list on demand, or delivered on a schedule as the **Vulnerability** report type.
- **Vulnerabilities section** — Its own sidebar section, led by an overview that aggregates the whole estate the way Wazuh's vulnerability module does: severity totals, hosts affected, how many findings have a fix, the most widespread CVEs and packages, the most exposed hosts, discovered-versus-resolved over the window, which detector found what, and the oldest findings still open. Every number on it counts findings, and a host nothing has ever scanned produces none — so the assessed-versus-total coverage is stated above the totals, not in a footnote, and an empty table says it is only good news when coverage is complete. The findings table is still there, one click below. `GET /api/vulnerabilities/overview`, analyst-gated and tenant-scoped
- **Agent Hub** — One live screen with every enrolled agent: connection state, whether inventory is enabled and has reported, and the vulnerability posture the scanner holds for the host (critical/high/medium/low, top CVSS, last scan, new this week), with per-agent findings, report and rescan actions; the agent pages themselves are listed once, in the AGENT HUB sidebar section. A host with no findings is only called clean when it was actually assessed; findings for hosts with no enrolled agent are listed, not dropped. Rescanning one host no longer disables every OTHER host's rescan button — each is scoped to its own row, the way the spinner beside it always was. **The fleet tiles count every enrolled agent, not just the first 1,000** — they used to fold over a 1,000-row display page (worst-heartbeat-first), so a tenant past that count could see an online/stale/offline/never breakdown, inventory and findings tiles that undercounted everything but the total; only the per-agent row list is capped now, after the fleet is counted in full.
- **Application-Dependency SCA** — The agent walks dependency lockfiles (npm, PyPI, Go, RubyGems, Packagist, crates.io, NuGet, Maven — no code execution), the Python and npm packages installed without one (virtualenvs, site-packages, `node_modules`, global npm), and deployed Java archives (.jar/.war/.ear and the jars nested in them, by their pom.properties), and the server matches them against OSV per ecosystem, surfacing CVEs in the code deployed on a host, not just its OS packages; Windows hosts get an honest missing-security-updates inventory
- **Application-Dependency (SCA) CVE Detection** — Agents walk deployed code roots for dependency *lockfiles* (npm, PyPI, Go, RubyGems, Packagist, crates.io, NuGet, Maven) and Java archives (.jar/.war/.ear, read by their pom.properties) and correlate them against OSV on **any** OS — endpoint software-composition analysis of code dependencies, from lockfiles, from the Python and npm packages installed without one, and from archives' own descriptors (files only, no code execution, nothing extracted). Windows hosts additionally surface **missing security updates** (installed/pending KBs — honest patch inventory, not Windows-OS CVE matching)
- **AI Incident Narratives** — One-click auto-generated structured narrative (executive summary, timeline, blast radius, MITRE techniques) stored as offense notes
- **Deep Health Readiness** — `/api/health` reports module-level readiness (`reportScheduler`, `dataExport`, `threatHunting`) separately from core liveness — operators see exactly which modules initialized successfully
- **Zero-Drop Durable Ingest** — Under load, a valid security log is **never dropped for performance**. When an ingest lane saturates or the database is briefly unreachable, events spill to a durable, `fsync`-policied on-disk NDJSON spool (`0o600`, per-worker, disk-MB bounded) instead of being discarded; on boot the spool is replayed **straight to storage** with an idempotent, dedup-on-`id` write path (`INSERT … ON CONFLICT (id) DO NOTHING`) so at-least-once replay lands **exactly once**. Source backpressure (TCP syslog `pause()`/`resume()` at spool high/low-water, HTTP/OTLP `503 + Retry-After`) throttles the sender rather than shedding. The only sanctioned losses are malformed/non-security lines (dead-lettered loudly) and a physically-full disk (counted, alerted). SLO: `exsiem_ingest_dropped_total == 0`. On by default in production and off elsewhere (`INGEST_SPOOL_ENABLED`; `false` opts out) — the same rule on a manager's batch writer and on an ingest node's forward buffer — and byte-for-byte identical to prior behavior when disabled. An ingest node that could not hold a batch says so: any loss is a `503 + Retry-After` to the shipper, never a 200
- **A Planned Stop Writes Down What Memory Held** — Several hot paths coalesce in memory and write on a timer, because one row-lock per request does not scale. A SIGTERM is not a rare event — it is every upgrade, every redeploy, every heap recycle — so the graceful shutdown drains each of them in the order they depend on: the OTLP alert batch, the acknowledged ingest lanes (to the spool above), AI enrichment verdicts, IOC hit counts, log→offense evidence links deferred by the write-order race, the API-key usage window (`API_KEY_USAGE_FLUSH_MS`), the record of notifications the rate cap suppressed, and **last, because every step above can still raise one, the pending durable audit rows**. That last one is why it matters: `auditLog()` never awaits its write, so the row for an export, a lockdown, a retention change or a deleted user lands milliseconds after the response — and a restart inside those milliseconds used to leave the event in the rotating log file and missing from `security_audit_events`, the table the audit UI and every compliance query read. `tests/shutdown-drains-in-memory-state.test.ts` holds the drains and their order, and fails if a new in-memory coalescer is added without one.
- **Horizontal Ingest Drain (no manager SPOF)** — An optional Postgres `ingest_queue` table is drained by **N nodes concurrently** via `FOR UPDATE SKIP LOCKED` + an atomic claim→insert CTE, replacing the single-manager forward buffer that trimmed-oldest-in-heap under pressure. Add a drain node and backlog burn-down rate rises; each queued row is processed exactly once cluster-wide, and the detection it is owed is recorded in the same transaction (`correlation_outbox`), retried with backoff and dead-lettered after `INGEST_CORRELATION_MAX_ATTEMPTS` rather than lost when the engine hiccups after the commit. Elastic drain-lane pool scales lanes up under backlog and back down when clear. Off by default (`INGEST_QUEUE_MODE=off|pg|kafka`)
- **Capacity Signal + Scale-Out** — A capacity state machine (`healthy → backing_up → spilling → critical`) over queue depth, spool depth, and enqueue-vs-drain rate surfaces on `/api/health` as an `ingest` block that **stays HTTP 200 while spilling** (a spilling node is working — the LB must not evict it) and flips readiness only on `critical`. A debounced `INGEST_SCALEOUT_WEBHOOK` fires under sustained backlog for orchestrator-driven (k8s HPA) provisioning, while the in-node elastic lane pool provides orchestrator-independent relief. Off by default
- **Prometheus `/metrics`** — A guarded (`METRICS_ENABLED` + `METRICS_TOKEN`) Prometheus text-format endpoint exposes the ingest SLO (`exsiem_ingest_dropped_total`), queue/spool depth, EPS, drain rate, and capacity state — drop-in for Grafana/Alertmanager. Off by default; enabling it in production with no token refuses to boot unless `METRICS_ALLOW_UNAUTHENTICATED=true` names the exposure as deliberate — see [docs/CONFIGURATION.md](docs/CONFIGURATION.md#prometheus-metrics)
- **Distributed Leader Election** — Multi-node singleton engines (UEBA, storage tiering, SOAR schedulers, partition/rollup refreshers) are gated by a Postgres advisory-lock leader (`pg_try_advisory_lock`) instead of a process-local `workerId()` check, so a cluster runs each scheduled engine **exactly once**, not once per node; leadership is released and re-elected on failure, and late `onBecomeLeader` registrations fire immediately when already elected. Per-node engines (ingest drain, capacity monitor) stay per-node by design. Falls back to the single-node worker gate when disabled (`CLUSTER_LEADER_ELECTION`)
- **Cross-node authorization invalidation** — A parent tenant's link to a child (and the access it grants) is cached on every worker; a downgrade or removal reaches every **node** at once over PostgreSQL LISTEN/NOTIFY, and a worker that cannot listen re-reads instead of trusting its cache. `TENANT_HIERARCHY_CROSS_NODE=off` is for single-node deployments only (see [docs/CONFIGURATION.md](docs/CONFIGURATION.md)).
- **Kafka lanes keep one event one copy** — Topics the server creates are replicated to `min(3, brokers)` with `min.insync.replicas` one less, and the Go processor waits for every in-sync replica (`KAFKA_REPLICATION_FACTOR`, `KAFKA_MIN_INSYNC_REPLICAS`, `KAFKA_REQUIRED_ACKS`; see [docs/CONFIGURATION.md](docs/CONFIGURATION.md)). Topics created by an older release keep their replication until an operator raises it with `tools/kafka-raise-replication.ts` (plans by default, reassigns only with `--apply`). A raw line carries the id Node stored it under, so the Go writer and a punt back to Node land on the same event instead of a second one.
- **Backups say what they can recover** — The in-app secure backup is a tenant export, not a deployment image, and its `recoveryScope` says which is which. It also carries the signatures of the audit checkpoints that sealed its audit events, the tenant's hierarchy links and key fingerprints: a restore keeps an audit event's seal only under the same signed checkpoint (so the original history verifies again, never a false tamper alarm), reports a hierarchy or key difference instead of writing it, and restores content opt-outs. Whole-deployment recovery is `sudo exsiem-recovery` ([DEPLOYMENT.md → Whole-deployment recovery](DEPLOYMENT.md#whole-deployment-recovery-exsiem-recovery)).
- **OCSF 1.1 Import/Export** — Native round-trip mapping to the **Open Cybersecurity Schema Framework** (v1.1.0): `GET /api/logs/ocsf/export` emits OCSF events (category/class/severity taxonomy) and `POST /api/logs/ocsf/import` ingests them, both auth-gated and tenant-isolated. ExSIEM-specific fields (threat score, IOCs, protocol, action, category) ride in the OCSF `unmapped` object for **loss-free** round-trip — interoperate with any OCSF-speaking data lake or tool without discarding native context
- **Agent Inline Prevention (gated, detect-only default)** — Pre-detection rules carry an optional `response` field (`block`/`kill`/`quarantine`) resolved through a hard-gated `resolveEnforcement` that **defaults to detect-only** — a rule's prevention action is honored only when the agent is explicitly run in a prevention mode (`EXSIEM_PREVENTION_MODE`). The enforcement decision is stamped into event metadata so the server sees exactly what would have (or did) fire. Read-only LSM-BPF/minifilter enforcement remains a separate gated phase; detection is unchanged when prevention is off
- **On-Device Sequence Correlation** — The endpoint pre-detection engine correlates **ordered multi-step sequences** (e.g. "encoded PowerShell → outbound to :4444 on the same pid") joined by a shared entity key (pid/user/ip) within a bounded window — a pure, ReDoS-guarded state machine with bounded per-key state that survives across evals and fires join-isolated, exactly once. Multi-stage attacks are caught **on the endpoint, offline**, without a server round-trip or a brittle free-text correlation rule
- **Community Feed Honesty** — The Community Threat Network's seeded/simulated IOCs are now explicitly flagged (`is_simulated`) end-to-end — in the schema, the sync path, and the feed API/response — so an analyst can always distinguish simulated demo intelligence from real shared indicators (`COMMUNITY_SIMULATE_FEED`)
- **Proven on every push** — CI does not trust the install documents, it runs them. The `container-install-smoke` job builds both stages of `deploy/Dockerfile` from a clean context, checks the shipped `deploy/nginx.conf` parses under the image the stack ships, brings the documented Compose stack up on an empty volume with only the two required secrets, waits for the migration service to exit 0 and the app to answer `/api/health`, then proves first-run **through the bundled nginx**: a fresh stack reports `firstInstall` and the single-use bootstrap token banner is readable in `docker compose logs`, the only place a Compose operator can read it. The browser journey through that same nginx config (register → ingest → offense) runs in `http-integration`. Every push and pull request on any branch is also scanned for leaked secrets (gitleaks, every commit) and for ERROR-severity SAST findings (semgrep: Node, Express, TypeScript and secrets rulesets) in the `security-scan` workflow, and a test file that no CI lane runs fails the build before anything else does — a green tick over a test nobody executed is the defect that gate exists to make impossible.

---

## Architecture

```
                    ┌─────────────────────────────────────────────┐
  Syslog UDP/TCP    │              ExSIEM Server                  │
  ──────────────────►  Log Parser (3,888 parsers, all formats)    │
                    │       │                                     │
  HTTP API Ingest   │       ▼  NormalizedLog schema               │
  ──────────────────►  Zero-Drop Ingest (spool → durable queue)   │
                    │       │   drops=0 SLO · backpressure sources │
                    │       ▼                                     │
                    │  Real-Time Pipeline                         │
                    │    ├─ Correlation Engine (1,480 rules)      │
  CEF / LEEF        │    ├─ AI Sampler → AI Models                │
  ──────────────────►    ├─ MITRE Pattern Matcher (60 techniques) │
                    │    ├─ Alert Auto-Enrichment Pipeline         │
  File Upload       │    │    ├─ GeoIP Geolocation                │
  ──────────────────►    │    ├─ IOC Database Match               │
                    │    │    ├─ MITRE ATT&CK Technique Mapping   │
  SSE Live Bus      │    │    ├─ Related Alert Correlation        │
  ──────────────────►    │    └─ Dynamic Threat Score Calculation │
                    │    ├─ IP Reputation Engine (multi-source)   │
                    │    ├─ Alert → SOAR Auto-Trigger             │
                    │    ├─ Alert → Notification Dispatch         │
                    │    ├─ SSE Bus → Live Log Viewer (/live-logs)│
                    │    └─ WebSocket → Real-Time UI              │
                    │                                             │
                    │  Background Engines (leader-elected):       │
                    │    ├─ Ingest Queue Drain (N-node, per-node) │
                    │    ├─ Capacity Monitor → /metrics + scale   │
                    │    ├─ Alert Stitching + SmartScore (60s)    │
                    │    ├─ UEBA / BLADE Anomaly Detection (5min) │
                    │    ├─ Network Baseline Profiler (30-day)    │
                    │    ├─ Causality + Attack Chain Analyzer      │
                    │    ├─ Artifact Lifecycle (5min / hourly)     │
                    │    ├─ Scheduled Report Delivery (cron)      │
                    │    ├─ Dark Web Monitor (15min)              │
                    │    ├─ Threat Intel Hub (feed polling)        │
                    │    ├─ Community Sync Cycle                   │
                    │    ├─ Storage Tiering (hourly)              │
                    │    ├─ Retention Enforcement (hourly)        │
                    │    ├─ SOAR Playbook Execution (on trigger)  │
                    │    ├─ AI Resource Manager (adaptive)        │
                    │    ├─ Source Health Monitor (continuous)     │
                    │    ├─ Asset Discovery + Fleet Monitor        │
                    │    ├─ Asset Risk Scoring (15min)            │
                    │    ├─ EDR Pull Pollers (per-collector)      │
                    │    ├─ Auto Case Creation (on escalation)    │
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
| **Dashboard** | Live alert counts, event timeline, threat heatmap, EPS gauge. A threat event in the feed opens **its** offense, not the queue; **Export Data** opens Data Export, not the offense queue. **Critical Offenses**, **Threat Level**, the severity donut and the **Security Score** count the **active queue** (open / investigating) and say so on the tile — they used to fold every offense the tenant had ever had, so the Security Score sat at 0 for good after fifty offenses in the tenant's life |
| **Home** (`/`) | Start-of-shift view: my cases, waiting, at risk, and offense tiles. **Critical offenses** opens the queue filtered to critical and **Open offenses** to open — both used to open the unfiltered queue. The priority list ranks every active offense by severity on the server (`sort=severity`) — it used to rank the 50 most recently touched, so a critical offense nobody had touched in a week was the one it missed |
| **SOC Command Center** (`/soc-command-center`) | Live SOC view: KPI tiles, offense timeline, category and analyst-workload charts, active attack chains. **Priority Queue ranks every active offense by risk on the server** (`GET /api/offenses?status=active&sort=risk`) — it used to take the top 15 by risk among the 50 most recently updated, so the highest-risk untouched offense never appeared. The severity timeline, category breakdown, attack-source table and MTTD are **counted in SQL over every offense created in the last 7 days** (`GET /api/soc-command-center/overview?days=7`), the workload strip is the whole active queue by assignee, and every card names its window — they used to be built in the browser from the 50 most recently updated offenses. **Active Offenses** means open or investigating everywhere on the page (the tile used to count status *open* only under a subtitle that counted both). The Priority Queue's **SLA chip is the deadline the server computed from the tenant's SLA policy**, and a row with no deadline shows no chip — the page used to count 8/24/72/168 hours from the offense's creation on its own. The **LIVE badge reads PAUSED while auto-refresh is off**, Refresh refetches every query on the page, and "Refreshed Nm ago" follows the data and keeps counting (it used to read LIVE always, and pausing stamped "just now" over numbers that were not refetched) |
| **SIEM Alerts** | Alert triage with auto-enrichment (GeoIP, IOC, MITRE, threat score), IP reputation badge, SLA tracking, bulk actions. **Acknowledge / Resolve / False Positive / Escalate** are each scoped to the row they were clicked on — in an alert storm, acknowledging one alert used to disable Acknowledge on every other alert until the request resolved; resolving a row inline no longer closes an unrelated open Alert Details dialog, and marking a false positive now says so instead of toasting "Alert resolved". **The search box searches every alert the tenant has, on the server** — it used to filter the newest 200 rows in the browser, so on a busy tenant a search for "phishing" found only the matches among the newest 200 and nothing on the page reached row 201; the header now reads "N of M" and a **Load more** control pages through the rest. The **bulk toasts report the server's count** — "Acknowledged 2 of 4 alerts" when two of the selection were no longer in this tenant, and a refusal when none were; they used to fall back to the selection size, so nothing changed read as "Acknowledged 4 alerts". **Escalate names a person**: the row's Escalate opens a picker over the same assignable-users directory the case and offense pages assign from and sends that user's id — or escalates to the next level with no one named; it used to send the label "security-team" into a user foreign key and fail with a 500 every time, and the row now shows the escalation level and target it really holds. **The Critical Alerts tile counts the critical alerts still being worked** (new, acknowledged, investigating or escalated) and says so — it used to read the all-status severity breakdown, so it was every critical alert the tenant had ever had and could only go up. **An alert row links to its offense and its rule and names its owner** — the row always carried all three and showed none; the rule reads as its name once the list joins it (a short id until then) and opens the rules page filtered to it, a rules-page link opens this page as `?ruleId=` filtered the other way, and the details dialog shows the alert's own history (every acknowledge, escalation and resolution) beside its **Comments** thread, where an analyst reads and adds comments — the dialog used to list a comment among the history rows, say "No notes yet." when there were none, and offer no way to write one. **The selection follows the filter**: ticked alerts that a new status, search or refresh no longer shows are dropped from the selection, so a bulk action never reaches rows you cannot see; select-all stops at the 500 a bulk request may carry and says so; and the outcome toast of a bulk action is no longer replaced by the next "N new alerts" notice |
| **Artifacts** (`/artifacts`) | View, edit and manage digital artifacts (IOCs, files) across all offenses. Deleting one artifact no longer disables Delete on every other row until the request resolves. The Closed Offenses tab searches and pages on the server, so an older closed offense is found and the tab reads "N of M"; the tab shows a load error instead of "No closed offenses found" when the fetch fails |
| **Offenses** | Grouped incidents with SmartScore risk ranking, timeline, comments, AI summary. An offense has **one** case: escalating to high/critical creates it before the page hears back, so the header's button reads **Open Case** instead of offering to create a second one, and a create for an offense that already has an active case opens that case rather than forking a duplicate. Status, assignee and severity changes made on the page refresh the queue's counts and Home's Priority Offenses, which used to show a closed offense as open until their stale window passed. On the offense and case pages, **every dialog the page can open silences its single-key shortcuts** — the Add Artifact dialog (offense) and the Tune dialog (case) were missing from the guard, so "a" pressed on a dialog button assigned the offense and "r" resolved the case. Ticking rows selects them on this page only: the **selection clears on a page or filter change**, and bulk Close asks first because closed offenses cannot be reopened. **The offense page refreshes itself** every 30 seconds — the offense, its evidence, comments and history — and its **History carries the offense's own record**: every status, severity and owner change is recorded by the server and listed beside the comments (the feed used to be notes only, and the page never refetched, so a colleague's change stayed invisible until a reload). **Notes and comments are one thread**: on the offense, case and alert pages alike, what analysts write is one **Comments** thread — read and added in the same place, oldest first, each with its author and time — kept apart from the History. The offense page used to call the same rows "notes", in an "Add Note" feed that showed every note twice (the note, then a "note added" row) among the status changes, while the case page called them comments and the alert dialog had no way to write one |
| **AI Analyst** | Agentic natural language investigation — ask questions, get structured findings. Every investigation is recorded and appears under **Recent analyses** by its question — the history used to show uploaded-file insights only, so a run never appeared |
| **Log Search (ExQL)** | ExQL query language (similar to Splunk SPL / QRadar AQL), saved searches; a parse cache for repeated-query speed that **re-resolves a relative window (`last 24h`, `yesterday`) against the clock on every run** — a cached query used to keep its first run's window, so a repeated search, a scheduled saved search and a scheduled hunt never saw new events. **The Time Range and Level/Category/Source dropdowns reach every typed query:** a pipe-first query (`where …`, `count by …`) gets the dropdown window as its base instead of the engine's own 24 hours, and the dropdown filters land after the source keyword, so `alerts severity:high` with Level = error still searches alerts (they used to be prefixed as text, which rerouted it to logs). Attack strings are searched **verbatim** — `UNION SELECT`, `<script>`, apostrophes and `&` reach the engine unaltered, because on a SIEM those are the evidence (see `EXSIEM_BLOCK_SQLI_PATTERNS` in [docs/CONFIGURATION.md](docs/CONFIGURATION.md)). **Create Offense** from a log row links the log and the panel shows the offense at once, with an Open offense action on the toast — the panel used to keep offering Create Offense after the first one, and a second click made a second offense for the same log. **Link to offense…** adds the row to an offense that already exists: a picker over the tenant's active offenses (highest risk first, searchable) posting to `POST /api/offenses/:id/logs`, which refuses an id outside the tenant, dedupes a repeat and says how many were newly linked — "Browse Offenses" used to open the queue and say linking was not available. **Saved searches round-trip:** Save Search (in the results header, both modes) stores the exact ExQL that ran, window and filters included, so the Saved Searches page, the scheduler and alerting run what you saw; a team saved search is runnable from the search bar in one click and reopens on the range it carries (loading one used to only fill the Ask AI box, and saving stored the English question, which the scheduler then ran as ExQL). **Narrowing a search keeps its window, filters and tenant scope, and builds on the query that ran:** clicking a facet, a field value or a "hits by tenant" chip appends `| where …` to the executed ExQL, puts the result in the search bar and re-runs it with the same custom dates, level, category and source you searched with — it used to send the range name without its dates, which the server then read as the last 24 hours, so a narrowed search over last March silently ran over today, and in Search mode it built on the empty Ask AI box, so the first facet click ran `| where user = "x"` alone. **The URL carries every range the page offers, the 90-day one included, and a restored custom range lands back in the From/To inputs** — Back, refresh and a shared link used to turn a 90-day search into a 24-hour one, and a restored custom range fed one run only, so the next narrow sent a custom range with no dates. **A custom range with neither a From nor a To is now refused**, by the page before it sends and by `POST /api/logs/ai-search` itself (400 `INCOMPLETE_CUSTOM_RANGE`) — it names no window, and what it used to search depended on the shape of the query: an implicit last-24h window for a pipe-first query, an unbounded scan of every log the tenant has for anything else. A query whose own text names a window (`last 7d`, `after 2026-01-01`) is already bounded and still runs. Both search boxes run on **Ctrl+Enter or ⌘+Enter**, and the hint names the key for your platform. **Every pivot returns the rows it names:** an array field (`related.ip`) offers one pivot per member instead of one on the joined text, a value containing a quote or a backslash round-trips through the where parser, and a field path the engine cannot parse renders as text. **The validator reads every leaf of a `where`** — `NOT user = "svc"` is no longer "unknown field NOT", the second leaf of an AND is checked, and a path the parser cannot read gets a warning saying the clause was ignored; a refused query's toast carries the server's "did you mean" and its warnings. One query-length limit (4,000 characters) is shared by the search boxes, the route and the engine. **Export Results says when it is partial** — the filename, a leading comment line and the toast all name the rows on screen out of the total matched. **The ExQL Explorer pages and exports from the query that ran**, not from a textarea edited since. **Clear all** learned searches asks first — it wipes every analyst's learned searches for the tenant. **The ExQL Explorer's export reaches every row** the query matched (up to a 10,000-row ceiling), not the one loaded page — it used to serialise only the visible `Showing 1-200 of …` page with no warning that the file was partial |
| **Live Logs** (`/live-logs`) | SSE-based real-time terminal log viewer; filter by level/category/search; requestAnimationFrame batching; auto-scroll. **Pause freezes the view, not the stream:** what arrives while paused is held (up to the buffer size) and the button shows "N new while paused"; Resume releases it in order — Pause used to discard every event. **Export writes the rows on screen** — the level, category, search and exclude filters applied — not the whole buffer |
| **Log Management** (`/log-management`) | Structured log browser: level/time-range/search/component/User ID filters, per-level and per-source analytics, CSV/JSON export. **The export covers the filtered set, not the page on screen** — it used to send the table's own limit (50) and offset, so "Export Successful" delivered one page; it now asks for the route's 10,000-row ceiling, honours the User ID filter (which the route used to drop), and the toast reads the server's row count, total and truncation flag: "Exported 10,000 of 43,210 matching rows" instead of "downloaded". **The tabs along the top filter what they name** — the list, the four cards and the export alike: *Errors* is level error; *Application*, *Audit*, *Security* and *Performance* are logs whose category contains that word (*Audit* takes `audit` and `cloud_audit`, not `auditd`). They used to send a parameter no route applied, so every tab listed every log; each tab's tooltip says what it selects |
| **Threat Intel** | IOC management, STIX/TAXII feeds, MISP integration; **Active Feeds** / **Total IOCs** cards refresh on every poll, add, or remove — not just the feed table below them. MISP **Test** and **Sync** are scoped to the configuration they were clicked on. The IOC and reference-set dialogs close and say "Added"/"Updated" only once the server has saved — they used to do so before it answered, so a rejected entry showed success, then failure, with the typed values gone. **Every write path that stores IOCs — MISP sync and import, the SOC bulk import, Block IP / Unblock IP, every feed poll — clears the cached list**, so the Threat Intel page shows what was just written; only the IOC routes' own create/update/delete used to, and "MISP sync successful: synced 120 IOCs" was followed by the pre-sync list for up to five minutes. **MISP sync and import say what happened, batch errors included** — a batch insert that failed used to leave the answer at "success" and the page toasting "MISP sync successful"; the routes now answer success only when nothing failed, mark a partial write, and the toast names the count and the errors. **Poll All Feeds polls every feed now and says what it skipped or why it did not run** — it used to hand the click to the scheduler's cycle, which skips feeds inside their interval and refuses to run while another cycle runs, and the page called both "Poll Complete — 0 feeds polled". **Export on the IOC list is the server's export** of the filtered set (up to 100,000 rows, with an audit record), not a CSV of the rows loaded in the browser — it used to write at most the 5,000 loaded rows and call that complete; the list says how many indicators are on the server beyond the rows it loaded |
| **BLADE / UEBA** | 22 behavioral anomaly detectors: Z-score baselines, impossible travel, lateral hopping, data staging, off-hours privileged access, mass file access; per-entity risk timeline and peer comparison. **Watch User / Stop Watching** on a profile now flips on the click — the detail panel rendered the list card you clicked, a snapshot, so a successful watch left the label unchanged and a second click quietly un-watched the profile. **AI Triage, Investigate, Resolve, Confirm and False Positive** on an anomaly are each scoped to that anomaly — one AI triage (a synchronous model call, seconds to tens of seconds) used to disable AI Triage on every anomaly with no indication which was running. **UEBA anomaly triage is visible on the very next read** — the status change and the confirmed / false-positive feedback used to leave the 15-second list cache in place, so the row kept reading "new" with Investigate enabled right after "Anomaly status updated". The **User Profiles search and risk filter run on the server** and page through every profile — the page used to search its first 500 rows in the browser |
| **Threat Hunting** | Hypothesis-driven hunt management, query tracking, AI-assisted analysis, escalation. A hunt escalates to **one** offense: a second Escalate used to mint a second offense and re-point the hunt at it, so the button now gives way to **Open Offense** once one is linked and the server answers with the existing offense if asked again; the linked offense is a link, concluding a hunt refreshes the TP/month and duration tiles, and a hunt can be deleted from the list. **A hunt's scope — its time window and sources — is applied to every query it runs:** the scope used to be stored and shown but never applied, so a hunt scoped to last March over two firewalls drew its evidence from every row the tenant had; and an **ExQL** hunt query now runs as ExQL (`category:malware AND sourceIp:10.0.0.0/8` used to be a literal substring match over the message, so the page's own example returned nothing). The response says when the 50-row cap was hit |
| **Saved Searches** (`/saved-searches`) | Named ExQL searches with schedules and a cached last result per row. Running one refreshes that row's "Last result N · ago" badge at once, and the spinner clears only on the row that ran. **Run says when the query failed** — a parse error or timeout used to toast "Search executed — 0 results" and overwrite the last good result count with 0. **Open in Log Search** runs a saved search on the Log Search page, exactly as stored and on the range its text carries, with the facets, rows and pivots that page offers — this page's own result view is a raw dump |
| **Hunt Workbench** (`/hunt-workbench`) | Saved ExQL hunts with schedules, alert thresholds and run history. The editor shows the freshest copy of the selected hunt, so **Last Run** moves when a run finishes (it used to stay on the value from when the hunt was clicked); a run that returns after you have moved to another hunt is announced by name instead of being filed under the hunt now on screen. **A refused query is recorded as refused, not as 0 events** — a parse error or an unsupported field used to be stored as a run with 0 results (the scheduler and Run Now alike), overwrite the last real count and check the alert threshold against that 0; the run now stores the engine's error, keeps the last count, fires nothing, and the history says how many runs were refused. **Run Now runs what the editor shows:** with unsaved edits it asks, saves, then runs (it used to run the saved query while the editor showed something else). The Threat Hunting page records a refused query the same way |
| **MITRE ATT&CK** | The detections table shows a load error instead of "No alert data yet" when the coverage fetch fails. Live coverage heatmap across all 14 tactics, gap analysis, recommended rules — an uncovered technique's **Add Detection Rule** opens Correlation Rules with the create form already open and the technique ID filled in. **A sub-technique the heatmap does not list counts under its parent** (a rule on `T1027.002` counts for `T1027`; it used to count for nothing), in the heatmap and in the data-source coverage report alike, and an id that neither can place — a typo, or one outside the shipped library — is listed on the page and in the report's caveats instead of being dropped |
| **Cases** | Full incident management: evidence upload, activity timeline, offense linking; **auto-created** on high/critical offense escalation with SLA deadlines; linked Jira/ServiceNow tickets sync status both ways. Posting a comment returns **the comment you posted** — with two analysts commenting on the same case at once, the old handler answered the first with the second's comment (it returned the newest row on the case, after reading the whole timeline to find it). Asking a question of a colleague from the case, or recording their answer, refreshes the timeline and triage score at once — they used to wait for the next poll. Running a playbook from the case says "queued — awaiting approval" or "started" from what the server answered, not from the cached playbook list. The **Activity Timeline shows the newest activity first** — it used to reverse the server's newest-first list and show the oldest 50, hiding a comment just added behind "Show more … older". **Settling a case always records a verdict**: Resolved and Closed in the status control open the disposition dialog, bulk Close asks for one disposition for the batch, and the API refuses a resolved or closed case that has none — the fastest ways to settle used to record no verdict, and the precision and tuning figures lost those cases. **Every edit is on the timeline**: priority, severity, SLA deadline, tags, title, category and the linked offense each write a row with the old and new value, Escalate writes an escalation row, and assignment rows name the analyst rather than printing a user id — only status, assignment and SLA breach used to be recorded. **Settling a case can settle its offense**: the Resolve dialog offers "also mark the linked offense resolved" (or a false positive, when that is the disposition) and the server does it in the same request, under the case's tenant, recording it on both timelines — the case PATCH never touched the offense before, so a false-positive case left its offense open in the queue. **A containment dispatched from the case is on the case**: Block / Isolate / Disable from the Artifacts panel writes a containment row with the action, the target and the outcome — a failed one included — and a containment that was carried out stops the "To containment" clock; the route used to record it in the SOAR log only, so the timeline and the tile said nothing ran. **One SLA clock**: a case created by hand gets its deadline from the tenant's SLA policy like an offense-created one (it used to get none, so it never reached SLA At Risk), and the offense page's countdown reads a deadline the server computes from that same policy instead of hard-coded 8/24/72-hour constants. **Every artifact pivots into Log Search**: each row of the case's Artifacts panel has a Search-logs button that carries the case (so a hit can be attached back to it), the Observables chips on both pages include the offense's artifacts and its source address, and the offense page's IOC list — cut to ten while its badge counted all — can show them all, with a search button per row. **A case's comments are one thread**: one Comments card holds them and the box to add one, and the Activity Timeline lists everything else — comments used to be read in the timeline among status changes and written in a separate box, and a `note` posted through the API was shown apart from them; it is stored as a comment now, and the ones posted before are in the thread |
| **Network Hierarchy** | Asset and network segment management, attack path visualization. Deleting one asset or segment no longer disables Delete on every other row until the request resolves. Saving an edited asset closes the dialog — it used to stay open retitled "Add Network Asset" with the edited values, so a second Save created a duplicate. The four headline tiles refresh on every segment or asset create, edit and CSV import. The **CSV import toast says what happened to the rows** — nothing imported is a refusal naming the failures, a partial import says "Imported N of T"; it used to read "Import Successful — Successfully imported 0 asset(s)" when every row failed. The **asset list searches and pages on the server** (name, hostname, IP, MAC, owner; segment filter) and reads "Showing N of M" — it used to receive the newest 1,000 assets and render every one, so a larger estate silently lost the rest |
| **Attack Path Analysis** | Causality-engine chain discovery across offenses; **Discover Chains** refreshes both the path list and its estate-wide summary cards (Attack Paths, High Severity, Affected Nodes, Active Threats — separate, uncapped counts, kept in sync with the list on every run). The selected path's header shows the freshest copy after Causality Analysis, not the card that was clicked |
| **Attack Chains** (`/attack-chains`) | Predicted multi-stage attack chains with kill-chain progress and per-chain details. **View** on a chain in the SOC Command Center opens that chain's details (`?chain=<id>`), not the unopened list; the details' offense button says "Browse Offenses" when no offense is linked, since linking a chain from there is not available yet. **Analyze** reports the active-chain count when the run completes, instead of "running" plus a three-second guess |
| **Network Baseline** (`/network-baseline`) | 30-day statistical profiling per IP; 3σ volume spike detection; off-hours detection; active hours heatmap |
| **NetFlow** | Layer-3 flow analysis, top talkers, traffic timeline (NetFlow v5/v9/IPFIX). **Purge >30d asks first** — the admin-only bulk delete of flow records used to fire on one click |
| **Deception** | Honeypot deployment, honey token management, attacker intelligence. Per-trap **Activate / Test / Delete** and per-token **Delete** are scoped to their own row. The attacker-intel summary cards refresh on a honeypot hit, beside the toast that announces it. The **Total Traps and Active Traps cards refresh on a trap edit and a token delete**, not only on create |
| **Entity Profiling** | Behavioral profiles for hosts, users, and IPs; sighting history. A profile's status buttons are disabled only while that profile's own update is in flight |
| **SOAR** | Playbook automation, 16 action types, 52 seeded playbooks + 5 builder templates, import/export, real async execution engine; **visual drag-drop canvas builder** with ReactFlow nodes. **Run** on an approval-gated playbook (every AI draft with containment steps is one) now says "queued — awaiting approval, nothing has run yet" instead of "execution has been started"; Run/Approve/Reject are each scoped to the row they were clicked on. The **approval queue sees every waiting run** (`GET /api/soar/executions?status=waiting_approval`) — it used to be filtered out of the newest 500 executions, so a containment run waiting for a human vanished from the queue under newer automated runs until its approval window expired. The **playbook list searches and pages on the server** (`?search` over name, description and category; `?category`, `?enabled`, `?template`; `limit`/`offset` with `X-Total-Count`) — it used to be the newest 200 per tenant searched in the browser, so an older playbook was armed but could not be found, toggled or disabled; and **a run names its playbook** from the server, so a run of a playbook beyond the loaded page no longer reads "Unknown Playbook" |
| **Suppression Rules** (`/suppression-rules`) | Manage alert suppression with condition builder; false-positive-based auto-suggest. **Every rule can be reviewed:** its status is computed from its expiry (Active · permanent / Expires in … / Expired / Disabled), the table shows when it expires, who created it, its hit count and when it last fired, and each row can be disabled, re-enabled, or given a new expiry (7/30/90 days or never) without being recreated; a new rule defaults to a 30-day expiry (permanent is an explicit 0). A rule-level snooze (Correlation Rules → Snooze) counts the alerts it swallows on the rule itself |
| **Community Threat Network** | Anonymized threat sharing, community IOC feed, trending threats. **Sync** refreshes "Last synced" and the trending list, not only the feed. The contributions list shows a load error instead of "No contributions yet" when its fetch fails |
| **Dark Web Monitor** | Monitored domains, leaked-credential breach findings, and dark-web mentions via HIBP/Firefox Monitor, gated by a shared circuit breaker, a per-domain scan cooldown and DNS-ownership verification; **Refresh breach data** now triggers the real manual scan and reports its actual outcome — new breach count on success, the endpoint's own guard reason (circuit open / cooldown / domain not verified) on failure — instead of only re-reading the cache and claiming a check had run |
| **Compliance** (`/compliance`) | SOC2, HIPAA, PCI-DSS, NIST CSF, ISO27001 — one-click report generation with live DB evidence and CSV export |
| **Executive & Risk** | Risk score summary, breach impact assessments, board-ready reports. The Breach Calculator's exposure report **exports as CSV** — the button used to say "Export as PDF" while building a CSV under the hood, with no PDF ever generated; **Create Compliance Case** now opens Cases pre-filled with the assessment's actual exposure range, applicable regulations and reputation score instead of landing on a blank queue. **Assign** on a recommendation opens a new case pre-filled with it, not the bare case list. The **ROI dashboard counts every offense in the period** — the period figures, mean times and dollar estimates used to be folded over the 500 most recently updated offenses, so a busy year was measured from a few weeks of it |
| **Zero Trust** | Posture assessment, gap identification, remediation roadmap |
| **Supply Chain** | Software dependency risk scanning, allowlist management. Removing one allowlist entry no longer disables Remove on the others. Scan history shows a load error instead of "No scans recorded yet" when its fetch fails |
| **SOC Gamification** | Analyst performance scoring, achievements, leaderboard — awarded automatically by the work paths themselves. The leaderboard's "This Month" says when it is showing the All Time board because the month has no standings yet (see below), never self-reported. The leaderboard and the team summary show a load error instead of an empty board when their fetch fails. The team summary's **7-day coverage heatmap is measured** — distinct analysts with recorded case, offense or alert activity per weekday and hour (UTC) — and says "no activity recorded" when there is none; it used to paint weekday 08–18 with a fixed fraction of the analyst count and, because of that fill, always report "No analyst coverage between midnight and 6am" |
| **Federated Search** | Cross-instance search across multiple ExSIEM deployments; **All Types** (the default) fans out to logs, alerts, offenses and IOCs together — it used to silently search logs only, with nothing on the page saying the other three were never queried. A node's **Test** reads Connected only on a 2xx; a 401/403 says "refused — check the API token" and a 404 says there is no ExSIEM health endpoint at that URL (both used to show Connected). **"None" means none** — deselecting every instance and searching used to fan the query out to every partner (the page substituted all instances for an empty selection, and the server read an empty list the same way); Search is now disabled with nothing selected and the route refuses an empty selection. **The answer says what happened to each selected instance** — searched (with its count), searched with no results, failed (with why), or skipped (inactive, or no longer exists) — and "no results" is claimed only when every selected instance was actually searched; an inactive instance used to vanish from the answer and a blocked or unreachable one came back as an empty list, so partners down read as "No results found" |
| **Fleet** | Multi-node health monitoring, EPS trends, storage status |
| **System Health** (`/system-health`) | Nine operational probes with a three-way verdict — verified / not verified / not configured — maintenance-alert acknowledgement and muting, on-demand re-run, paste-to-install TLS certificate |
| **Custom Dashboards** (`/custom-dashboards`) | Drag-and-drop widget builder: metric cards, alert trend charts, top-sources bar charts, category donut charts, recent alerts lists, MITRE coverage heatmaps |
| **Scheduled Reports** (`/scheduled-reports`) | Cron-based scheduling (daily/weekly/monthly), email delivery, on-demand run-now. **Run now** and **Delete** are scoped to the schedule they were clicked on. **Run now** reports the outcome and offers the download — the report runs synchronously, and the old toast said "running now" and dropped the link. A **Compliance** schedule renders the framework's control attestation (SOC2, HIPAA, PCI_DSS, NIST_CSF, ISO27001 — the same document the Compliance page shows) as its PDF, and its download link serves that document as PDF, CSV or JSON; every type used to email the executive briefing whatever the schedule was called. A schedule whose framework nothing can render is refused when saved, and a legacy one is withheld at run time with the reason recorded on the row instead of delivering the wrong document. **Run now and the cron path are one deliver step**: both generate, persist, e-mail and record — a run whose e-mail did not go out (no `SENDGRID_API_KEY`, a provider error) is recorded as **failed with the reason**, with its artifact still linked from Last Run (the cron path used to record "ok" whatever the mailer said, and Run now never e-mailed). **Next Run** is computed on save and after every run and shown with the browser's zone beside the UTC presets; each row's Play spins for its own run only |
| **Data Export** (`/data-export`) | Push events to external HTTP endpoints as JSON, CEF or LEEF, to a Splunk HTTP Event Collector, or detection alerts to an OpenTelemetry collector as OTLP/HTTP logs. Deleting one webhook or drain no longer disables Delete on the others, and **Deleting a webhook or a drain asks first**. The **webhook event picker says which events are published today** — only `alert.created` has a live tap, so a webhook subscribed only to the others is marked **receives nothing** in the dialog and in the table instead of failing silently |
| **AI Tasks** (`/ai-task-assignments`) | Assign a model to each AI task type and cap monthly AI token spend. Deleting one assignment no longer disables Delete on the others. **Assignments are tried in priority order:** a priority-1 row whose model is disabled, has no credentials or is restricted for the caller falls through to the priority-2 row, not past every assignment to any enabled model. **A model's Test button tests that row** — a model merely named "claude…" was tested through the platform fallback instead, and its verdict written to the row's health — and the endpoints the console presets write (Anthropic `…/v1/messages`, Google `…/v1beta/models`, Ollama `…/api/chat` or a bare host) now work for inference as well as for Test, where the SDK used to append its own path to them and get a 404 on every call. The offense AI summary is written by the **incident_response** assignment for the calling user, says whether a model or the template wrote it, and caches only a model's answer. The three severity-band tasks (threat_analysis_low / medium / critical) say on the page that no code path requests them — every live caller names threat_analysis_high — instead of reading as live; the stream classifier (`OLLAMA_CLASSIFIER_MODEL`) stays inside the tenant's monthly AI budget and its results say whether a model or the heuristics scored them; an autonomous investigation runs under the requesting user's model restrictions. **A task's assignments are an ordered list:** inference takes the first usable one and self-heal escalates along the rest and no further — it used to escalate across every enabled model, which reached a model whose assignment an operator had disabled to stop traffic to it. Ask AI's availability check and the task Test button now say when a per-user task restriction or an exhausted budget is the reason, instead of pointing at the endpoint or the key |
| **Reports** | On-demand reporting (PDF, CSV, JSON). Every generated report's Download link works — the generate route now persists the URL it answers with, so the list no longer shows dead links |
| **Correlation Rules** | Build/edit detection rules with a condition builder, AI-assisted generation, backtesting against historical events, and full version history with diff/restore. **Backtest and the rule tester run the production evaluator** — the same compiled rule and the same threshold/group/distinct window logic the engine fires on — so every operator (including `not_contains` exclusions and `starts_with`) and every field, column or payload path, gives the verdict the engine would give; the backtest window is chosen per run (1–90 days), a replay that hits the 50,000-event cap says so and reports the span it actually covered, and both can be run on the rule as it is on screen before it is saved. **Editing a rule keeps what the editor does not show:** a Sigma-imported rule keeps its Sigma id, status, author, false-positive notes, tags and provenance (so it stays on the Sigma page and a re-import does not duplicate it), a rule-level suppression stays in force, and a partial edit changes only the fields it names. **The editor only offers what the engine runs:** the Custom Logic tab is gone (its expressions were stored and evaluated by nothing — a save with one is now refused), **Group by** and **Distinct field** pickers express per-entity thresholds and distinct counts, and a condition that could never match (an empty value on `contains`, `regex`, `in`, …, or an operator the engine does not know) is refused at save with the reason instead of stored as an inert rule; a MITRE id that is not `T####` / `T####.###` is refused too, and a well-formed id the shipped library does not know (not even by its parent technique) is saved with a warning that says so. **The list can be ranked and filtered by what the rules have done:** every row carries fired / false positives / precision / last fired joined in by the server (however many rules there are), the list sorts by them or by name/age, filters by severity, enabled state and MITRE technique (a base technique matches its sub-techniques), and the search box matches technique ids; **the round trip to alerts is closed** — every row and the editor link to that rule's alerts (`/siem-alerts?ruleId=`), each alert names the rule that produced it, and opening `/correlation-rules?rule=<id>` from an alert opens that rule's editor and highlights its row. **Deleting a rule keeps its alerts' link to it** — the confirmation says how many alerts (and how many still open) the rule produced, those alerts keep naming it as deleted, and restoring the rule from its version history reattaches them with its fired / precision figures intact (existing installs drop the old foreign key through `migrations/0036_alerts_keep_rule_link.sql`). A **Noisiest rules** card at the top of the page ranks rules by the false positives analysts have attributed to them, and every rule row shows its false-positive count and precision (true positives over all verdicts) so tuning starts from the rule that wastes the most analyst time — a verdict counts wherever it was given: resolving an alert as a false positive, marking an alert's offense `false_positive`, or feedback from the detail page all reach the rule that fired; **Delete** is scoped to the rule it was clicked on — deleting one rule used to disable deleting every other rule until that request finished (the adjacent Backtest button on the same row was already correctly scoped, which is what exposed Delete as a bug rather than a design choice). **The time window is one number in one unit — minutes — wherever it appears:** the editor, the list card, the API's `timeWindow`, `ruleLogic.timeWindow` and the engine's column all carry the window the engine runs. The editor used to read a JSON copy that shipped rules never carried (so 1,300 rules opened with a blank window that saved back as five minutes) and that the integration seeder wrote in seconds (300, saved back as five hours), and the API's missing-window default of 300 was documented as seconds and stored as minutes. **List fields match by member under their short names too:** `email_from`, `email_to`, `event_type`, `event_category`, `host_ip`, `registry_data`, `attachment_name` and `tags` are lists, and a condition written with the short name the picker offers went down the scalar path, where a list became "" — `email_from contains "@evil.test"` never matched and `email_from not_contains "@corp.com"` matched everything; the save guard now refuses a negation or a grouping on them as it does for the dotted names. **A shipped rule can be re-saved:** the save-time regex gate was stricter than the engine's own and refused the multi-anchor shape about 1,700 shipped rules use. The backtest fires at threshold 1 with a distinct field whether or not the event carries it, as the engine does; an alert's threat score is one 0–10 scale across the engine, agent alerts and the API |
| **Detection Rules** (`/detection-rules`) | **An authoring table that no engine evaluates** — the realtime pipeline compiles Correlation Rules, endpoint pre-detection uses agent rules, and nothing runs what this page stores; the page says so in a banner that links to Correlation Rules, its "auto-create offense" switch says it is stored and never acted on, the six seeded samples are disabled and named `[Sample] …`, and the navigation entry says the same. Threshold and logic rules with MITRE mapping and confidence, created and edited in one dialog. Saving an edit closes the dialog — it used to stay open retitled "Create Detection Rule" with the edited fields, so a second Save created a duplicate rule. **Deleting a rule, feed, decoy, access rule, data field, monitored domain, search instance or task assignment asks first**, naming what is about to go — eleven pages fired the delete from the row's trash button with no confirmation and no undo |
| **Sigma Rules** | Import SigmaHQ community rules (YAML); preview before import; full field modifier support (contains, regex, startswith, endswith); bulk multi-document YAML; **Delete** is scoped to the rule it was clicked on. **Imports are disabled by default** — a pasted pack is reviewed and enabled from Correlation Rules unless "Enable imported rules immediately" is ticked — and **the import says what it could not keep:** a `not filter` the flat AND engine cannot express (a filter spanning several conditions, or an operator with no exact negation) is dropped with a per-rule warning that the rule is wider than written, in the preview and in the import result, and a rule that fails to convert is listed with its message rather than counted |
| **SSO Config** (`/sso-config`) | SAML 2.0 with Okta, Azure AD, Ping Identity, any IdP; SP metadata export; LDAP sync trigger. An LDAP sync whose response carries errors (connection or bind failures) is reported as such, not as "Sync completed" |
| **Integrations** (`/integrations`) | Notification connectors — Slack, Teams, PagerDuty, Jira, Discord, Mattermost, and more; **Total/Active** tiles refresh on every create, edit, delete, or connectivity test — the only way a connector reaches "active" in the first place. **Test** and **Delete** are each scoped to the connector they were clicked on — testing one connector used to grey out testing every other one. **Test** says "not verified" when the transport has nothing to probe, instead of "connection verified" for a request that contacted nothing |
| **Users** (`/users`) | Directory, role assignment, per-model/task AI access controls; **Total/Admins/Non-Admins/Active** tiles refresh on every create, edit, or delete — not just the table below them. The **Roles** page's Delete Role and the active-sessions table's Terminate are each scoped to the row they were clicked on — deleting one role, or ending one hijacked session during an incident, used to disable that same action for every other role or session until the request resolved. Saving an edited role or user closes its dialog — both used to stay open in Create mode, so a second Save created a duplicate. The Active Sessions tile refreshes when a session is terminated. The **Users directory searches every user on the server** (`GET /api/users?search=`) and pages through the rest with the count shown — the page used to fetch the first 1000 and filter them in the browser, so a directory above 1000 could not find the 1001st; the **Roles & Access page's User Management tab uses the same server search** |
| **Tenants** (`/tenants`) | MSSP tenant management with per-tenant plan, quota and health. The health banner refreshes on every tenant create and edit |
| **Tenant Overview** (`/tenants/overview`) | The MSSP estate as a graph and a table: parent tenants over their child tenants, each link's switches (all four in effect now: parent access, policy propagation, detection aggregation and parent-visible-to-child), counts, per tenant how many detection rules, suppression rules, saved searches, playbooks and parsers it propagates, inherits and opted out of (agent policies: not a tenant-level object, stated as such), and per child whether it aggregates to its parent and how many open offenses the parent currently sees from it. A superadmin sees and places every tenant; an administrator sees their own tenant and everything below it, never anything above |
| **Billing** (`/billing`) | Plan, usage tiles and charts, invoices and a CSV export. The **period selector drives the usage figures** (Current Period is the last 30 days; Last Month, This Quarter and This Year are calendar windows) — it used to change nothing but the CSV filename — and the storage tile says it measures the log table on disk for all tenants |
| **SLA Config** (`/sla-config`) | Per-severity response and resolution SLAs. The compliance metrics refresh when an SLA is saved, deleted or the list is refreshed — they are computed from the configs and used to lag by up to five minutes |
| **Mobile App** (PWA) | Installable dashboard, offense queue, and on-device push for critical offenses; **Enable Offense Alerts** reports honestly — a subscription the server rejected (or never saved) shows an error instead of the green "enabled" banner an on-call analyst would otherwise trust, and one the server can no longer deliver to (its push signing key changed, or it dropped the endpoint) is shown as stale with a Re-enable action. The installer mints and carries the push key pair (`VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY`) so alerts survive a restart. iPhones get a home-screen icon, a notch-safe layout, an Add-to-Home-Screen hint in Safari, and install steps that say to sign in inside the installed app (iOS keeps its session apart from Safari's). On a phone the app's screens render full-width without the desktop sidebar, the installed app opens on the phone dashboard, and tapping an offense alert opens that offense |
| **Settings** | AI models, notification channels, API keys, retention policies, branding. **Agent Groups**' Delete and **IP Access Rules**' Activate/Deactivate and Delete are each scoped to the row they were clicked on, not every group or rule configured. **Deleting a notification channel asks first** |
| **Branding** (`/branding`) | Per-tenant logo URL, name, primary/accent color pickers, custom CSS — changes apply instantly across the UI; admin-only. Co-branding: the **"Powered by ExSIEM"** mark at the foot of the sidebar always stays, and custom CSS that hides or covers it is removed at runtime with a banner telling admins why. The tenant's styles apply only inside the signed-in console — never on the sign-in page |
| **Log Sources** (`/log-sources`) | Syslog/HEC/OTLP/agent receivers, plus the legacy BindPlane and Fluent Bit forwarders — whose records are gated and stored like every other collector's, and which take a **secret in the `X-API-Key` header**, not a credential in the URL path (`POST /api/tenants/:id/forwarder-secret` mints one). **A tenant with no secret is refused by default**; a collector that cannot be reconfigured yet gets a dated exception of at most 90 days (`POST /api/tenants/:id/forwarder-legacy-window`), and upgrading grants existing tenants 30 days so no deployed collector stops mid-upgrade — see [docs/CONFIGURATION.md](docs/CONFIGURATION.md#legacy-forwarder-ingest). The **Total Sources / Active / Total Events** cards refresh on every create, edit, delete, enable/disable, test, poll, and bulk import — not just the table below them. Pause/resume, test, poll now, rotate token and delete are each scoped to the one source (or custom parser) they were clicked on — testing Source A used to grey out testing every OTHER source until A's call finished. "N custom parsers active" refreshes when a parser is created or deleted. The **source search runs on the server**, over name and description, so a source beyond the 500 the page loads is found |
| **EDR Integrations** (`/edr-integrations`) | Pull-based collectors for CrowdStrike, SentinelOne, MS Defender, AWS Security Hub, Okta, GitHub Audit, Cloudflare — configurable poll interval, cursor-deduplication, live connectivity test. On-prem targets need `EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true`, which permits RFC1918 and never cloud metadata ([docs/CONFIGURATION.md](docs/CONFIGURATION.md)). **Poll now** is scoped to the connector it was clicked on, not every configured connector. **Editing a collector keeps its enabled switch as it was** — the edit used to send enabled:true and silently re-enable a collector that had been switched off |
| **Asset Risk** | Per-asset 0–100 risk score: criticality weight × alert severity score × exposure multiplier; top-risk summary view; auto-refreshed every 15 min |
| **Agents** | Native endpoint agent fleet: register, monitor heartbeat/health, push remote config, generate per-OS installers (deb/rpm/PowerShell/macOS); capability badges for FIM, SCA, inventory, dep-scan. **Query packs** on the Agent Hub run a live query (processes, listening ports, users, kernel modules, packages, services, files) against a group or the whole fleet on an interval and turn what changed between answers into security events, so a port that was not listening an hour ago is a detection, not an inventory row. **Revoke Access** is scoped to the agent it was clicked on — revoking one compromised host during an incident no longer disables revoking every other active agent until that first request finishes. **Revoke Access on a single agent asks first**, as the bulk revoke already did — it cannot be undone |
| **Vulnerabilities** | Agent-inventory CVE findings via OSV.dev correlation across OS packages and application dependencies (npm/PyPI/Maven/Go/RubyGems/Packagist/crates.io/NuGet), plus missing Windows security updates mapped to their CVEs and CVSS scores via MSRC: severity/status/hostname + source-ecosystem filters, CVSS scores, fixed-in versions, OSV + NVD links, per-asset on-demand rescan, active→resolved lifecycle; PDF/CSV/JSON vulnerability report on demand or on a schedule. Clicking a CVE or package on the **Vulnerability Overview**'s "Most widespread CVEs" / "Most exposed packages" tables jumps here filtered to exactly that one, shown as a dismissible chip. The **report carries the CVE/package filter** (`q`) the findings list honours — a CVE-filtered view used to produce a whole-tenant report; the report now applies the same predicate, records it and names it in the narrative |
| **Support** | Installation ID, registration status, support tier. Its **Report an Issue** / **Documentation & Setup Guide** buttons, and the Support Access page's **Documentation & setup guide**, go to the ExSIEM support site, [exsiem.com/support](https://exsiem.com/support) (`BRAND_SUPPORT_URL` in `shared/brand.ts`) — never the source repository, which is private during the beta and answers a 404 to anyone without access. A build with no support site shows no such link rather than a dead one |
| **Storage Settings** (`/storage-settings`) | Storage buckets per role (hot, warm, cold, frozen, export…) on GCS, S3, Azure Blob, MinIO — or a **directory on this server** (Local). A local bucket needs no bucket name, and its directory may be left blank: ExSIEM then creates one of its own in the tenant's storage area, `COLD_STORAGE_PATH/tenants/<tenant>` (`/var/lib/exsiem/cold` on a default install), because an installed service can write only under `/var/lib/exsiem`, `/var/log/exsiem` and its install directory. **A directory you type must be inside that area** — on a shared server one tenant's administrator cannot place exports in another tenant's directory or anywhere else on the host, and a bucket saved earlier that points outside is shown as failed and is not used until it is moved ([docs/CONFIGURATION.md](docs/CONFIGURATION.md#storage-directories)). **Save writes to the directory first**, and a directory the service cannot use is refused with the reason (permission, read-only file system, a file in the path) instead of being saved and failing on the first tiering run; **Test** performs the same write |

---

## Out-of-Box Detection

**Threshold rules run on a streaming engine.** A rule like "5 failed logins from one IP in 5 minutes" is counted from event-time buckets kept in PostgreSQL: a matching event is one in-memory increment, a flush every 200 ms writes every pending key with one statement and reads every touched key's window with one more, and the keys that crossed fire through the usual cooldown and alert path. Work scales with the distinct keys touched per flush, never with events or with rows in `security_logs`, so a burst of thousands of users or source IPs — the shape a credential-stuffing run or a port sweep produces, and the one that used to fill the per-key waiter queue — is one flush with nothing deferred or lost. Counts are shared by every node of a cluster and survive a restart. `THRESHOLD_ENGINE=waiters` restores the previous window-recount path for one release; the settings are in [docs/CONFIGURATION.md](docs/CONFIGURATION.md#streaming-threshold-engine). A rule is live on every node within 10 s of landing in the database — created in the UI, imported from Sigma, seeded at first run or propagated from a parent tenant: each worker polls the rule table's fingerprint (row count and newest change) and reloads only when it moved, instead of waiting out the two-minute full reload.

**1,249 Correlation Rules** covering MITRE ATT&CK tactics including: brute force (threshold + spray), account lockout, sudo/su abuse, admin group changes, SQLi, web shells, CVE exploits, encoded PowerShell, reverse shells, log clearing, AV disabled, credential dumping, shadow file access, PsExec, pass-the-hash, ransomware indicators, shadow copy deletion, NAS snapshot and replication removal, hypervisor mass forced VM termination, rejected hypervisor management logins, any-any firewall rules added, appliance and NAS admin console brute force, pfBlockerNG/Zeek/PAN-OS threat-feed IP matches, PHP framework RCE requests, ransomware admin-share fan-out across servers, browser cookie and session-token theft, Microsoft 365 and database audit logging disabled, Google Workspace OAuth consent phishing, network device administrator creation, data exfiltration, DNS tunneling, port scans, Kerberos attacks, DCOM lateral movement, SMB admin share abuse, LSASS dump, scheduled task persistence, registry run key persistence, new service installation, AMSI/ETW bypass, UAC bypass, Cobalt Strike beacon, C2 beaconing, VPN brute force, phishing, Active Directory enumeration, cloud storage exposure, cloud IAM privilege escalation, container escape, and more.

**42 Cloud Detection Rules** — built-in coverage across three major cloud platforms:
- **25 AWS CloudTrail rules**: root account usage, IAM access key creation, S3 public ACL changes, GuardDuty findings, console login without MFA, and more
- **10 Azure rules**: MFA disabled, storage container made public, OAuth app consent, log-store destruction (Log Analytics workspace, table or collection-rule deletion), and more
- **10 GCP Audit rules**: service account key creation, project-level IAM changes, public Cloud Storage bucket, and more

**60 MITRE Techniques** across all 14 tactics.

**3,888 Log Parsers** covering every major vendor and format — see [Log Parser Coverage](#log-parser-coverage) below.

**52 SOAR Playbooks** seeded out of the box (plus 10 starter templates in the builder), including incident response for ransomware, brute force, data exfiltration, insider threat, cloud compromise, and more.

**1,068 Built-in Data Fields** aligned to Elastic ECS with Splunk CIM cross-mappings, all queryable in ExQL, and **ExNorm**, the normalized data model that lets every spelling of a field find it — see [Data Field Catalog](#data-field-catalog) below.

---

## Data Field Catalog

ExSIEM ships **1,068 built-in data fields** in `server/dataFieldCatalog.ts` — the normalized vocabulary analysts search, correlate, and build detections against. Field names follow **Elastic ECS** wherever ECS defines the concept, carry the **Splunk CIM** equivalent where CIM names one, and every definition has a data type, a description, and sample values where they help.

The catalog spans **23 categories**: timestamp, event/system metadata, network, geolocation, host, user/identity, authentication, process (including code signatures, PE/ELF/Mach-O headers, session lineage), file, Windows registry, DNS, HTTP/URL, TLS and X.509 certificates, email (including SPF/DKIM/DMARC results), cloud, container, Kubernetes/orchestrator, network observer, device/volume, threat intelligence, vulnerability, database activity, and AI/LLM telemetry (OTel GenAI and MCP conventions — the log sources the AI/MCP detection rules watch).

On top of the ECS core, the catalog carries **vendor-native extraction sets** under each product's own field naming, so parsed events line up with what the shippers emit: Zeek/Corelight, Suricata EVE, NetFlow/IPFIX, Palo Alto PAN-OS, Fortinet FortiGate, Cisco ASA, Windows Security event log and Sysmon (`winlog.event_data.*` — logon types, Kerberos encryption types, admin shares, service/task creation, LSASS access), Linux auditd, Okta, AWS CloudTrail, Azure sign-in/activity, GCP audit, Microsoft 365, Google Workspace, GitHub audit, Kubernetes audit, CrowdStrike Falcon, and Microsoft Defender for Endpoint.

### Querying fields

Every dotted catalog field works directly in ExQL — the engine routes it into the normalized payload automatically:

```
logs last 24h | where source.geo.country_name = "Russia" and destination.port = 3389
logs | where winlog.event_data.TicketEncryptionType = "0x17"     # Kerberoasting tell
logs | where tls.client.ja3 = "e7d705a3286e19ea42f587b344ee6865"
logs | where cloud.provider = "aws" and aws.cloudtrail.error_code = "AccessDenied"
```

The catalog is the curated vocabulary, **not a storage ceiling**: every event keeps its complete source attributes in the raw and normalized payloads, and anything — catalogued or not — can be queried directly with `np.<path>` (normalized) or `rp.<path>` (raw).

### ExNorm — one field, every spelling

A field is only normalized if you can find it without knowing how one parser happened to spell it. **ExNorm** (`shared/exnorm.ts`) is ExSIEM's normalized data model — what Splunk's CIM and Elastic's ECS are to those products — and it is one declaration per field: the canonical ECS name, a CIM-style short name, the typed column or normalized path the value lives in, and every other spelling that means the same thing. **15 data models**, **126 fields** and **794 spellings**, matched without regard to case or separators, so `ip_src`, `IpSrc`, `IP-SRC`, `src_ip`, `srcip`, `SourceAddress`, `c_ip`, `client_ip` and `remote_addr` are all `source.ip`:

```
logs ip_src=203.0.113.9 last 1h                          # the base segment knows it
logs last 24h | where SourceAddress = "203.0.113.9"      # so does where …
logs last 24h | where dest_port = 3389 | count by src_ip # … and every pipe
logs last 7d  | where cmdline contains "-enc" | top 10 process_name
```

The same declaration drives the **rule engine** (a condition, `groupBy` or `uniqueField` written as `EventID`, `account_name` or `dest_port` resolves) and **ingest** (the normalizer reads its key lists from the model, so a spelling added there is read from raw records too). Measured before the model existed: of 58 spellings an analyst might type, 12 resolved; the rest were "unknown field". The **Data Fields** page has an *ExNorm Model* tab that lists every model, field and spelling, with a box that takes any spelling and shows exactly what ExQL will run it against, and `GET /api/exnorm` serves the model to tooling.

It holds on every storage tier, not only the hot one: a predicate on a document-backed field (`process.name`, `winlog.event_id`, `event.outcome`) is evaluated against the normalized document on the ClickHouse and cold-Parquet rows a long-range search reaches, with the same array and negation semantics; a historical row written before the document reached those tiers cannot be evaluated, and the query plan says how many were left out and against which fields ([docs/EXQL_REFERENCE.md](docs/EXQL_REFERENCE.md)).

Three things it deliberately does not do. It never guesses: `hash` is not a SHA-256 filter (it might be an MD5), `query` is not a DNS filter (databases use it too), and `s_ip` is refused (IIS's server address against everyone else's source). It never changes a spelling ExQL already gave a meaning — `hostname`, `host`, `port` and `severity` keep theirs. And a dotted name is matched only as a canonical ECS path, never by fold, so `source.address` cannot be captured by `SourceAddress`. The one legacy meaning it does correct: `src_port` now reads the source port; it used to read the destination-port column. The full model, the resolution rules and how to add a spelling are in [docs/EXNORM.md](docs/EXNORM.md).

### What a field's type lets it do

Not every field can do every job, and the difference is enforced rather than left to be discovered. Of the 1,068 fields, **1,013 are scalars**, **46 are lists** and **9 are structured objects**:

| Type | Search | Rule condition | `groupBy` / `uniqueField` |
|---|---|---|---|
| scalar | yes | every operator | yes |
| list (array) | yes, by **membership** | by **member** — `contains`, `equals`, `in`, `regex`, … | **no** |
| object | yes, by **child path** | `exists` only | **no** |

A list matches by member, not by the text of the whole list: `tags = "prod"` matches `["prod","eu"]`, while `tags = "prod,eu"` matches nothing. Negations over a list are deliberately unsupported — vendor-supplied list content must never be able to satisfy a `not_contains` and *suppress* an alert.

Non-scalars are refused as grouping and distinct-count keys because collapsing one into an entity key merges unrelated entities: a distinct count reads 1 instead of N, and a threshold rule lumps unrelated hosts together. The rule API **rejects an unsupported field/operator combination with the reason** rather than storing a rule that lists as enabled and can never fire.

### Managing fields

The **Data Fields** page (admin) is where the catalog lives at runtime:

The catalog installs itself. On boot ExSIEM tops the global field catalog up to whatever the running build ships, additively and under an advisory lock, so a fresh install has all 1,068 fields before anyone logs in and an upgrade picks up newly shipped ones on restart. This used to be manual, and the consequence was not subtle: the catalog grew 82 → 594 → 1,065 → 1,068 while an install that had pressed the button once stayed at the number it was seeded with, and nothing in the product compared the two. If you are upgrading from a build before this, the first restart installs whatever you were missing.

- **Install Missing Standard Fields** — the same top-up on demand, for a single tenant or after a partial run. The button names how many are missing, and the Built-in Fields tile reads *installed / shipped*, so "82" can never again look like a complete catalog.
- **Discover From Logs** — samples your recent events and registers normalized-payload paths the catalog doesn't cover as tenant-local *discovered* fields, with inferred type, sample values, and source provenance. Discovery is governed: it never runs on the ingest hot path, registrations are capped per tenant and ranked by how often the path was seen, with structured paths ahead of residual vendor labels (labels take at most half the cap), a path that is only another spelling of an ExNorm field (`labels.src`, `labels.action`) is reported rather than registered, and every registered field is guaranteed queryable.
- **Custom fields** — define your own with a name, type, category, validation pattern, and ECS/CIM mapping.

Creating, editing, deleting, seeding, or discovering fields refreshes the page's Total/Built-in/AI-detected tiles immediately — not just the table below them.

Five CI gates keep this honest: `tests/exnorm-model.test.ts` (every ExNorm spelling is resolved through the real ExQL engine and rule engine, every ingest key is executed through the real normalizer, and the counts above are recomputed from the model), `tests/data-fields-catalog.test.ts` (the catalog counts above are recomputed from the catalog source), `tests/data-field-catalog-installed.test.ts` (the catalog actually reaches an install — seeded on startup, global scope, topped up rather than rewritten, and installed once when several nodes boot together), `tests/field-discovery.test.ts` (discovery registers only queryable, typed, capped fields), and `tests/rule-fields-resolve.test.ts` (every shipped detection rule's fields resolve against the engine — a rule that names a field nothing serves cannot ship as silent coverage).

---

## Log Parser Coverage

ExSIEM ships with **3,888 log parsers** in `server/logParsers.ts`. Every parser normalizes its input into a unified `NormalizedLog` schema for downstream correlation, AI analysis, and storage.

Parser quality is enforced in CI with a **real-data corpus**: 397 authentic vendor log lines across firewalls, EDR, cloud, IDS/WAF/proxy, web/DB/OS, and email/VPN/network (`tests/fixtures/parser-corpus/`). Every line must route to its vendor parser (never a generic fallback) and extract the expected fields (source IP, action, user, protocol, port) — see `tests/parser-corpus.test.ts`.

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
| `kill_process` | Kill a process on the triggering host through its agent (pid or name; signed, audited, protected targets refused). Containment: refused by a no-containment playbook policy. Admin-only to author, arm or approve, like the manual action it mirrors; the queued action names the approver |
| `agent_query` | Ask the triggering host a live question through its agent (processes, connections, ports, users, a file's hash…) and carry the answer into the run. Admin-only to author, arm or approve, like Fleet Query; the query names the approver, and a cancelled or timed-out run stops waiting for the answer |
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
| `ai_triage` | Ask the assigned AI model for a structured verdict on the trigger (true positive, false positive, or needs a human) with a confidence, and branch on it |
| `ai_investigate` | Run the AI investigator read-only against the trigger and attach its report |
| `ai_agent` | Have the AI harness run an autonomous agent for this run (a goal, a toolset, limits) on the model assigned to the `agent_run` task; it acts only with capabilities the step grants, inside an approval-gated playbook |

Variable interpolation: use `{{triggerData.sourceIp}}`, `{{step_1_output.userId}}` in any config field.

### AI triage inside a playbook

`ai_triage` gathers what a triage analyst would pull for the triggering alert or
offense (the record itself, the last 24 hours of logs around its source IP, user
and host, local threat intelligence, BLADE anomalies and profile, MITRE ATT&CK
matches) and asks the model assigned to the **triage** task on the AI Task
Assignments page for one structured verdict. The step's output, also available
as `{{triage.*}}`, carries `verdict` (`true_positive`, `false_positive`,
`needs_human`), `confidence`, `severity`, `summary`, `reasoning`,
`recommendedActions`, `indicators`, and the `decision` the playbook branches on:
`auto_true_positive`, `auto_false_positive` or `human_review`. A confidence
below the step's threshold (default 0.85, floor 0.5) is always `human_review`;
it is never rounded up. With no model assigned to the task every verdict is
`needs_human`, so playbooks keep running and nothing is auto-decided.

**The AI decides; it never acts.** The step holds no capability to block,
isolate or disable, the verdict changes nothing by itself, and the playbook's
own containment steps keep their approval gate and protected-target list. That
is the only shape in which a model that reads attacker-controlled log text
belongs in a response playbook: the text can steer what the model says, and the
engine, not the model, decides what runs on that. The model is told the
evidence is data, not instructions, and the engine would ignore it if it were
not. Every verdict is written to the security audit trail
(`ai_triage_verdict`, with the model that produced it) and to the offense
timeline when the trigger is an offense.

```json
[
  { "name": "Triage with AI", "actionType": "ai_triage",
    "actionConfig": { "confidenceThreshold": 0.9, "instructions": "Vulnerability scans from 10.9.0.0/16 run nightly and are expected." } },
  { "name": "Confirmed?", "actionType": "condition",
    "actionConfig": { "condition": "triage.decision == auto_true_positive", "trueAction": "continue", "falseAction": "skip_next" } },
  { "name": "Block the source", "actionType": "block_ip",
    "actionConfig": { "ip": "{{triggerData.sourceIp}}", "reason": "{{triage.summary}}" } },
  { "name": "Tell the SOC", "actionType": "send_notification",
    "actionConfig": { "channelName": "soc", "message": "AI triage: {{triage.verdict}} ({{triage.confidence}}) — {{triage.summary}}" } }
]
```

`ai_investigate` runs the full AI investigator for the trigger with read-only
actions and attaches its report to the step output (and `{{investigation.*}}`);
a response action the planner names is recorded under `proposedActions`, not
executed. Both steps are in the AI playbook generator's catalogue, so "triage
this with AI and block only when it is confident" produces exactly the shape
above. Both default to a longer step timeout (3 and 5 minutes) because a model
call does not fit the engine's 30-second default.

### Spawning an AI agent from a playbook

`ai_agent` hands the AI harness a **goal**, a **toolset** and **limits**, and the
harness runs an autonomous agent for this playbook run on the model assigned to
the **agent_run** task: one tool call per turn, the result read back, the next
call decided, until the agent finishes with a structured result or hits a limit.
Every turn goes through the same provider call as every other AI feature, so the
AI Task Assignments page decides which provider and model answers (Anthropic,
OpenAI, a local Ollama, anything the harness speaks), per-user task ACLs apply
when a user spawned the run, the tenant's monthly token budget is checked on
every turn, and every turn is recorded as an inference event. The run adds its
own caps: `maxSteps` (default 8, cap 25), `maxTokens` (default 40,000 estimated,
cap 200,000) and `maxSeconds` (default 180, cap 600), and stops at the first one
it hits, saying which. The protocol is plain JSON, so it needs no
provider-specific tool-calling API and runs on a small local model.

The tools are the AI investigator's actions. `"tools": "read_only"` (the
default) offers every action that cannot change the world; `"all"` adds the
side-effecting ones the step **grants**; a list is an allowlist. A grant
(`block_ip`, `isolate_host`, `agent_live_query`, `create_ticket`, `run_playbook`,
`draft_response_playbook`) is honoured only inside a playbook that **requires
approval**, so a human approved the run that lets an agent act; in any other
playbook the grants are refused, recorded in the output, and the agent runs
read-only. A granted `isolate_host` is a real containment — the host's agent or
an EDR connector, protected targets refused — held on a lease (60 minutes by
default, 24 hours at most) that lifts itself unless a human extends it, and
`agent_live_query` asks the host a question through its agent (processes,
connections, listening ports, a file's hash …) and reads the answer into the
run. Each run is an agent instance in the
[Agent Identity Service](docs/AGENT_IDENTITY_SERVICE.md): an Ed25519 key pair
generated at spawn, every side-effecting call signed, attested and verified
against the policy in force and the principal's recent behaviour, every allow and
refusal recorded with signed provenance, the private key dropped when the run
ends. Tool results reach the model as data under a system prompt that says so;
whatever the model makes of them, the engine decides which tools exist, what was
granted and when the run stops. The AI playbook generator forces approval on a
playbook whose `ai_agent` step grants anything that can reach the estate.

```json
{ "name": "Work the offense", "actionType": "ai_agent",
  "actionConfig": { "goal": "Establish whether {{triggerData.title}} is a real intrusion, what else the source touched, and what to do about it.",
                    "tools": "all", "grant": ["create_ticket"], "maxSteps": 10, "maxSeconds": 240 } }
```

**Local models on GPU servers.** Nothing about an agent needs a cloud API. Add
the GPU box under **Settings → AI Models** as an Ollama, vLLM or any
OpenAI-compatible endpoint with its base URL (`http://gpu-box:11434`), or list it
in `LOCAL_AI_ENDPOINTS` so discovery finds it, then assign that model to
`agent_run` on AI Task Assignments: every agent turn goes there, and if the box
is down the harness's self-healing escalates the turn to the next enabled model
rather than losing the run. Because the protocol is plain JSON, any instruct
model that holds a schema across many turns works; the harness's task policy for
`agent_run` prefers a `gpu_medium` tier and treats `cpu_small` as below the
floor, because a run is many tool-protocol turns over a growing context and a
small CPU model rarely stays in protocol. A model that drifts is nudged once and
the run then fails with the reason, never with a guess.

The step's output (also `{{agent.*}}`) carries `status` (`completed`,
`limit_reached`, `stopped`, `no_model`, `failed`), `stoppedBecause`, the
`result` the agent finished with (`summary`, `verdict`, `findings`,
`recommendedActions`, `data`), every step with its outcome (`ran`, `refused`,
`failed`), the grants and the refused grants with their reasons, the model, the
turns and the estimated tokens. The same runtime answers
`POST /api/ai-agent/runs` for analysts, with grants bounded by the caller's role.

### Connecting an external AI client over MCP

ExSIEM is also a [Model Context Protocol](https://modelcontextprotocol.io) server,
so an AI client you already run — Claude Desktop, an IDE agent, your own
orchestration — can work your estate from where it sits. It connects to
`POST /api/mcp` (Streamable HTTP, protocol `2025-06-18` or `2025-03-26`) with an
ExSIEM **API key** as its bearer token and gets the AI investigator's actions as
tools — `query_logs`, `exql_query`, `get_offense`, `list_alerts`, `enrich_ip`,
`check_threat_intel`, `get_mitre_coverage` and the rest — scoped to the key's
tenant and bounded by its role. Two tools are the harness's own:
`exsiem_agent_run` hands a goal to ExSIEM's agent runtime, which runs it on the
model **this tenant** assigned to `agent_run` (a local GPU box included), within
the tenant's token budget, and returns the verdict, findings, steps and a
`runId`; `exsiem_rate_run` records whether that conclusion was right, which feeds
the feedback loop below. Viewers are refused, and a scoped key needs `use:ai`.

By default no MCP tool changes the estate. `EXSIEM_MCP_SIDE_EFFECTS=on` offers
the side-effecting actions (`block_ip`, `isolate_host`, `create_ticket`,
`run_playbook`) to **admin** keys only, each marked destructive — and a key with
an explicit scope list is offered only the actions its scopes cover, exactly as
the REST routes would allow it: `respond:actions` or `manage:soar` for
containment and running a playbook, `manage:soar` for drafting one,
`write:offenses` for a ticket (`use:ai` alone reaches the endpoint but acts on
nothing). Each call then goes the way an agent's would: the capability resolved against the role, a
run identity minted for that one action, the gateway asked with a signed request,
the decision recorded with signed provenance. `EXSIEM_MCP=off` closes the
endpoint. Every result reaches the client as data, under server instructions that
say so; a browser-borne request whose `Origin` is not this server is refused; and
there is no server-initiated stream, so `GET /api/mcp` answers 405.

```json
{ "mcpServers": { "exsiem": {
    "type": "http", "url": "https://siem.example.com/api/mcp",
    "headers": { "Authorization": "Bearer exsiem_…" } } } }
```

### Telling the AI it was wrong

Every AI decision a playbook makes can be rated where it is read. On **SOAR →
Executions**, a finished run with an `ai_triage`, `ai_investigate` or `ai_agent`
step shows **Review AI steps**: each step's verdict or summary with
**Right / Partly / Wrong** and a note, recorded against that step (`subjectType`
and `subjectId` on `POST /api/ai/harness/feedback`, which still takes an
`inferenceEventId` for a single model call). An agent run spawned over the API or
MCP is rated by its `runId` (`exsiem_rate_run`, or the same route with
`subjectType: "agent_run"`). The ratings join the tenant's analyst feedback: the
AI harness turns them into model-routing recommendations,
`GET /api/ai/harness/feedback/stats` reports agreement per kind of decision
(`bySubjectType`), and `GET /api/ai/harness/feedback/by-subject` returns what was
said about a given run or step.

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
| **SMS (Twilio)** | Account SID + auth token + sending number + recipient number — the form collects all four (it used to take the recipient only, so a channel it created could never deliver) |
| **PagerDuty** | Integration key |
| **OpsGenie** | API key |
| **ServiceNow** | Instance URL + credentials |
| **Jira** | Instance URL + API token |
| **Custom Webhook** | Any HTTPS endpoint |

Configure in **Settings → Notification Channels**. All outbound webhooks enforce SSRF protection — private/loopback addresses are blocked.

**Send Test** now says what actually happened. It used to report a generic
"Failed to send test notification" on every failure — a missing recipient, a
bad webhook URL and a provider outage all looked identical — and the page's
own "Last test" badge could never render at all, because it read a field the
server never wrote. Both are fixed: the specific reason (e.g. "No recipient
configured", an HTTP status, a provider error) reaches the toast and is
remembered on the channel, visible on the page without testing again.

**Each channel card also shows its last real delivery** — the outcome of the
last alert the dispatch path actually sent through it, with the time and the
sender's reason on failure — beside the last test result. A webhook revoked
after a passing test used to keep its green badge while every alert to it was
dropped with nothing but a server log line; the delivery outcome is now stored
on the channel (`last_delivery_at` / `_ok` / `_error`) and shown on the page.
The push test's toast repeats the server's answer ("Push delivered to N
device(s)") rather than a fixed line.

---

## System Health & Maintenance Alerts

Commercial SIEMs alert well on *security* events but poorly on their own *operational* health. ExSIEM ships a maintenance-monitoring engine that probes the platform itself and pushes alerts to operators **remotely** — over the same email + notification channels (Slack, Teams, webhook, …) used for security alerts — so a stalled ingest, a full disk, or a dead database reaches you wherever you are.

Open **PLATFORM → System Health** (admin) to view, acknowledge, mute, and test everything in one place.

### Health probes

The engine runs every ~3 minutes and alerts only on **state transitions** — opened, escalated (warning → critical), and **resolved** (recovery notice) — so channels are never spammed. Nine checks ship today:

| Check | Alerts when |
|---|---|
| **Database connectivity** | PostgreSQL `SELECT 1` fails (critical) |
| **ClickHouse connectivity** | ClickHouse unreachable when enabled (critical) |
| **Disk space** | data partition < 10 % / < 5 GB free (warning), < 5 % / < 1 GB (critical) |
| **Log ingestion** | platform was ingesting and stopped — 0 logs for 10 min (warning). *Unproven* until a real event has been ingested. |
| **AI model health** | ≥ 50 % of AI inferences errored in the last 15 min (warning). *Not configured* with no enabled model; *unproven* with a model that has never been called. |
| **Database connection pool** | ≥ 10 queries waiting on a connection (warning) |
| **Database backups** | most recent backup failed, or no successful backup in 48 h (warning). *Unproven* until a backup exists. |
| **License** | license expired (critical) or expiring within 14 days (warning) |
| **TLS certificate** | cert expired (critical), missing at a set `SSL_CERT_PATH` (critical), or expiring within 14 days (warning). *Not configured* when `SSL_CERT_PATH` is unset — this platform then terminates no TLS and cannot vouch for an upstream terminator. |

Each check can be **muted** from the System Health page (its open alert is resolved). Alerts go to operators (superadmin/admin users) — their tenants' notification channels and their emails — never to customer tenants. Every probe fails *open*: a probe or notification error never blocks the platform.

### Verified, unproven, not configured — three different answers

Alerting and health are different questions, and the page answers both separately. A check that opens no alert is **not** therefore green:

| Status | Means |
|---|---|
| **Verified** | The probe *measured* the capability working. The only green tile. |
| **Not verified** | Expected here, never demonstrated — no log has ever been ingested, no backup has ever been taken, no inference has ever run. Opens no alert (a first-day install is not broken) and is never reported as healthy. |
| **Not configured** | An optional component intentionally absent — no ClickHouse cold tier, TLS terminated upstream. Opens no alert. |
| **Warning / Critical** | Measured, and degraded or broken. |
| **Check failed** | The probe itself failed, so health could not be determined. Alerts, because not knowing is a condition an operator must be told about. |

The overall banner reads **All checks verified** only when every enabled check is verified; otherwise it says how many are not, and states plainly that service health is not a go-live gate. On a clean install with no TLS certificate, no AI model, no ClickHouse and no events yet, it reports *"Operating — 2 of 9 checks not verified"* rather than "All systems healthy".

### The dashboard says when it could not measure

The executive risk summary and the board briefing compute a grade from alert
counts, log volume and detection coverage. If any of those cannot be read, both
return **503 with no grade, score, breach probability or cost estimate** and name
the input that failed — they used to answer 200 with a risk score of 0 and an
A grade, which reads as "nothing is wrong" when the truth is "we cannot see".

A **scheduled** executive report that is withheld for the same reason now says so
on the schedule itself. The run is claimed by stamping `last_run_at` *before*
generation — that claim is what stops two replicas firing the same schedule — so
withholding the artifact used to leave the row reading "last run: a moment ago"
with nothing delivered, and a schedule producing nothing for a month looked
identical to one working perfectly. It now carries `last_status` / `last_error`
alongside `last_run_at`.

The **on-demand Board Report modal** — the same 503 rendered as a click, not a
schedule — used to miss its own fix: it read only `data`/`isLoading` from the
report query, so a failed generation settled `isLoading` to false and fell
through to the success view, an empty box beside a Copy button that silently
does nothing on no report text. It now reads `isError`/`error` too and shows
the failure plainly, with the query's own message and a Retry.

### Easy TLS certificate replacement

Replacing the server certificate is normally an SSH-and-edit-nginx ordeal. On the System Health **TLS Certificate** card you:

1. See the current cert — subject, SANs, issuer, expiry, days-left.
2. Paste the new PEM certificate (full chain) and private key.
3. **Validate** — instant feedback: confirms the private key matches the cert and surfaces subject/SANs/expiry; warns on expired / self-signed / soon-to-expire.
4. **Install** — writes the validated pair to the nginx cert paths (`/etc/exsiem/tls/server.{crt,key}`, overridable via `SSL_CERT_PATH` / `SSL_KEY_PATH`), backs up the old files, and reloads nginx.

Because the service runs as a non-root user, install either applies directly (when permitted) or returns **one copy-paste command** to finish as root. Run the installer with **`--enable-cert-ui`** to drop a tightly-scoped sudoers helper (one fixed, root-owned command — no wildcards) so the **Install** button becomes a true one-click action.

### Support bundle — `./logs_collect`

Hit a problem? One command collects everything needed to diagnose it — platform
inventory, the PostgreSQL state, ~46 read-only diagnostics and every log on the
box — into a single redacted archive that is safe to send onward.

```bash
./logs_collect --note="alerts stopped after the upgrade"
→ /home/ubuntu/Downloads/exsiem-support-104af3d4-2026-08-08T00-14-52Z.tar.gz  (1.5MB)
```

It lands in your **Downloads** directory, because the next thing that happens to
a support bundle is that someone picks it up and sends it. Run it under `sudo`
on the Ubuntu server and it still goes to *your* Downloads rather than root's,
chowned back to you, so it is ready to `scp` off the box. `EXSIEM_SUPPORT_DIR`
sets a different default and `--out=` overrides one run; a host with no usable
home falls back to the log directory and says so.

Full options, what is inside the bundle, and what redaction does and does not
cover: **[docs/DIAGNOSTICS.md](docs/DIAGNOSTICS.md)**.

---

## API Reference

ExSIEM exposes a comprehensive REST API covering every function available in the UI. All responses are JSON. The API is rate-limited and fully audited.

> **Bundled documentation.** The full guide set and a complete, auto-generated
> OpenAPI spec ship with the product and are served (authenticated) at **`/docs`**
> (e.g. `/docs/openapi-spec.yaml`, `/docs/API_DOCUMENTATION.md`). The in-app
> **API Documentation** page links straight to them. The spec is generated from
> the **live route table** — the real Express stack, walked with its mounted
> routers descended and every registrar boot calls replayed, so it describes
> what the server registers rather than what a scan of the source guesses. It
> says at the top which source produced it, and names the two things a stack
> walk cannot see (the `/api/detection-coverage/*` router, which is reached
> through a closure on purpose, and the OIDC login routes, which exist only when
> OIDC SSO is configured). `tests/api-reference-matches-routes.test.ts` fails
> the build if a registered endpoint goes undocumented or a documented endpoint
> does not exist — both of which had happened, in the same published file.
> ```bash
> npx tsx scripts/generate-openapi.ts                                       # → docs/
> curl -s -b cookies.txt http://localhost:5000/api/meta/routes > inv.json   # or from a running server
> npx tsx scripts/generate-openapi.ts inv.json
> ```
> `GET /api/meta/routes` (admin) returns the live route inventory, so the docs
> can never drift from what the server actually serves. `/docs` requires a
> session because a full API map is reconnaissance value on a security product.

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
curl -H "X-API-Key: exsiem_xxxxxxxxxxxxxxxx" https://exsiem.example.com/api/offenses
```

---

### API Keys — enterprise key management

Manage programmatic access from **Settings → API Keys** (`/api-keys`). Every key
is a 256-bit secret shown **once** at creation; only a SHA-256 hash + a display
prefix are stored. A key authenticates **as its owner**, so it can never exceed
the owner's role — scopes only restrict it further (least privilege).

| Control | What it does |
|---|---|
| **Scopes** | 38 fine-grained permissions across 10 groups (Logs, Alerts & Cases, Threat Intel, Detection & Response, Analytics, Assets, AI, Compliance, Administration, Full). An empty scope set = inherit the owner's full access; `admin` = everything. Enforced on the data plane (e.g. a `read:logs`-only key gets `403 insufficient_scope` on `/api/siem/alerts`). Every `GET` route is either classified under a scope or on a short, reasoned list of endpoints that answer any authenticated key — CI fails on a route that is neither, so the floor cannot quietly grow holes. |
| **IP allowlist** | Per-key list of IPs/CIDRs (IPv4 + IPv6). A key used from outside its allowlist is rejected `403` even with a valid secret — defends against a leaked key replayed elsewhere. |
| **Expiry** | Optional expiry, enforced at auth; the UI warns when a key is within 7 days of expiring. |
| **Rotation** | Issue a new secret while preserving scopes/policy, with an optional grace window (0–168h) so callers roll over with zero downtime; rotation lineage is recorded. |
| **Usage telemetry** | Per-key request count, last-used time, source IP, and user-agent. |
| **Audit** | Create / update / rotate / revoke and IP-rejection are written to the security audit log with full actor context. |
| **Ownership** | Any user manages their own keys; admins see and manage every key in the tenant. |

The permission catalog is served at `GET /api/api-keys/scopes` (id, label,
description, group), so tooling and the UI always show the current, complete set.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/api-keys/scopes` | The full permission catalog with descriptions |
| `GET` | `/api/api-keys` | List your keys (admins: all tenant keys), secrets masked |
| `POST` | `/api/api-keys` | Create a key `{"name","scopes":[…],"allowedIps":[…],"expiresAt","rateLimitPerMin","description"}` — returns the secret **once** |
| `GET` | `/api/api-keys/:id` | Get one key (owner or admin) |
| `PATCH` | `/api/api-keys/:id` | Update name/description/scopes/allowedIps/expiry/rate-limit/enabled |
| `POST` | `/api/api-keys/:id/rotate` | Rotate the secret `{"graceHours":0–168}` |
| `DELETE` | `/api/api-keys/:id` | Revoke immediately |

Send the key as `X-API-Key: <key>` or `Authorization: Bearer exsiem_…`. Never put
it in a URL. Store it in a secrets manager and rotate regularly.

> **Scoped keys got stricter in 2.1105.0 — check your integrations.** A GET route
> absent from the read floor used to be simply *allowed*, and 246 of 533 were
> absent: a key scoped to one thing could read ingest connector and SSO
> configuration, detection and suppression rules, data-export destinations,
> federated peer endpoints, dark-web credential intelligence, security-posture
> reports, and the server's own route map. Those namespaces now require the scope
> that covers them, so an integration reading outside its grant will start
> getting `403 insufficient_scope`. Grant the missing scope, or use an unscoped
> key — an unscoped key inherits its owner's role exactly as before, and `admin`
> is unaffected. `read:rules` and `read:search` were advertised in the key UI and
> governed nothing; both now work. `/api/soc/…` and `/api/v1/…` are alias mounts
> of the same router as `/api/…`, so scopes now apply identically at all three
> spellings on both floors — an ingest-only `write:logs` key could previously
> acknowledge alerts at `/api/v1/alerts/:id/acknowledge`. The full model, and the
> enumerated list of endpoints that stay open to any authenticated key, are in
> [docs/API.md](docs/API.md#scopes).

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
| `POST` | `/api/auth/register` | Public | Create the first admin account — local network (or `EXSIEM_ALLOW_REMOTE_REGISTRATION=true`) and the console-printed bootstrap token are both required |
| `POST` | `/api/auth/login` | Public | Login with `{"email","password"}` |
| `POST` | `/api/auth/mfa-login-verify` | Public | Complete MFA/TOTP second-factor `{"tempToken","totp"}` |
| `GET` | `/api/auth/user` | Session | Get current user profile |
| `GET` | `/api/auth/me` | Session | Alias for `/api/auth/user` |
| `GET` | `/api/user` | Session | Legacy/compat alias for `/api/auth/user` |
| `POST` | `/api/auth/accept-eula` | Session | Record EULA acceptance `{"version"}` |
| `POST` | `/api/auth/eula/accept` | Session | Compat alias for `/api/auth/accept-eula` |
| `POST` | `/api/auth/change-password` | Session | Change own password `{"currentPassword","newPassword"}` |
| `POST` | `/api/auth/logout` | Session | Invalidate session |

> **Endpoint aliases.** `/api/user` and `/api/auth/eula/accept` are compatibility
> aliases (verb-last / legacy forms) that share the same handlers as
> `/api/auth/user` and `/api/auth/accept-eula` — added so older clients and docs
> don't hit a 404.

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

**The top bar's three offense indicators each open the queue they count.** The top-bar risk light is the **most severe active offense** — one critical in the queue reads HIGH RISK however many lows sit beside it, a high reads ELEVATED, and the light is a link into the queue narrowed to that severity (it used to average severity weights, so one critical among twenty lows read NOMINAL and each new low offense *lowered* the light). The bell counts **active offenses** and opens the active offense queue (it used to say "SIEM alerts" and open the unfiltered alert list). The sidebar's red badge counts **critical active offenses**, polls every minute, and opens the queue filtered to critical (it used to fold high in, never refresh, and open the unfiltered queue).

**Sidebar navigation** is automatically filtered by role — analysts see only the pages their role can open; the `ENGINEERING · PLATFORM` section (users, tenants, billing, audit) disappears entirely for analysts and content developers because every item in it is admin-gated. **Quick actions** on the home page, the dashboard and the phone dashboard follow the same rule — a shortcut is shown only to a role its page admits, so none ends on "Access Restricted" — and Create Offense, Acknowledge Alert and Generate Report open the create dialog, the alerts still awaiting acknowledgement and the board report rather than just the page. Sections are organised by persona, in priority order: the `ANALYST` sections first (triage, hunt & search, intel & exposure — the queue is the first thing on screen, not a dashboard gallery), then `DASHBOARD HUB` (the hub plus every built-in dashboard), then `VULNERABILITIES` (the estate-wide overview first, then the findings table), then `AGENT HUB` (the live per-agent hub and every page about ExSIEM's own agents: enrolment, groups, identity, live query, health and the rules agents evaluate), then `CONTENT DEVELOPMENT` (rule and playbook authoring), then the `ENGINEERING` sections (data, platform), with `GENERAL` utilities last. Each section's pages are listed once, here: the Dashboard Hub, the Agent Hub and the Vulnerability Overview do not repeat them as a tab strip or a gallery of the same buttons. Every sidebar section header is a collapse/expand toggle, remembered per browser. On a first visit the menu opens **already folded to the role's own work** — an analyst sees triage and hunt & search open and everything else as a one-click header, a content developer also sees content development open, an admin sees the whole menu — so the first shift starts on the queue rather than on a 48-item taxonomy; any fold you change is remembered from then on.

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
| `GET` | `/api/tenant-hierarchy` | The caller's tenant estate (superadmin: every tenant; admin: home tenant and below) |
| `GET` | `/api/tenant-hierarchy/switchable` | Home tenant + every tenant below it, for the switcher |
| `PUT` / `DELETE` | `/api/tenant-hierarchy/:id/parent` | Place a tenant under a parent / make it top-level (superadmin) |
| `PATCH` | `/api/tenant-hierarchy/:id/link` | Change a link's switches (superadmin, or an admin who manages that tenant) |
| `POST` / `DELETE` | `/api/siem/correlation-rules/:id/opt-out` | A child tenant switches an inherited rule off for itself / back on (only where the parent allows it per rule) |
| `GET` | `/api/siem/correlation-rules/:id/opt-outs` | The rule's owner: which child tenants opted out of it, by name |

> **New tenants are usable immediately.** Creating a tenant seeds its built-in
> Administrator / Analyst / Viewer roles (idempotent) plus default detection
> rules, so `/api/roles` and RBAC work for the new tenant without a manual seed
> step.

#### Parent tenant scope

A user whose home tenant is a **parent** in the tenant hierarchy may send `X-Selected-Tenant: <id>` for any tenant below it, with no grant row: their own role there when every link on the way down is `manage`, at most `analyst` when any is `triage`. A parent, a sibling or an unrelated tenant stays `403`, `?tenantId` stays rejected, and API keys never switch. Full rules: [docs/API.md → Tenant hierarchy](docs/API.md#tenant-hierarchy-parent-and-child-tenants).

The same user may instead send `X-Tenant-Scope: aggregated` from their home tenant (no `X-Selected-Tenant`) to READ their own rows plus those of every tenant below whose links have *detection aggregation* on at every hop: `GET /api/offenses` and `/counts`, `/api/siem/alerts` and `/stats/summary`, `/api/cases` and `/stats/summary`, `/api/dashboard/metrics`, `/api/dashboard-stats`, `/api/system-status`, `/api/soc-command-center/overview`, and `POST /api/logs/ai-search` (which becomes a sweep over the set). Every row carries `tenantId` and `tenantName`; `?scopeTenant=<id>` narrows a list to one tenant of the set. A by-id route for a row in the set binds the request to that row's tenant with the access its links give. The header is `403` with a stable `error` code — never silently narrowed — when switched into a child, for an API key, or for a tenant with nothing aggregating to it. `GET /api/tenant-hierarchy/aggregation-scope` says what the set is. Details: [docs/API.md → Detection aggregation](docs/API.md#detection-aggregation-the-aggregated-tenant-view).

#### Superadmin tenant scope

Superadmins operate across tenants. For consistency, both the **log-source
listing** (`GET /api/siem/log-sources`), **single-source read**
(`GET /api/siem/log-sources/:id`), and **log search** (`GET /api/siem/logs`)
span **all tenants** by default for a superadmin; an explicit `?tenantId=<id>`
narrows any of them to one tenant. Regular users are always locked to their own
tenant regardless of query parameters.

---

### Log Ingestion

#### Ingest API (`/api/siem/logs/...`, `/api/logs/...`)

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/siem/logs/ingest` | Ingest a single structured log event |
| `POST` | `/api/siem/logs/ingest/batch` | Ingest batch `{"logs":[...]}` (up to 10 MB) |
| `POST` | `/api/fluentbit/logs/:agentId` | Receive Fluent Bit records (json / json_lines / json_stream, max 10,000 per request); `503` + `Retry-After` if any record was not retained, so the shipper retries |
| `POST` | `/api/bindplane/logs/:agentId` | Receive BindPlane log file upload |
| `POST` | `/api/agents/logs` | Generic agent log push; `503` + `Retry-After` if any event was not retained, so the agent keeps and re-sends the batch (re-sends never duplicate stored rows — see [docs/API.md](docs/API.md#http-bulk-ingestion-fluent-bit-filebeat-vector-custom-scripts)) |
| `GET` | `/api/siem/logs` | List logs (params: `level`, `source`, `startDate`, `endDate`, `limit`, `offset`) |
| `GET` | `/api/security-logs` | Search security logs with filtering |
| `GET` | `/api/logs/management` | Log source management overview |
| `GET` | `/api/logs/analytics` | Volume, category, and source analytics |
| `GET` | `/api/logs/statistics` | Ingestion rate and health statistics of the server's own log files (superadmin — one directory for every tenant) |
| `GET` | `/api/logs/health` | Log pipeline health status (superadmin) |
| `GET` | `/api/logs/disk-usage` | Current log disk usage of the host (superadmin) |
| `GET` | `/api/logs/export` | Export logs as CSV or JSON (params: `format`, `startDate`, `endDate`) |
| `POST` | `/api/logs/archive` | Archive logs older than cutoff to cold storage (superadmin) |
| `POST` | `/api/logs/cleanup` | Delete the server's own log files past retention (superadmin — they hold every tenant's audit and security events; `/api/logs/emergency-cleanup` likewise) |
| `POST` | `/api/logs/verify-integrity` | Verify log integrity hashes (superadmin) |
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

Each entry is the same structured record `/api/siem/logs/ingest` takes, and it is read the
same way, through ExNorm: nested ECS objects (`source.ip`, `source.port`, `user.name`,
`host.name`) and every declared spelling (`src_ip`, `dst_port`, `username`) land in the typed
columns and in the normalized document, the record's own value wins over what the text parser
finds in `message`, and `raw`, when an entry carries one, is the line the parser reads.
The same holds on every receiver — Beats, HEC, OTLP, the agent, the OCSF importer and the
cloud pollers: a record's own fields win their columns, the parser fills what the record left
empty, and a shipper's or poster's own address is only a fallback behind both.

> **Paused / disabled sources.** Ingestion against a disabled log source is
> rejected with **HTTP 503** (`Log source is disabled`). This is expected,
> in-band control flow — it's recorded at `warn` level (service `http`), **not**
> as an application error with a stack trace, so pausing a source doesn't look
> like a crash in the logs. Genuine 5xx faults are still logged at `error`.

#### ExQL — ExSIEM Query Language v3.3 (`/api/exql/...`)

ExQL is ExSIEM's security query language designed to be **easier than SQL, KQL, SPL, or AQL**. You type what you're looking for in plain English — no schema knowledge, no table names, no `SELECT/FROM/WHERE` boilerplate. Queries are pipe-based and compile to parameterized SQL with full tenant isolation.

**Basic structure:**
```
<source> [shortcuts] [time] | pipe1 | pipe2 | ...
```

**Examples:**
```
ssh last 24h | count by user | head 10
lateral user:admin last 7d | count by sourceIp
bruteforce crit: | where sourceIp != "10.0.0.1" | timeline
aws cve:CVE-2021-44228 since:2024-01-01 | count by sourceIp
```

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/exql/execute` | Execute an ExQL query |
| `GET`  | `/api/exql/syntax`  | Full syntax reference, all examples, pipe docs |
| `POST` | `/api/logs/exql`    | Run ExQL in log context (alias) |

For the full write-up — every source, pipe, operator, stats function, field alias,
and gotcha, with worked examples by use case — see
**[docs/EXQL_REFERENCE.md](docs/EXQL_REFERENCE.md)**. `GET /api/exql/syntax` stays
the authoritative, live grammar; the reference doc defers to it if the two ever
disagree.

---

##### Log Virtual Sources

Type any of these as the **first word** to filter logs by category — no table name needed:

**Protocols & Services**

| Keyword | What it matches |
|---|---|
| `auth` | Login attempts, MFA, PAM, SSO, LDAP auth |
| `ssh` | SSH / SFTP connections and tunneling |
| `rdp` | Remote Desktop Protocol sessions |
| `smb` | SMB / CIFS file share events |
| `ftp` | FTP transfer events |
| `telnet` | Telnet connections (insecure protocol) |
| `dns` | DNS queries, responses, NXDOMAIN |
| `dhcp` | DHCP lease grants and requests |
| `ntp` | NTP synchronization events |
| `ldap` | LDAP / Active Directory queries |
| `kerberos` | Kerberos ticket events (golden/silver ticket) |
| `saml` | SAML / SSO federation events |
| `oauth` | OAuth / OIDC token events |

**Network & Infrastructure**

| Keyword | What it matches |
|---|---|
| `firewall` | Firewall allow/block/drop events |
| `web` or `proxy` | HTTP proxy, Nginx, Apache, Squid |
| `waf` | Web Application Firewall events |
| `vpn` | VPN connection events (OpenVPN, WireGuard, AnyConnect) |
| `netflow` or `flow` | NetFlow / IPFIX / sFlow network flow data |
| `cdn` | CDN events (Cloudflare, Akamai, Fastly) |
| `api` | API gateway events (Kong, Apigee, AWS API GW) |
| `tor` | Tor exit node / onion routing traffic |

**Endpoint & OS**

| Keyword | What it matches |
|---|---|
| `endpoint` or `edr` | EDR events (CrowdStrike, Defender, Carbon Black) |
| `winlog` or `windows` | Windows Event Log (Security, System, Application) |
| `sysmon` | Sysmon process/network/file events |
| `linux` or `syslog` | Linux syslog, auditd, journald, systemd |
| `powershell` | PowerShell execution and script block logs |
| `registry` | Windows Registry modification events |
| `wmi` | WMI execution logs |
| `scheduled_tasks` or `cron` | Task Scheduler / cron job events |
| `osquery` | OSQuery endpoint telemetry |

**Cloud Platforms**

| Keyword | What it matches |
|---|---|
| `cloud` | Any cloud provider event |
| `aws` or `cloudtrail` | AWS CloudTrail, S3, EC2, IAM events |
| `azure` or `azuread` | Azure Activity Log, Entra ID, Defender |
| `gcp` | Google Cloud Platform audit logs |
| `o365` or `office365` | Microsoft 365, Exchange, SharePoint, Teams |
| `gsuite` or `workspace` | Google Workspace, Gmail, Drive |
| `storage` | Cloud storage — S3, Azure Blob, GCS buckets |
| `serverless` | Lambda, Cloud Functions, Azure Functions |
| `secrets` | Secrets managers — Vault, AWS SM, HSM |

**Security Operations**

| Keyword | What it matches |
|---|---|
| `malware` | AV/EDR detections, infection events |
| `intrusion` or `ids` or `ips` | IDS/IPS alerts (Snort, Suricata, Zeek) |
| `phishing` | Phishing/spear-phishing events |
| `dlp` | Data Loss Prevention policy events |
| `vuln` or `vulnerability` | Vulnerability scanner results (Nessus, Qualys, Tenable) |
| `anomalies` or `ueba` | UEBA behavioral anomaly events |
| `honeypot` or `canary` | Honeypot / deception system alerts |
| `pentest` | Penetration testing / red team activity |
| `insider` | Insider threat behavioral indicators |

**Threat Categories** *(match directly by attack type)*

| Keyword | What it matches |
|---|---|
| `threats` | High-severity / high-threat-score events |
| `blocked` or `denied` | Any blocked/denied/dropped events across all sources |
| `failed` or `failures` | Failed actions, error-level events |
| `bruteforce` or `spray` | Brute force and password spray events |
| `lateral` | Lateral movement — pass-the-hash, pivoting |
| `exfil` or `exfiltration` | Data exfiltration and egress anomalies |
| `c2` or `beacon` | Command & control / beaconing traffic |
| `ransomware` | Ransomware indicators — encryption, ransom notes |
| `exploit` | Exploitation attempts — overflow, shellcode |
| `zeroday` or `0day` | Zero-day / unpatched vulnerability exploitation |
| `scanning` or `recon` | Port scanning and reconnaissance (nmap, masscan) |
| `spam` | Spam and bulk mail events |
| `cryptominer` or `miner` | Cryptocurrency miner / cryptojacking |
| `backdoor` or `rat` | Backdoor, RAT, and remote access trojan events |

**Identity & Access**

| Keyword | What it matches |
|---|---|
| `iam` | Identity and access management events |
| `privileged` or `sudo` | Privileged access — sudo, runas, UAC elevation |
| `admin` | Administrator and root account activity |
| `audit` | Audit log events — compliance, change tracking |

**Other Sources**

| Keyword | What it matches |
|---|---|
| `database` or `db` | Database events (MySQL, Postgres, Oracle, MSSQL) |
| `email` | Email server events (SMTP, Exchange, Postfix) |
| `container` or `k8s` | Container / Kubernetes events |
| `application` or `app_logs` | Application server events |
| `compliance` | Compliance events — PCI, HIPAA, GDPR, SOX |
| `mobile` or `mdm` | MDM / mobile device events |
| `ot` or `scada` | OT / ICS / SCADA industrial control systems |
| `devops` | DevOps / CI-CD events (GitHub, Jenkins, GitLab) |
| `chat` | Collaboration events (Slack, Teams, Discord) |
| `backup` | Backup and restore events (Veeam, Commvault) |
| `supply_chain` or `vendor` | Supply chain / third-party vendor events |
| `helpdesk` | Helpdesk / ticketing (ServiceNow, Jira, Zendesk) |

**Structured Data Sources** *(separate tables)*

| Keyword | Table | Notes |
|---|---|---|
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
| `tenants` | `tenants` | Tenant records — analysts see own tenant, superadmins can search all |

---

##### Field Shortcuts

Add these **anywhere** in your query — no colon-free syntax needed:

**IP & Network**
```
ip:1.2.3.4            match sourceIp OR destinationIp (either direction)
src:1.2.3.4           source IP only
dst:1.2.3.4           destination IP only
net:10.0.0.0/24       CIDR range on source or destination
```

**Identity**
```
user:john             filter by user/username (partial match)
host:server01         filter by hostname or source name
agent:agent-name      filter by collecting agent
sensor:sensor-name    filter by sensor or log source
org:finance           filter by department/org unit
```

**Content**
```
domain:evil.com       domain name in source or message
email:user@corp.com   email address in user or message
process:cmd.exe       process name in message
file:malware.exe      filename in message
cmd:whoami            command line string in message
url:/admin            URL or path in message
hash:abc123...        MD5 / SHA256 file hash in message
```

**Threat Intel**
```
cve:CVE-2021-44228    CVE identifier in message
ttp:T1059             MITRE ATT&CK technique ID
technique:T1059       MITRE technique (alias for ttp:)
tactic:TA0003         MITRE tactic ID
mitre:T1059           any MITRE ID — tactic or technique
actor:APT28           threat actor name in message
sig:sigma-rule-id     Sigma rule ID
family:mirai          malware family name
verdict:malicious     verdict/classification field
```

**Network Details**
```
port:443              destination port
proto:tcp             protocol filter
asn:AS15169           ASN number in message
country:CN            country in message
```

**Severity & Status** *(standalone — no value needed)*
```
crit:     severity = critical
high:     severity = high
med:      severity = medium
low:      severity = low
warn:     level = warning
error:    level = error
info:     level = informational
```

**Action Filters** *(standalone)*
```
blocked:   action = block/deny/drop
allowed:   action = allow/permit
denied:    action = deny
failed:    action = fail
success:   action = success
```

**HTTP**
```
status:404            HTTP response status code
method:POST           HTTP request method
```

**Risk & Score**
```
score:>80             threatScore filter (supports > < >= <= =)
os:windows            operating system in message
app:nginx             application name in source field
tag:suspicious        category or message tag
```

**Date Shortcuts**
```
since:2024-01-01      events on or after this date
before:2024-12-31     events before this date
tenant:Acme Corp      switch to tenants source, filter by tenant name (analysts: own tenant only)
```

**Time Ranges**
```
last 1h / last 24h / last 7d / last 30d
last week / last month / last quarter / last year
today / yesterday
this week / this month / this year
```

---

##### Pipes

Pipes transform results after the initial query. Chain as many as you need with `|`.

**Filtering**

| Pipe | Syntax | Description |
|---|---|---|
| `where` | `where field op value` | Filter rows — ops: `=` `!=` `>` `<` `>=` `<=` `contains` `not_contains` `starts_with` `ends_with` `regex` `not_regex` `in` `in_referenceset` `not_in_referenceset` `between X and Y` `is_null` `is_not_null` |
| `search` | `search "keyword"` | Full-text search on message field |
| `dedup` | `dedup field` | Remove duplicate rows by field value |

**Aggregation**

| Pipe | Syntax | Description |
|---|---|---|
| `count` | `count by field` | Count rows grouped by field |
| `top` | `top N field` | Most frequent N values |
| `rare` | `rare N field` | Rarest N values (opposite of top) |
| `stats` | `stats fn(field) by group` | Single aggregate per group |
| `multistats` | `multistats count, avg(score) by source, category` | Multiple aggregates, multiple group keys |
| `eventstats` | `eventstats avg(field) as name by group` | Compute aggregate and append to every row |
| `streamstats` | `streamstats count(field) as name by group` | Running statistic appended to each row |
| `timechart` | `timechart span=1h count [by field]` | Time-bucketed histogram |

**Stat functions for `stats` / `multistats`:** `count` `avg` `sum` `min` `max` `distinct` `dc` `stddev` `variance` `range` `median` `p50` `p90` `p95` `p99` `values` `list` `first` `last` `mode` `sumsq`

**Sorting & Limiting**

| Pipe | Syntax | Description |
|---|---|---|
| `sort` | `sort field [asc\|desc]` | Sort by one field |
| `multisort` | `multisort field1 desc, field2 asc` | Sort by multiple fields |
| `head` / `limit` | `head N` | First N rows |
| `tail` | `tail N` | Last N rows |
| `sample` | `sample N` | Random N rows |
| `timeline` | `timeline` | Sort by timestamp descending |

**Field Operations**

| Pipe | Syntax | Description |
|---|---|---|
| `eval` | `eval name=expression` | Compute field — supports `if()` `case()` `cidrmatch()` math, string ops |
| `rename` | `rename old as new` | Rename a column |
| `table` | `table f1,f2,f3` | Keep only specified fields |
| `fields` | `fields f1,f2` or `fields - f1 f2` | Include or exclude fields |
| `fillnull` | `fillnull value=X` | Replace nulls with X |
| `replace` | `replace field pattern="re" with="val"` | Regex replacement in a field |
| `coalesce` | `coalesce f1 f2 f3 as result` | First non-null value across fields |
| `concatv` | `concatv f1 f2 as result sep=" "` | Concatenate field values |
| `split` | `split field delim="," as parts` | Split string into array |
| `len` | `len field as name` | String length of a field |
| `bin` / `bucket` | `bin field span=10 as range` | Bucket numeric field into equal-width bins |

**Extraction & Transform**

| Pipe | Syntax | Description |
|---|---|---|
| `extract` | `extract "regex" from field as name` | Regex capture group → new field |
| `rex` | `rex "(?P<name>pattern)" from field` | Named capture groups (Splunk-style) |
| `urldecode` | `urldecode field as name` | URL-decode a field |
| `base64decode` | `base64decode field as name` | Base64-decode a field |

**Analytics**

| Pipe | Syntax | Description |
|---|---|---|
| `delta` | `delta field as name` | Difference between consecutive rows |
| `accum` | `accum field as name` | Running total across rows |
| `addtotals` | `addtotals [col=totalName]` | Append a totals row |
| `transpose` | `transpose [header_field=field]` | Pivot rows to columns |
| `mvexpand` | `mvexpand field` | Expand JSON array field to one row per element |
| `risk` | `risk score=0.7 severity=0.3 as risk_score` | Weighted composite risk score |
| `transaction` | `transaction by field [maxspan=5m] [maxevents=100]` | Group consecutive events into sessions |
| `sequence` | `sequence [field=value] [field2=val2]` | Find ordered event patterns |
| `makeresults` | `makeresults count=N` | Generate N test rows |

**Enrichment**

| Pipe | Syntax | Description |
|---|---|---|
| `ioclookup` | `ioclookup field` | Enrich field value against IOC database |
| `lookup` | `lookup iocs\|assets on field [as prefix]` | Join field against iocs or assets table |
| `join` | `join on field [keep f1,f2]` | Enrich rows by matching a common key |
| `enrich` | `enrich` | Enrich IPs/users via BLADE + IOC DB |

**Output**

| Pipe | Syntax | Description |
|---|---|---|
| `format` | `format json\|csv\|table` | Output format hint |
| `timechart` | `timechart span=15m count by source` | Time-bucketed chart data |

---

##### Eval Expressions

The `eval` pipe supports a full expression language — all the power, none of the complexity:

```bash
# If/else
eval risk = if(threatScore > 80, "critical", if(threatScore > 50, "high", "low"))

# Case statement
eval score = case(level = "critical", 100, level = "high", 75, level = "medium", 50, true(), 10)

# Math
eval combined = (threatScore * 0.7) + (riskScore * 0.3)

# String concatenation (dot operator)
eval label = upper(user) . " [" . source . "]"

# IP range check
eval is_internal = cidrmatch("10.0.0.0/8", sourceIp)

# Time functions
eval age_mins = age_minutes(timestamp)
eval event_date = strftime("%Y-%m-%d", timestamp)
```

**Available functions:** `if()` `case()` `coalesce()` `isnull()` `isnotnull()` · `upper()` `lower()` `trim()` `len()` `substr()` `replace()` `split()` `concat()` · `tonumber()` `tostring()` `typeof()` · `abs()` `round()` `floor()` `ceil()` `sqrt()` `pow()` `log()` `min()` `max()` `mod()` `clamp()` · `cidrmatch()` `ip_to_int()` `is_private_ip()` · `now()` `age()` `age_minutes()` `age_hours()` `age_days()` `strftime()` `dateadd()` `datediff()` · `match()` `like()` · `mvcount()` `mvindex()` `mvjoin()` `mvappend()` `mvdedup()` `mvsort()` · `md5()` `sha256()` `urldecode()` `base64decode()`

---

##### Operators

| Operator | Description |
|---|---|
| `=` `!=` | Exact match / not equal |
| `>` `<` `>=` `<=` | Numeric or date comparison |
| `contains` | Case-insensitive substring match |
| `not_contains` | Does not contain substring |
| `starts_with` | Starts with prefix |
| `ends_with` | Ends with suffix |
| `regex` | Case-insensitive regex match |
| `not_regex` | Does not match regex |
| `in` | Match any in comma-separated list |
| `in_referenceset "Set name"` | Value is a member of one of this tenant's **reference sets** (exact, case-insensitive; read live). Works in the base query (`logs sourceIp in_referenceset "Known scanners" last 24h`) and in `where`. Logs source only; an unknown set name is refused with the names that exist, never an empty result |
| `not_in_referenceset "Set name"` | Value is not in the set (a missing field counts as not in it). Over the ClickHouse / cold tiers both operators run as a residual filter in Node after the page is fetched |
| `between X and Y` | Inclusive range |
| `is_null` | Field is null or missing |
| `is_not_null` | Field has a non-null value |
| `OR` / `AND` | Keyword boolean logic (`ssh OR rdp last 24h`) |

---

##### ExQL Quick Reference by Use Case

**Threat Hunting**
```bash
# Brute force attempts in last hour
bruteforce last 1h | count by sourceIp | head 10

# Lateral movement by admin users
lateral user:admin last 7d | count by sourceIp | sort count desc

# C2 beaconing — high-frequency external connections
c2 last 24h | transaction by sourceIp maxspan=1h | where _tx_count > 50 | head 10

# Tor exit node traffic
tor last 24h | timeline

# Ransomware indicators
ransomware last 7d | count by hostname | sort count desc

# Log4Shell exploitation
cve:CVE-2021-44228 last 30d | count by sourceIp | head 10

# PowerShell encoded command execution
powershell last 24h | where message contains "EncodedCommand" | table timestamp,sourceIp,user,message

# Pass-the-hash lateral movement
lateral last 24h | where message contains "NTLM" | count by user | head 10
```

**Authentication & Identity**
```bash
# Failed logins — brute force candidates
auth failed: last 1h | count by sourceIp | where count > 10 | head 20

# Successful logins after many failures (brute force success)
auth last 24h | sequence [action=fail] [action=fail] [action=success]

# Admin account activity outside business hours
admin last 24h | where message contains "logon" | table timestamp,user,sourceIp,message

# Kerberoasting indicators
kerberos last 24h | where message contains "TGS" | count by user | head 10

# MFA bypass attempts
saml last 24h | where message contains "bypass" OR message contains "step-up" | timeline

# Privileged escalation events
privileged last 24h | count by user | sort count desc | head 20

# Service accounts logging in interactively
auth user:svc_ last 24h | where action = success | table timestamp,user,sourceIp
```

**Network & Firewall**
```bash
# Top blocked source IPs
blocked: last 24h | count by sourceIp | head 20

# Port scanning detection
scanning last 1h | count by sourceIp | sort count desc | head 10

# Suspicious DNS — long subdomain chains (DGA / DNS tunnel)
dns last 24h | where len(message) > 200 | count by sourceIp | head 10

# Outbound traffic to unusual ports
firewall last 6h | where action = allow | where port != 80 | where port != 443 | count by port | sort count desc | head 20

# Internal-to-internal SMB — lateral movement path
smb last 24h | count by sourceIp | head 20

# Large data transfers — exfiltration candidates
exfil last 24h | sort bytes desc | head 20

# RDP from unexpected source
rdp last 24h | where sourceIp != "10.0.0.0/8" | count by sourceIp | head 10
```

**Cloud Security**
```bash
# AWS IAM privilege escalation
aws last 24h | where message contains "iam" | where message contains "Policy" | count by user | head 10

# Azure AD impossible travel
azure last 24h | where message contains "signin" | count by user | head 20

# S3 bucket public access changes
storage last 7d | where message contains "public" | timeline

# GCP service account key creation
gcp last 7d | where message contains "ServiceAccount" | where message contains "create" | table timestamp,user,message

# O365 forwarding rule creation (email exfil setup)
o365 last 30d | where message contains "ForwardingRule" OR message contains "InboxRule" | table timestamp,user,message
```

**Windows & Endpoint**
```bash
# Suspicious scheduled task creation
scheduled_tasks last 24h | where message contains "Create" | table timestamp,sourceIp,user,message

# Registry run key persistence
registry last 24h | where message contains "Run" | where message contains "HKLM" | timeline

# WMI abuse for lateral movement
wmi last 24h | count by sourceIp | sort count desc | head 10

# Sysmon process injection (common technique)
sysmon last 24h | where message contains "CreateRemoteThread" | table timestamp,sourceIp,user,message

# Cobalt Strike named pipe indicators
winlog last 24h | where message contains "postex" OR message contains "metsvc" | timeline

# Living off the land — LOLBins
endpoint last 24h | where message contains "certutil" OR message contains "bitsadmin" | count by user
```

**Vulnerability & Compliance**
```bash
# Critical CVEs in your environment
vuln last 30d | where message contains "critical" | count by sourceIp | head 20

# Log4Shell across all sources
cve:CVE-2021-44228 last 90d | count by sourceIp | sort count desc

# PCI compliance events
compliance last 7d | where message contains "PCI" | count by source | head 10

# Unpatched critical systems
assets | where criticality = high | where operatingSystem contains "Windows Server 2008" | table name,ipAddress,lastSeen
```

**User Behavior Analytics**
```bash
# High-risk users
blade:profiles | where riskLevel = critical | sort riskScore desc | head 10

# Users accessing after-hours
auth last 24h | eval hour = strftime("%H", timestamp) | where hour < "08" OR hour > "18" | count by user | head 10

# Accounts with no MFA
users | where mfaEnabled = false | table email,role,lastLoginAt

# Inactive admin accounts (not logged in for 30+ days)
users | where role = admin | where lastLoginAt < "2024-01-01" | table email,lastLoginAt

# Insider threat — large file access
dlp last 7d | where bytes:>10000000 | count by user | sort count desc | head 10
```

**Incident Response**
```bash
# All activity from a suspect IP
ip:192.168.1.100 last 7d | sort timestamp asc | table timestamp,source,level,action,message

# Session reconstruction for a user
auth user:john.doe last 24h | transaction by user maxspan=1h | sort _tx_count desc

# MITRE ATT&CK coverage — T1059 (command execution)
ttp:T1059 last 30d | count by user | sort count desc

# Kill chain — recon → exploit → lateral
last 24h | sequence [category=recon] [category=exploit] [category=lateral]

# Alert enrichment with IOC lookup
alerts last 24h | ioclookup sourceIp | where ioc_threatLevel = critical | timeline

# Evidence timeline for a specific offense
offense:1042 last 30d | sort timestamp asc | table timestamp,source,user,sourceIp,message
```

**Analytics & Reporting**
```bash
# Threat score distribution by source
logs last 24h | bin threatScore span=10 as score_range | count by score_range | sort score_range asc

# Event volume heatmap by hour
logs last 7d | eval hour = strftime("%H", timestamp) | count by hour | sort hour asc

# Top talkers with IOC enrichment
firewall last 24h | count by sourceIp | head 50 | ioclookup sourceIp

# Composite risk score
blade:profiles | risk riskScore=0.6 anomalyCount=0.4 as composite | sort composite desc | head 10

# Multi-dimensional event breakdown
logs last 24h | multistats count, avg(threatScore), max(threatScore) by source, category | sort count desc | head 20

# Weekly comparison
logs | where timestamp between "2024-01-01" and "2024-01-07" | count by level
```

---

**API request:**
```bash
curl -X POST /api/exql/execute \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"query": "bruteforce last 1h | count by sourceIp | head 20"}'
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
| `POST` | `/api/offenses/:offenseId/ai-summary` | AI-generated offense summary and recommendations (`generatedBy` says model or template) |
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
| `POST` | `/api/ai-agent/runs` | Spawn an autonomous agent on the model assigned to `agent_run` `{"goal","tools","grantedActions","limits","instructions"}`; grants are bounded by your role and verified per call |
| `POST` | `/api/mcp` | ExSIEM as an MCP server (Streamable HTTP, JSON-RPC 2.0): the investigator's actions as tools for an external AI client holding an API key, plus `exsiem_agent_run` and `exsiem_rate_run`; side-effecting tools only with `EXSIEM_MCP_SIDE_EFFECTS=on` and an admin key. `GET`/`DELETE` answer 405 |
| `POST` | `/api/ai/harness/feedback` | Rate an AI decision `{"rating","notes"}` with either `inferenceEventId` or `subjectType` (`agent_run`\|`ai_triage`\|`ai_investigate`) + `subjectId` |
| `GET` | `/api/ai/harness/feedback/by-subject` | The tenant's ratings of given runs or steps `?type=ai_triage&id=<executionId>:<stepIndex>,…` |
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
| `POST` | `/api/offenses/:offenseId/ai-summary` | AI-generated offense summary |
| `GET` | `/api/logs/ai-search` | Natural language log search |

**Investigate an offense with AI:**
```bash
curl -X POST /api/ai-analyst/investigate \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"query":"What is the likely attack vector and recommended remediation?","offenseId":"off_123"}'
# The server reads `query` (or `question`) and `offenseId`; `type`/`id` are not fields and left the run unscoped.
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

**Native ExSIEM agent** (`agent/exsiem-agent.js` — zero-dependency Node.js; see [agent/README.md](agent/README.md) for full config reference):

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/agents/register` | Agent self-registration (Bearer token) |
| `POST` | `/api/agents/heartbeat` | Agent heartbeat with system metrics |
| `POST` | `/api/agents/inventory` | Push asset inventory (packages, ports, users, patches, firewall) — triggers automatic CVE correlation |
| `GET` | `/api/agents/config` | Agent pulls its remote config (FIM paths, SCA policies, intervals) |
| `GET` | `/api/agents/:id/installer?os=` | Generate a ready-to-run installer (deb, rpm, Windows PowerShell, macOS) |

### Vulnerability Detection (`/api/vulnerabilities`)

Agent package inventory is correlated against the [OSV.dev](https://osv.dev) feed (Ubuntu, Debian, Alpine, Rocky Linux, AlmaLinux, openSUSE). Findings carry CVE IDs, CVSS v3 scores, severity, and fixed-in versions, with automatic active→resolved transitions when a patched inventory arrives. Packages are matched by their source package (dpkg source, source RPM, apk origin) and full version including epoch, the form the advisories are written in, so findings name the source package (glibc, not libc6). An OSV outage or a scan that reads more than 1,000 new advisories records what it confirmed and resolves nothing until a complete scan.

Windows hosts report the security updates the Windows Update Agent says are missing; each KB is mapped to the CVEs it fixes and their CVSS scores through Microsoft's monthly security-release feed (MSRC, public, no key), so a Windows finding carries CVE ids, a score and the update as its fix like a Linux one. A host months behind is offered only the latest cumulative update, and that update's finding carries every CVE fixed since the host's own build, not only its own month's — the agent reports the full build for it ([agent/README.md](agent/README.md#windows-missing-security-updates-kb--cve-through-msrc)). `MSRC_LOOKBACK_MONTHS` (default 6) bounds how far back the mapping looks and `MSRC_CVRF_BASE_URL` points it at a mirror; `EXSIEM_OFFLINE=true` skips it. Reference: [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/vulnerabilities?severity=&hostname=&status=` | List findings + summary counts (status defaults to `active`) |
| `POST` | `/api/assets/:id/vuln-scan` | Re-scan an asset's stored inventory on demand |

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
| `GET` | `/api/cluster/status` | Cluster rollup — mode, node totals, fleet EPS, manager address (superadmin; alias `/api/system/cluster-status`) |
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
| `POST` | `/api/storage/buckets` | Add bucket `{"name","storageBackend":"local\|gcs\|s3\|azure_blob\|minio","bucketName","basePath","role",…}`. Local: `bucketName` defaults to `name`, a blank `basePath` to a directory of its own under `COLD_STORAGE_PATH/tenants/<tenant>`; a `basePath` outside that area (another tenant's, a symlink out, `..`) or one the service cannot write is a `400` with the reason |
| `PATCH` | `/api/storage/buckets/:id` | Update bucket configuration |
| `DELETE` | `/api/storage/buckets/:id` | Remove bucket |
| `POST` | `/api/storage/buckets/:id/test` | Test bucket connectivity and permissions (local: writes, reads back and removes a probe file in its directory) |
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

**Secure (passphrase) backups are encrypted as a whole.** The archive on disk is a small cleartext envelope (format, version, backup id, KDF parameters, salt, IV) plus one AES-256-GCM ciphertext covering every record — offenses, alerts, IOCs, rules, login and audit events, users — with the credential columns additionally field-encrypted and the body HMAC'd inside it. A wrong passphrase fails before anything is decrypted; a single modified byte fails authentication with no output. Earlier backups (formats 2.x/3.0) encrypted only six credential columns and left the operational records readable: they still verify and restore, and every verify or restore of one now warns that it is *plaintext-bearing* — re-take them. Details in [docs/CONFIGURATION.md](docs/CONFIGURATION.md#backups).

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
| `POST` | `/api/soc-metrics/record` | Claim a verified action explicitly (the product credits the six auto-credited actions by itself) |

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
| `GET` | `/api/system/update/history` | Superadmin | The raw update log — platform installer output, not a tenant's |
| `GET` | `/api/system/update/stream` | Superadmin | SSE stream of live update progress |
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
| `POST` | `/api/mobile/device-register` | Register a native app's push token `{"deviceToken","platform":"ios\|android"}`. An iOS token is paged over APNs when the server holds an Apple push key (`APNS_*`, see [CONFIGURATION](docs/CONFIGURATION.md)); without one, and for Android (no FCM sender), it is stored and the response says it is not paged. The Mobile App's alerts are Web Push and need neither |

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
| `POST` | `/api/custom-dashboards/:id/ai-regenerate` | Rebuild a dashboard's widgets from a plain-English instruction — keyword templates, no model call; an instruction that says add / include / show adds widgets, anything else replaces the layout, and the response says `generatedBy: "keyword-template"` |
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

### System Health, AI cost controls & TLS (admin)

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/maintenance-alerts` | Open + recently-resolved platform maintenance alerts |
| `POST` | `/api/maintenance-alerts/:id/ack` | Acknowledge an alert (superadmin — one alert table for the whole deployment) |
| `POST` | `/api/maintenance-alerts/run` | Run the health probes on demand (test notifications) (superadmin) |
| `GET` | `/api/maintenance-alerts/config` | List checks with their enabled state |
| `PUT` | `/api/maintenance-alerts/config/:key` | Enable/disable (mute) a check (superadmin — muting it mutes it for every tenant) |
| `GET` | `/api/system/tls-certificate` | Current installed certificate info (superadmin — platform-wide nginx cert, not a tenant resource) |
| `POST` | `/api/system/tls-certificate/validate` | Validate a pasted cert + key (key-match, expiry, SANs) (superadmin) |
| `POST` | `/api/system/tls-certificate/install` | Install the validated cert + key and reload nginx (superadmin) |
| `GET` | `/api/siem/ai-token-budget` | Monthly AI token limit + month-to-date usage |
| `PUT` | `/api/siem/ai-token-budget` | Set the monthly token limit (`0` = unlimited) |
| `POST` | `/api/siem/ai-task-assignments/:taskType/test` | Test the model assigned to a task (latency + model used) |
| `POST` | `/api/ai-models/:id/test` | Test a model's connection (cloud API or local runtime) |
| `POST` | `/api/logs/identify` | Identify a log's format/vendor (rule-based or AI fallback) |

---

## Documentation

The full documentation set lives in [`docs/`](docs/), with a categorized, always-current
index in **[docs/README.md](docs/README.md)**. Quick links:

| Area | Guide |
|---|---|
| First run | [GETTING_STARTED.md](GETTING_STARTED.md) |
| **Enable everything** (every subsystem: what it is, how to turn it on, how to verify) | [docs/COMPLETE_ENABLEMENT_GUIDE.md](docs/COMPLETE_ENABLEMENT_GUIDE.md) |
| Architecture | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Deploy (modes, TLS, ClickHouse, AI, demo data) | [DEPLOYMENT.md](DEPLOYMENT.md) · [docs/UBUNTU_DEPLOYMENT.md](docs/UBUNTU_DEPLOYMENT.md) |
| HA, capacity & recovery (clustering, leader election, failover, benchmarks) | [docs/HA_AND_RECOVERY.md](docs/HA_AND_RECOVERY.md) |
| Configuration (every env var) | [docs/CONFIGURATION.md](docs/CONFIGURATION.md) |
| Theming & accent color (recolor from one place) | [§ Theming & Accent Color](#theming--accent-color) |
| REST API + SDK | [docs/API.md](docs/API.md) · [docs/SDK_CODE_EXAMPLES.md](docs/SDK_CODE_EXAMPLES.md) · [docs/openapi-spec.yaml](docs/openapi-spec.yaml) |
| Log ingestion & sources | [docs/LOG_INGESTION_GUIDE.md](docs/LOG_INGESTION_GUIDE.md) · [docs/SUPPORTED_LOG_SOURCES.md](docs/SUPPORTED_LOG_SOURCES.md) |
| Normalized data model (ExNorm: which spellings mean which field, in search, rules and ingest) | [docs/EXNORM.md](docs/EXNORM.md) |
| AI models (BYO / GPU) | [docs/AI_MODEL_GUIDE.md](docs/AI_MODEL_GUIDE.md) |
| Auth, RBAC & tenancy | [docs/AUTHENTICATION_GUIDE.md](docs/AUTHENTICATION_GUIDE.md) · [docs/USER_MANAGEMENT_GUIDE.md](docs/USER_MANAGEMENT_GUIDE.md) |
| Endpoint agent (XDR) | [docs/AGENT_SPECS.md](docs/AGENT_SPECS.md) · [agent/README.md](agent/README.md) |
| Threat intel & IOCs | [docs/THREAT_INTELLIGENCE_GUIDE.md](docs/THREAT_INTELLIGENCE_GUIDE.md) |
| Security & hardening | [SECURITY.md](SECURITY.md) · [docs/SYSTEM_SECURITY_LOCKDOWN_GUIDE.md](docs/SYSTEM_SECURITY_LOCKDOWN_GUIDE.md) |
| External audit records (what reproduced, what did not, and why) | [docs/V67_VALIDATION_RECORD.md](docs/V67_VALIDATION_RECORD.md) · [docs/V66_VALIDATION_RECORD.md](docs/V66_VALIDATION_RECORD.md) · [docs/BUILD62_AUDIT_RECORD.md](docs/BUILD62_AUDIT_RECORD.md) |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md) |

Every external audit gets a written disposition per finding — including the ones that
turn out **not** to be defects. The Version 66 record is the current example: of 23
reported test failures, one was a genuine self-inflicted defect (deleting an offense
failed once nearly every offense had an auto-created case, because `cases.offense_id`
carried no `ON DELETE` rule — now `SET NULL`, with a boot repair for already-deployed
databases), two were stale tests over correct product code, four did not reproduce, and
the rest were environment blockers. A finding that does not reproduce is recorded as not
reproducing, with the evidence — not quietly patched to look responsive.

The Version 67 review checked that remediation and confirmed it, but made a fair
objection: with no database configured, the new offence-deletion gate exited **0**
having run only its source checks, so a green told you nothing about whether a real
`DELETE` had actually preserved the case. That has two halves, and both are fixed. The
[Version 67 record](docs/V67_VALIDATION_RECORD.md) closes the three open items with live
PostgreSQL evidence — the deletion detaches a real case (10/10, including the repair of
a database still in the pre-fix state), the tiering drain runs (11/11), and the
multi-node exhaustion the previous review had called a confirmed defect does **not**
reproduce (8,000 events, 80/80 batches, zero unclassified errors). And a database-backed
gate can no longer report a pass for an exercise it skipped: in CI a missing
`DATABASE_URL` now fails the job instead of quietly going green, while a laptop without
PostgreSQL still runs the source half and says plainly that it is a partial run.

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

# AI harness (all optional)
EXSIEM_PREFER_LOCAL_AI=true              # prefer auto-discovered local models in the default fallback
EXSIEM_AI_DOMAIN_LOCK=true               # prepend the cybersecurity-only domain lock to every call through the AI plane (aiModelProvider; the stream classifier has its own fixed prompt)
EXSIEM_AI_TELEMETRY_RETENTION_DAYS=30    # prune ai_inference_events / ai_health_events older than N days
EXSIEM_HARDWARE_TIER_OVERRIDE=           # force a hardware tier (testing/CI), e.g. enterprise_large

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

**Audit tamper-evidence** seals `security_audit_events` into signed checkpoints automatically — no variable turns it on, only `FIELD_ENCRYPTION_KEY` or `SESSION_SECRET` to sign with. One database grant is worth knowing about, which `install.sh` applies for you:

```sql
GRANT pg_read_all_stats TO exsiem;   -- the role in your DATABASE_URL
```

Without it, verification can still detect every modification, deletion and forged checkpoint, but it cannot tell a **back-dated write** from an **honest slow transaction** — one that opened before a checkpoint and wrote afterwards, which `NOW()` stamps *inside* the range already sealed — so it reports those rows instead of failing on them. The grant lets it convict, and confers no data access. See [docs/CONFIGURATION.md](docs/CONFIGURATION.md#audit-tamper-evidence) for the sealing interval, settle lag and row cap.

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

### v2.23.0 (2026-07-04)

**Endpoint-agent MITRE ATT&CK coverage map**
- New `server/agentAttackCoverage.ts`: honest capability→technique map (credential-guard→T1003, process-exec→T1059/T1055, network-monitor→T1071, FIM/registry→T1547/T1543/T1546, rootcheck→T1014, threat-scan→T1027/T1105, container→T1610/T1611); response/posture/operational caps excluded
- `GET /api/agents/attack-coverage`: a technique is covered iff an active agent reports the enabling capability or an enabled rule carries its MITRE id; per-tactic + overall rollups + remediation gaps; reuses the platform MITRE catalog
- Fixed a route-shadowing bug (`/attack-coverage` was captured by `/api/agents/:id`); MITRE Coverage page gains a "Detection Rules"/"Endpoint Agent" view switcher with the agent heatmap + honest framing
- No agent change; 46-check CI suite + live verification (capabilities + a rule lit up the expected techniques)

### v2.22.0 (2026-07-04)

**Credential-theft / memory-access detection — MITRE T1003 (agent 1.18.0)**
- New `exsiem-credguard.js`: Windows LSASS access (Sysmon 10 dangerous GrantedAccess masks + 4656/4663 fallback, benign-accessor whitelist) → T1003.001; SAM/reg dumps + tool cmdlines → T1003.001/.002
- Linux auditd `ptrace`/`process_vm_readv` (→ T1003.007) + `/etc/shadow` reads (→ T1003.008) via key `exsiem_cred` (coexists with fim/exec keys); `/proc/*/mem`, gcore, mimipenguin, LaZagne cmdline heuristics; macOS keychain/dscl heuristics
- Each finding tagged with its T1003 sub-technique + fed through pre-detect; 24 built-in signatures extensible via config; rate-limited + deduped; off by default (`enableCredentialGuard`)
- 110-check CI suite + live verification (real cmdline heuristics fired on proc-mem/shadow, silent on benign; Sysmon/auditd via fixtures)

### v2.21.0 (2026-07-04)

**Fleet health SLA + stale-agent detection + auto-quarantine (agent 1.17.0)**
- Heartbeat stamps `lastHeartbeatAt` + derives healthy/degraded from cpu/ram/disk vs a per-tenant policy; a 60s sweep marks silent agents `stale`
- Transition-debounced alerts through the normal pipeline (healthy→stale = high, →degraded = medium, recovery = info) — a dead agent alerts once, not every sweep
- Optional auto-quarantine (default off) isolates a still-reachable tamper-flagged agent via active response; silent agents get detect+alert+status (can't command a dead agent — documented honestly)
- New `agent_health_policies` table + agent health columns (`npm run db:push`); `GET /api/fleet/health` + policy routes + Fleet Health page; agent now reports cpu/ram/disk in heartbeat; 44-check CI suite + live verification

### v2.20.0 (2026-07-04)

**Process-exec telemetry + process-tree lineage (agent 1.16.0)**
- New `exsiem-proctree.js`: process-execution stream with lineage — Linux auditd execve (reuses whodata's audit-tail/parse; coexists via key `exsiem_exec`) with a `/proc`-diff fallback; Windows Security 4688 + Sysmon 1; macOS `ps` diff
- Each exec carries `{pid, ppid, user, exe, cmdline, cwd, comm, parentName, parentCmd}`; the pre-detect `process` target gains `ppid`/`parentName`/`exe`/`cwd` for lineage rules; matches ride the durable spool
- Rate-limited (default 50/s) with dropped-count summary; off by default (`enableProcessExec`); banner shows the active source
- 108-check CI suite + lineage cases in agent-predetect; verified live catching a real spawned `sleep 2` with parent=node via the `/proc` poller + fixture auditd/4688/Sysmon parsing

### v2.19.0 (2026-07-04)

**Cloud metadata / IMDS enrichment (agent 1.15.0)**
- New `exsiem-cloudmeta.js`: detects AWS (IMDSv2→v1) / GCP / Azure, collects instance id, region, account/project, IAM role name, private IP; precedence AWS→GCP→Azure, cached + hourly refresh, fast-fail to null on non-cloud
- Stamps `metadata.cloud` on every event + inventory + register/heartbeat (alerts become cloud-attributable); agents UI shows a cloud badge
- Credential-safe: only the IAM role name is read (never the temporary keys), scrubbed agent-side + re-sanitized server-side; IMDSv1-enabled misconfig raises a cloud-posture finding
- New nullable `agents.cloud_metadata` jsonb (`npm run db:push` on upgrade); 73-check CI suite + live fast-fail + fixture per-cloud verification

### v2.18.0 (2026-07-04)

**Agent edge log pipeline (agent 1.14.0)**
- New `exsiem-logpipe.js`: ordered drop/sample/redact/enrich rules applied in `enqueue()` before events ship; deterministic hash-based sampling (not random); built-in redaction sets (email/ipv4/credit-card/jwt/aws-key/secret) + custom regex
- Fail-open (a rule error passes the event through unchanged) and agent-own operational events always bypass; bounded (256-rule cap, per-event budget); off by default (`enableLogPipeline`, passthrough)
- Server `log_pipeline_rules` table (priority-ordered) + machine pull + admin CRUD + Log Pipeline page; shared validator; `npm run db:push` on upgrade
- 89-check CI coverage (`agent-logpipe` 55 + `log-pipeline-api` 34) + live verification (drop/sample/redact/enrich/fail-open/bypass)

### v2.17.0 (2026-07-04)

**Fleet-wide live-query broadcast**
- `POST /api/agents/queries/broadcast` fans a read-only query out to all agents / a group / a selected set as individually-signed per-agent queries (agent unchanged); target resolution is tenant-scoped, capped at 1000, cross-tenant ids rejected
- Aggregation endpoint returns a per-host result table + summary (answered/matched/pending/failed, total rows); batch rollup status computed on read from children; new admin-only Fleet Query page
- New `agent_query_batches` table + `agent_queries.query_batch_id` (`npm run db:push` on upgrade); 39-check CI suite + live end-to-end verification across 15 agents

### v2.16.0 (2026-07-04)

**Container / Docker runtime monitoring (agent 1.13.0)**
- New `exsiem-container.js`: detects docker/podman/nerdctl (daemon-alive probe), enumerates via `ps` + batched `inspect`, normalizes 14 container fields
- Risk flags (once per container+risk): privileged/hostNet/hostPid/docker.sock-mount = error, root-user/dangerous-caps = warn; lifecycle started/stopped diff
- Pre-detection engine gains a `container` target so admins write container rules (image regex, `privileged==true`, `mountsSock==true`); matches ride the durable spool
- Off by default (`enableContainerMonitor`, min 30s); 61-check CI coverage (`agent-container` 48 + 13 predetect cases) + graceful-degradation + fixture verification

### v2.15.0 (2026-07-03)

**Certificate-pinned agent auth — mTLS defense-in-depth (agent 1.12.0)**
- Optional client-cert pinning on top of Bearer: `authenticateAgent` requires a matching cert fingerprint (TLS peer cert or trusted proxy header) whenever an agent has a pinned certificate; backward compatible (Bearer-only agents unaffected)
- Admin enroll/unpin routes + optional TOFU self-enroll; new `agents.auth_method` column (`npm run db:push` on upgrade); `exsiem-mtls.js` presents/generates a client cert via openssl, degrading to Bearer when absent
- Fixed a bug found in live testing: enforcement had gated on a never-persisted `authMethod` field, so pinned agents weren't actually enforced — now keyed on the persisted fingerprint, with a regression test; verified live 8/8
- 75-check CI coverage (`agent-mtls-api` 54 + `agent-mtls` 21). Honest scope: the TLS handshake itself is proxy/operator config, documented in agent/README.md

### v2.14.0 (2026-07-03)

**Live query — on-demand fleet interrogation (agent 1.11.0)**
- New `exsiem-livequery.js`: 9 read-only allowlisted query types (processes, connections, listening_ports, users, installed_package, file, find_file, service_status, kernel_modules) answered by the collectors the agent already has
- Signed + TTL-bounded like active response (`server/liveQuery.ts` mirrors `activeResponse.ts`); admin enqueue + history routes + two Bearer machine endpoints; new `agent_queries` table (`npm run db:push` on upgrade)
- Read-only by design (fixed collector allowlist, no shell); server bounds results (5000 rows / 2 MiB), agent caps rows/time/hash-bytes/walk; Live Query dialog on the agents page
- 77-check CI coverage (`agent-livequery` 36 + `live-query-api` 41) + live verification with real collectors

### v2.13.0 (2026-07-03)

**Agent self-protection / anti-tamper (agent 1.10.0)**
- New `exsiem-selfprotect.js`: sha256-baselines the agent's own runtime modules (incl. itself) and reports HIGH-severity tamper on modify/add/remove
- Config-tamper detection: flipping a monitor `enable*` flag true→false is an error, benign edits warn (before/after flag diff)
- Records stop signals before flush (survives kill via spool) and catches `kill -9` via a missing clean-exit marker on next start; managed/systemd/upgrade restarts distinguished from suspicious kills
- Self-upgrade handshake re-baselines silently so a legitimate signed upgrade never false-alarms; off by default (`enableSelfProtection`); 62-check CI suite + live verification. Tamper-evident, not tamper-proof (run under systemd)

### v2.12.0 (2026-07-03)

**Network connection monitoring + C2 detection (agent 1.9.0)**
- New `exsiem-netmon.js`: enumerates established/listening connections (Linux `/proc/net` hex-parsed with pid/process resolved via socket inodes; Windows netstat/tasklist; macOS best-effort)
- Reports new external outbound connections (baseline-diffed, internal ranges skipped by default) and flags C2 beaconing via inter-arrival cadence (regular = beacon, irregular/persistent = quiet)
- Pre-detection engine gains a `connection` target so admins write connection rules (remoteIp/remotePort/proto/process/direction) in the existing UI; matches ride the durable spool
- Off by default (`enableNetworkMonitor`, min 15s interval); 67-check CI suite + live verification (real connections enumerated with process names)

### v2.11.0 (2026-07-03)

**Fleet ergonomics (agent 1.8.0)**
- Agent groups: a group config template deep-merges with per-agent overrides (objects merge, arrays replace, agent wins); machine config endpoint returns the resolved config + effective `configUpdatedAt = max(agent, group)`, so a group edit re-pulls every member; admin CRUD + Agent Groups page + per-agent group selector
- Signed self-upgrade (off by default): server publishes `GET /api/agents/version` with per-file sha256 + HMAC signature; agent semver-compares, verifies every file (all-or-nothing), backs up to `.bak`, atomically swaps, and restarts (systemd or bare) with a fail-to-start rollback guard
- Fleet UI: per-agent reported-vs-current version, "outdated" badges, fleet summary, auto-upgrade toggle (flip fleet-wide via a group template)
- New `agent_groups` table (`npm run db:push` on upgrade); 128-check CI coverage + live verification (config merge + good/bad manifest swap)

### v2.10.0 (2026-07-03)

**Agent-side pre-detection (agent 1.7.0)**
- Server-pushed local detection engine: JSON rules over processes (cmd/user) and log lines (line/source), conditions regex/contains/equals with any/all, optional thresholded sliding windows (e.g. 5 failed logins in 60s → one brute-force event), MITRE-tagged
- Runs on the endpoint, so threats are flagged even when the server is unreachable; detections buffer in the durable spool and deliver on reconnect
- Former 11 hardcoded process patterns become preserved MITRE-tagged defaults; server-pulled + inline rules add to them; on by default (`enableLocalDetection`)
- New `agent_detection_rules` table (distinct from the server correlation engine) + admin CRUD + Agent Detection Rules page; 79-check CI coverage + live on-box verification

### v2.9.0 (2026-07-03)

**On-endpoint threat scanning (agent 1.6.0)**
- FIM-flagged files scanned against known-bad hashes (MD5/SHA-1/SHA-256, lazy multi-algo) and a pure-JS YARA-subset engine (text/hex/regex strings; any/all/N-of-them/boolean conditions) — no external yara binary
- Central `threat_rules` management (admin CRUD, per-tenant enable/disable) pulled over a Bearer machine endpoint and merged with inline config; new Threat Rules page
- Off by default (`enableThreatScan`), piggybacks FIM add/modify (no extra walk), size cap + time budget + event cap; matches raise `source=threat-scan` malware events with who-data while preserving the FIM event
- 82-check CI coverage + live on-box verification (hash + YARA both fired, size cap honored)

### v2.8.0 (2026-07-03)

**Application-dependency CVE scanning + Windows missing-update inventory (agent 1.5.0)**
- Agent walks dependency lockfiles (npm, PyPI, Go, RubyGems, Packagist, crates.io, NuGet, Maven — lockfiles only, no code execution, bounded walk + 5000-dep cap, prunes node_modules/vendor/.git) and reports `{name, version, ecosystem}` on inventory
- Server `runDependencyScan` groups by ecosystem and reuses the OSV matcher; findings tagged `source=osv-dep` + `package_ecosystem`, reconcile namespaced by source so OS and app-dep scans never resolve each other
- Windows: installed-KB + pending-update inventory surfaced as `source=windows-update` findings labeled "Missing security updates" (honest — OSV has no Windows-OS ecosystem)
- Vulnerabilities page gains a source/ecosystem facet; `enableDepScan` off by default; 76-check CI suite + live 1,117-dep parse in 14ms

### v2.7.0 (2026-07-03)

**Active response (agent 1.4.0)**
- Server-commanded agent actions: block_ip/unblock_ip, kill_process, disable_user, isolate_host/unisolate_host — per-OS (iptables/netsh, usermod/net user)
- Signed action queue over the authenticated config channel with full audit trail (requester, reason, outcome); admin-gated; `enableActiveResponse` off by default
- Guardrails: never kill pid 1 or the agent's own process, never block/isolate away the SIEM link, never disable root; failed commands report `failed` without crashing the poll loop
- New `agent_actions` table (`npm run db:push` on upgrade); per-agent Response + History dialogs shown only when the agent reports the capability; 82-check CI coverage + live iptables verification

### v2.6.0 (2026-07-02)

**Agent hardening (agent 1.3.0)**
- Durable on-disk log queue: bounded NDJSON spool with oldest-first eviction, at-least-once replay after reconnect, crash-safe shutdown persistence; `queueMaxDiskMb` local/remote config; 43-check CI suite + live crash/replay simulation
- Rootkit & anomaly checks (`enableRootcheck`): hidden processes (/proc vs ps), kernel-hidden listening ports (/proc/net vs ss), new-SUID/SGID baseline audit with high-risk path escalation, sticky-bit + unowned-file spot checks; 83-check CI suite + live positive detection test
- FIM who-data (`enableWhodata`, Linux/auditd): FIM change events carry who made the change (user via auid, pid, exe, comm, syscall) joined from auditd watch rules the agent adds and removes surgically (never flushes the ruleset); degrades honestly when auditd is absent
- Windows registry FIM (`registryPaths`): poll-based value diffing of Run/RunOnce, Services, IFEO, and Winlogon persistence keys with per-key baselines; Run/IFEO/Winlogon changes are errors, Services warns; 146-check CI suite covering both features

### v2.5.0 (2026-07-02)

**CVE vulnerability detection (new)**
- Agent package inventory correlated against OSV.dev (Ubuntu, Debian, Alpine, Rocky, Alma, openSUSE): CVE IDs, CVSS v3 scores, severity, fixed-in versions; matched by source package and full version including epoch, so findings name the source package (glibc, not libc6)
- Automatic scan on every agent inventory push + per-asset on-demand rescan; active→resolved lifecycle when patched inventory arrives
- New **Vulnerabilities** page: summary cards, severity/status/hostname filters, OSV + NVD links; "Scan for CVEs" on endpoint assets
- New `vulnerability_findings` table (run `npm run db:push` on upgrade)

**Parsers validated against real data**
- 397 authentic vendor log lines across ~180 products: baseline 88% correct routing / 215 field gaps → **100% routing, 0 gaps**
- 15 parsers added, 34 extended, 24 misroutes fixed, ~150 field-extraction bugs fixed
- Corpus is a permanent CI gate (`tests/parser-corpus.test.ts`)

**Docs** — native endpoint agent API reference, Vulnerabilities/Agents feature rows, versioning made consistent

_(v2.4.0 — full security scan with authorization fixes, accessibility pass: see [CHANGELOG.md](CHANGELOG.md#240---2026-06-27).)_

### v2.3.0 (2026-06-25)

**System Health & maintenance alerting (new)**
- New **System Health** page (`/system-health`, admin) — view/acknowledge/mute maintenance alerts, run probes on demand, and manage the TLS certificate in one place
- Maintenance engine with **9 health probes** (database, ClickHouse, disk, ingestion stall, AI model failures, DB connection pool, backups, license expiry, TLS-cert expiry) that alert operators on **state transitions** (open / escalate / recover) via email **and** notification channels (Slack/Teams/webhook), never per-cycle
- Per-check enable/disable; alerts target operators (superadmin/admin), not customer tenants; every probe fails open

**Easy TLS certificates**
- Paste → **validate** (confirms key matches cert, shows subject/SANs/expiry) → **install** (writes nginx cert paths, backs up old, reloads nginx) from System Health — no SSH / nginx editing
- `install.sh --enable-cert-ui` drops a tightly-scoped sudoers helper (one fixed root command, no wildcards) so **Install** is one click; otherwise it returns a single copy-paste command. `uninstall.sh` removes both.

**AI cost controls & operations**
- **Monthly AI token budget** per tenant — AI pauses (falls back to rules) when the cap is hit; **email + notification-channel alerts at 80 % and 100 %**
- **Per-task connection Test** button (runs the real task→model routing); **AI Models** test now actually contacts local runtimes (Ollama/vLLM/llamafile) instead of faking success
- Per-task **ⓘ help** (hover tooltip + details popup) explaining what each AI task controls and its phase

**AI pipeline**
- BLADE/UEBA now **auto-triages** high/critical anomalies with the LLM on detection, **creates offenses** (not just alerts) with AI incident **narratives**
- Threat-hunt AI analysis routed through the model-phasing layer (was hardcoded to a cloud model + env keys)
- New `POST /api/logs/identify` (Phase-1 format/vendor identification)

**Custom dashboards**
- AI-generated dashboards now **persist their widgets** (were silently dropped) and **every widget type renders real data** (added 7 previously-placeholder renderers)
- Dashboard **refresh button + auto-refresh** (auto-starts after creation) and a "click Refresh" prompt

**UI fixes**
- Toast notifications no longer render with a transparent background or a hidden/undismissable close button; fixed two transparent recharts tooltips
- Installer test suite: shellcheck-clean `install.sh`, corrected a stale `limits.conf` backup check

### v2.2.0 (2026-06-24)

_Consolidated from commit history between v1.3.0 and v2.3.0 (intermediate versions were not separately tagged)._

**Multi-tenant & onboarding**
- Canonical **default tenant** so a fresh superadmin sees all data out of the box; superadmin resolves to a concrete tenant on every page; **tenant switcher** (own / specific / all tenants)
- Bootstrap superadmin now joins the default tenant (fixes an empty `/api/users`); seed default **RBAC roles** for the default tenant
- Demo seed populates security/auth, source-health, assets, attack-chains, cases and hunts modules; fixed Fleet 500s

**Detection & correlation**
- Seed the **full rule library per tenant** + fix correlation worker-pool exhaustion; default gate rule (VMware = authentication-only)
- Correlation rules: server-side **pagination + search** (was capped at 50)
- Agent management adds **OpenTelemetry** as an agent type; removed the legacy SOC View page

**BLADE / ingestion**
- Fixed BLADE profile bloat + broken anomaly dedup; added on-demand BLADE/UEBA analysis (`POST /api/ueba/analyze`)
- Fixed remote log ingestion (agent-key / API-key auth without a session); route untenanted syslog to the default tenant
- Hardened log-ingest endpoints with per-request entry caps (DoS bound)

**Installer & audit findings**
- Installer discovers the real PostgreSQL port and gives actionable schema-init failures; port 80/443 preflight + dpkg recovery; `validate-install` scans the real log source
- `uninstall.sh` guards against dropping system DB roles/databases; errorSanitizer preserves intentional 5xx messages

**Routes, navigation & UI**
- Route cleanup: surfaced stranded admin / orphaned / URL-only pages in nav, dropped 11 dead aliases; added a **route-manifest check** in CI; Mobile App + SOAR Playbooks nav entries
- Fixed object-storage 503 leak, attack-chains crash, and a Zero-Trust assessment that could stall the UI under volume; replaced faked dashboard stats with real data
- Fixed transparent cards/popovers/tooltips (wrapped theme colors in `hsl()`)
- Added crash/perf/soak test harnesses (detail-view, per-page latency, leak detection)

### v1.3.0 (2026-06-14)

**Security hardening**
- **RBAC fail-safe**: Unknown/missing roles now default to `viewer` (minimum privilege) instead of `analyst` — prevents privilege escalation on invalid session data
- **TOTP replay prevention**: TOTP codes are now tracked in a per-user in-memory cache for 90 seconds — a captured code cannot be replayed within the same validity window; applies to login, MFA enable, and MFA disable flows
- **SSRF guards**: Added SSRF validation to `federatedSearch.ts` ping and search fan-out paths; SOAR `api_call` and webhook URLs were already guarded
- **Mass-assignment fix**: PATCH `/entity-profiling-configs/:id` now uses an explicit field whitelist instead of spreading `req.body` directly into the DB update

**Data integrity fixes**
- **Dual-write loss (Critical)**: `batchLogWriter.ts` — when ClickHouse succeeds but PostgreSQL metadata fails, the batch is now requeued with `_pgOnly: true` so metadata is never silently lost
- **Cold storage compression (Critical)**: NDJSON files exported to cold tier were written uncompressed to `.ndjson.gz` keys, causing decompression failures on retrieval; now correctly gzip-compressed
- **Cold→frozen migration (Critical)**: When using a single bucket for both cold and frozen tiers, the object key was being renamed in the DB without moving the file; objects are now only relabeled in-place
- **S3/GCS/MinIO writes (Critical)**: `storageTieringEngine` was calling the wrong method for remote bucket writes, silently falling back to local storage and then deleting the source rows; now uses `putRawObject()`
- **Attack-path orphans**: `causalityEngine.ts` — attack path INSERT is now inside the same transaction as nodes/edges; previously a node/edge failure left an orphan path row
- **Alert number race**: Removed non-atomic `getNextAlertNumber()` (SELECT max()+1); `alertNumber` is a PostgreSQL `serial` column and is assigned atomically

**Concurrency fixes**
- **SOAR concurrent limit**: Per-playbook concurrent execution limit check (COUNT) + INSERT now happen inside a single advisory-locked transaction, eliminating the TOCTOU race
- **SOAR dedup**: Advisory lock now covers row insertion so the dedup guarantee holds across commit
- **SOAR cooldown**: Cooldown re-read from DB inside the advisory transaction; burst triggers can no longer all pass a stale cached `lastExecutedAt`
- **UEBA dedup**: Anomaly SELECT-check + INSERT now under per-tenant advisory lock to prevent concurrent workers from both seeing empty dupSet
- **UEBA risk score**: Risk score updates now use `SET risk_score = LEAST(100, COALESCE(risk_score,0)+delta)` SQL expression — eliminates non-atomic read-modify-write loss under concurrency

**Scheduling fixes**
- **Saved search cron**: Parser now handles daily (`0 H * * *`) and weekly (`0 H * * D`) patterns; previously only `*/N` and hourly were recognized
- **Scheduler overlap**: `savedSearches.ts` and `storageTieringEngine.ts` schedulers now use in-flight guards to prevent concurrent cycle overlap
- **Report scheduler stub**: Scheduled and on-demand reports now actually invoke `generateReport()` — the scheduler was previously a no-op that only updated `last_run_at`

**Performance (N+1 elimination)**
- `retentionEngine.ts`: Pre-fetch all tenant policies in one `inArray` query
- `ollamaDiscovery.ts`: Batch-check existing models with `inArray` before inserting
- `artifactLifecycle.ts`: Parallel batch-update offense links via `Promise.all`
- `routes/productionSiem.ts`: MITRE technique queries now select only required columns with `LIMIT 5000`

**Other fixes**
- `netflowCollector.ts`: Flows received before tenant ID resolves are now dropped rather than written with `tenant_id=null`
- `index.ts`: Added `wsManager.shutdown()` and `stopIngestForwarder()` to graceful shutdown
- `logGate.ts`: Added hard-eviction to dedup LRU map when TTL sweep doesn't free enough entries

### v1.2.0 (2026-05-22)

**Installer hardening — Ubuntu 24.04 production-ready**
- **INST-001 (Critical)**: `log()` helper now defined before first use — raw installer no longer exits 127 on Ubuntu 24.04
- **INST-002**: TimescaleDB package version is auto-detected from the running PostgreSQL major version (`timescaledb-2-postgresql-{N}`) instead of being hardcoded to `-16`
- **INST-003**: Database credential smoke test after `setup_database()` — auto-repairs missing `GRANT` privileges and retries before writing `.env`
- **Hostname resolution**: `_ensure_hostname_resolves()` adds the server hostname to `/etc/hosts` early in startup, eliminating `sudo: unable to resolve host` noise
- **Nginx verification**: Post-config curl retry loop (5 attempts, 2s sleep) confirms port 80 is responding; prints a clear warning with diagnostic command if not
- **Better install summary**: Final banner prints both loopback (`127.0.0.1:5000`) and network IP; live backend curl health-check confirms the app is up before the installer exits

**Server reliability fixes**
- **DDL race condition (High)**: `scheduled_reports`, `data_export_webhooks`, and `threat_hunts` tables were being created by all 6 cluster workers simultaneously on startup, causing PostgreSQL DDL lock conflicts. All three `CREATE TABLE IF NOT EXISTS` calls are now gated behind `workerId() <= 1` (runs on first worker or single-process mode only)
- **Duplicate scheduler init**: `initReportScheduler()` was called both from `routes.ts` (all workers) and `index.ts` (worker 1 only). Removed the unguarded duplicate; worker-1-only call remains
- **Health endpoint liveness vs. readiness (High)**: `/api/health` previously returned `status: healthy` even when feature modules failed to initialize. The response now includes a `modules` object — `reportScheduler`, `dataExport`, and `threatHunting` each show `"ready"` or `"degraded"` based on whether their backing tables are present

**UI fix**
- **UI-001**: Authenticated users navigating to `/login` now redirect immediately to `/` instead of rendering a 404 "Page Not Found" screen

### v1.1.0 (2026-05-21)

**SOAR Visual Canvas (Tier 1)**
- Drag-and-drop playbook builder powered by @xyflow/react — four custom node types: Trigger (cyan), Action (blue), Condition (diamond/amber), End (emerald)
- Auto-layout with `buildPlaybookGraph()` converter; properties panel on node click; List ↔ Visual mode toggle

**Auto Case Management (Tier 2)**
- `autoCreateCaseForOffense()` — idempotent auto-case creation on high/critical offense creation or severity escalation, called from every automated offense creator (correlation pipeline, alert stitching, UEBA/BLADE, AI batch) as well as manual escalation
- SLA wired automatically: critical → P1 due in 4h, high → P2 due in 24h; duplicate check prevents double-creation
- Case ↔ SOAR linkage: playbook executions carry a `case_id` (resolved from the trigger entity at every insert point, alert → offense → case included), terminal outcomes are written to the case timeline as engine-only `playbook_run` activities, `GET /api/cases/:id/soar` lists a case's runs, and a `create_case` SOAR action opens the case from inside a playbook

**MSSP Co-Branding (Tier 2)**
- Per-tenant logo, name, primary/accent CSS variables, and custom CSS applied at runtime via `/api/branding`
- `/branding` settings page with live preview panel; Paintbrush nav entry for admins
- The **"Powered by ExSIEM"** mark is not removable: it is rendered in the sidebar for every role, branded or not, and the browser checks it is really visible whenever the tenant CSS, the route, the window or the sidebar changes — CSS that hides it is removed. `POST /api/branding` refuses CSS that names the mark with a 400

**Asset Risk Scoring Engine (Tier 2)**
- Formula: `criticalityWeight × alertScore × exposureMultiplier`, normalized 0–100
- Public IPs get 2× exposure multiplier; scores refresh every 15 minutes; `GET /api/assets/risk-summary` returns top-10 highest-risk assets

**ExQL True LRU Cache (Tier 3)**
- Parse cache upgraded from FIFO to true LRU using Map delete-and-reinsert on hit; 26× speedup confirmed on cache hits

**Bug fixes**
- `incidentNarrativeEngine`: Drizzle ORM column reference in raw SQL template fixed (`offense_notes.tags` not `${offenseNotes.tags}`)
- `edrCollectors`: All 7 pollers returned stale cursor on empty result → infinite re-poll; fixed to advance cursor to `NOW()`
- `timescaledbSetup`: `INTERVAL ${days}` → `INTERVAL '${days} days'` (PostgreSQL syntax error)
- `routes.ts`: Added missing `GET /api/edr-collectors/:id` route (SPA catch-all was returning HTML instead of JSON)

### v0.9.0 (2026-05-14)

**ExQL v3.3 — 50 virtual sources, 30+ shortcuts, full English natural language queries**
- **50 virtual sources**: type the attack type or platform name directly — `ssh`, `rdp`, `smb`, `ldap`, `kerberos`, `aws`, `azure`, `gcp`, `o365`, `powershell`, `registry`, `wmi`, `scheduled_tasks`, `tor`, `honeypot`, `bruteforce`, `lateral`, `exfil`, `c2`, `ransomware`, `exploit`, `scanning`, `blocked`, `failed`, `privileged`, `admin`, `compliance`, `mobile`, `ot`, `devops`, `chat`, `backup`, `supply_chain`, and more
- **30+ field shortcuts**: `host:` `src:` `dst:` `hash:` `file:` `cmd:` `url:` `status:` `method:` `cve:` `family:` `verdict:` `agent:` `sensor:` `tactic:` `technique:` `mitre:` `alert:` `offense:` `bytes:` `since:` `before:`
- **Standalone severity/action shortcuts**: `high:` `med:` `low:` `crit:` `warn:` `error:` `blocked:` `failed:` `allowed:` `denied:` `success:` — no value needed
- **Full expression evaluator**: `eval` pipe now supports `if()`, `case()`, `cidrmatch()`, math, string ops, `age_minutes()`, `strftime()`, multi-value functions and 80+ built-in functions
- **6 new pipes**: `transaction` (session grouping), `sequence` (ordered event patterns), `makeresults` (test data), `multisort` (multi-field sort), `multistats` (multiple aggregates × multiple group keys), `join`
- **No schema knowledge needed**: queries read like plain English — `lateral user:admin last 7d | count by sourceIp | head 10`

**ExQL v3.2 — expression evaluator and session analytics**
- Full recursive-descent expression parser wired into `eval` pipe
- `transaction by field maxspan=5m` — group events into sessions with duration/count
- `sequence [field=value] [field2=val2]` — find ordered multi-step attack patterns
- `multistats count, avg(threatScore) by source, category` — multi-dimensional aggregation

**ExQL v3.1 — 26 virtual sources and 19 new pipes**
- Virtual sources for WAF, DLP, vuln scanners, containers, Windows/Sysmon, Linux, NetFlow, IAM, audit, CDN, API gateway, OSQuery
- Pipes: `streamstats`, `eventstats`, `mvexpand`, `rex`, `delta`, `accum`, `addtotals`, `transpose`, `ioclookup`, `bin`, `replace`, `coalesce`, `concatv`, `split`, `urldecode`, `base64decode`, `len`, `risk`, `lookup`
- 185 example queries across 36 categories

### v0.8.4 (2026-05-10)

**ExQL v2.0 — comprehensive query language expansion**
- **5 new queryable sources**: `assets`/`network`, `rules`/`correlations`, `users`, `playbooks`, `agents` — all with tenant isolation and field whitelisting
- **9 new shortcuts**: `cve:CVE-2024-XXX`, `proto:tcp`, `severity:critical`, `category:malware`, `action:block`, `app:nginx`, `net:10.0.0.0/24` (CIDR), `today`, `yesterday`, `this week`, `this month`
- **10 new pipe commands**: `rare N field` (least-frequent), `sample N` (random), `timechart span=1h count`, `fillnull value=X`, `fields - f1 f2` (exclude), `limit N` (alias for head), `extract "regex" from field as name`, `format json|csv`, `rare` aggregation in all sources
- **44 example queries** organized into 8 categories (Threat Hunting, Incident Response, User Behavior, Network Analysis, Detection Engineering, IOC/Threat Intel, Infrastructure, Compliance)
- **Security hardening**: users source never returns `passwordHash`, `mfaSecret`, `backupCodes`; agents source never returns `apiKey` or `apiKeyHash`

**ExQL Explorer UI — complete redesign**
- Dark navy design language matching the rest of the platform
- Query template library organized by category with icons, click-to-load, copy button
- Row click → expand full JSON record with copy-to-clipboard
- CSV and JSON export buttons
- Aggregation results: color-coded multi-bar charts with percentage labels
- Query history: 30 entries, re-run or load without running, clear all
- Improved result table: severity/status cells auto-badged, overflow count, "showing N of total" footer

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

**ExSIEM** is published by **Stump Industries, LLC**.
`Copyright (C) 2019-2026 Stump Industries, LLC`

ExSIEM is **free and open source** under the **GNU General Public License v2.0**
([LICENSE](LICENSE)). You may run, study, modify, and redistribute the whole
product under the GPLv2, with no "enterprise-only" code and no feature gating
(see [LICENSING.md](LICENSING.md)).

Development is funded through **optional** paid offerings — managed hosting
(**ExSIEM Cloud**) and the **ExSIEM ULA** ([ULA.md](ULA.md)), a dual-licensing
agreement carrying MSSP rights, support and a limited warranty. Both are offered
alongside the software and never change or restrict the GPLv2 license of the
code: multi-tenant and MSSP use remain free to every GPLv2 user, and no key is
ever required. See [LICENSING.md](LICENSING.md) for the two tracks side by side.

On first use the app shows a short **Free Software Notice** (GPLv2 + no-warranty
disclaimer, plus a pointer to the optional ULA — accepting it does not enter you
into that agreement). Contributions are accepted under the GPLv2 — see
[CONTRIBUTING.md](CONTRIBUTING.md).

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports and PRs welcome at https://github.com/ExSIEM/ExSIEM-fixed/issues.

---

<sub>ExSIEM — a Stump Industries, LLC product. Copyright (C) 2019-2026 Stump Industries, LLC. Free software under the GNU GPL v2.</sub>
