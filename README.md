# ExSIEM — Open Source SIEM Platform

> **No license key needed — ever.** ExSIEM is AGPLv3 free software with no
> feature gating: every feature works in production on a bare install, from
> source, Docker, or `install.sh`. Register your admin account at `/register`
> and go. The only key ExSIEM issues is an **optional** support-access grant —
> short-lived, unlocking nothing — see [§ Licensing](#licensing) below. (The
> `EXSIEM-SUPPORT-ARKUS626` key referenced in earlier README drafts is **no
> longer accepted** — the license system was refactored to Ed25519-signed
> tokens (`EXS2-…`) and no hardcoded support key exists in the code any more.)

**Version 2.1406.0** | Free & Open Source | Enterprise-Grade Security | **3,499 Log Parsers · 1,143 Detection Rules · 42 Endpoint Agent Rules · 52 SOAR Playbooks** | **[Benchmarks](BENCHMARKS.md)**

> **The ExSIEM beta is open to everyone.** Install it straight from this repository
> ([Quick Start](#quick-start)); no sign-up, invitation or key. To join the beta
> community, sign in with GitHub at **[exsiem.com/community](https://exsiem.com/community)**:
> a step-by-step install guide, tutorials and videos you can comment on, a test plan, and a
> call every two weeks with the maintainer. Help, troubleshooting and upgrade steps:
> **[exsiem.com/support](https://exsiem.com/support)**. Watch the
> [demo](https://exsiem.com/#demo). Bugs and feature requests go to
> [GitHub Issues](https://github.com/ExSIEM/ExSIEM/issues).

ExSIEM (**Extended SIEM**) is a **free, open-source (AGPLv3) SIEM** built on the architecture the next
generation of security platforms is converging on: **storage decoupled from
compute**, with hot search in PostgreSQL, a ClickHouse long-range tier, and a
columnar Parquet cold tier on S3-compatible object storage — so keeping **years
of searchable logs costs dollars, not licenses**. Your logs stay yours: the cold tier
[exports as open, Hive-partitioned Parquet](docs/OPEN_ARCHIVE_FORMAT.md) that DuckDB,
Trino, Spark or Athena read without ExSIEM. No feature gates, no ingest
pricing, no license key.

**The receipts** ([full methodology + honesty caveats](BENCHMARKS.md), reproducible with one command):

| | Measured |
|---|---|
| Sustained ingest (one node, 4-vCPU container sharing its box with PostgreSQL, zero loss verified) | **7,363 events/s** (~640M events/day; the 2.583.0 VM measured 19,025 — different hardware, see BENCHMARKS.md) |
| Cold-tier footprint (encrypted Parquet, BROTLI) | **41.5 bytes/event · 17.6× compression** |
| Cost of retaining **1 billion events for a month** (S3 list price) | **$0.95** (Glacier IR: $0.17) |
| 95-day investigation across all three tiers (download + decrypt + merge) | **458–661 ms p50** |
| Recent-window search | **15 ms p50** |
| Plain-English log search, 500,000 events over 7 days (2-core VM) | **4–100 ms** for a question that names an address, a level or a count; ~0.5 s for a bare user name; **~3.6 s for a bare word across the whole week** — a bare word is searched across the whole event, and the cost grows with the window |
| Parse + normalise one log line (single thread, 2-core VM, warm) | **27–40 µs** for sshd, RFC 5424, CEF, Apache and key=value firewall lines · 54–56 µs for a JSON application log · ~120 µs for a line no parser claims — about 2× and 7× faster than 2.1392.0 on the same box; writing the row still costs more (83–108 µs) |
| Detection latency, event in → alert queryable (unloaded) | **13.7 ms p50 · 21.6 ms p95**, 150/150 detected |
| Single-event false positives over a benign day | **0.00 %** over 105,100 events, 1,307 rules loaded; threshold rules: 0 of 214 fire |
| 50 analysts working the case queue at once (humanlike pace, 4 vCPU shared with PostgreSQL) | 25 analysts open a case in **28 ms p50 / 81 ms p95**, 50 in 201 / 481 ms; 0 errors; 50 simultaneous "Take next" → 50 distinct cases. The per-tenant API quota that capped this at ~40 analysts is skipped on single-organisation installs and defaults to 10,000/min where tenants share a server |

Writing a spec sheet or an SLA from these? [docs/WHAT-TO-PROMISE.md](docs/WHAT-TO-PROMISE.md)
says which of them are properties you can promise on any hardware, which are floors measured
on a weaker box than yours, and what to measure before quoting anything about a GPU.

Senders arriving in bursts? `SYSLOG_STAGING_TABLE=true` switches batch ingest to an
index-free staging table with a background drain. The staging table is
write-ahead logged, so a database crash loses nothing that was accepted. It
absorbs bursts — COPY accepted 45–54k rows/s into staging against 11–12k
direct on one 2-core host — and does not raise the sustained ceiling
(see `docs/CONFIGURATION.md` → "High-Throughput Ingest" for the contract).

Message search is a substring match, which PostgreSQL only serves quickly from a trigram index — and that index roughly doubles the cost of every insert. So it is **off by default**: set `ENABLE_TRGM_INDEXES=true` when analysts search for rare strings across a large table and ingest has headroom ([measurements](docs/CONFIGURATION.md#text-search-indexes-on-the-log-table)).

A **bare word** — `dropper.exe`, a host name, with no field in front of it — is matched against the whole event: the message, every column, the raw record and the normalized document. No column index can answer that, so ExSIEM keeps one index over the whole event's text: a rare word is found in 8–31 ms among half a million events, where reading every event in the time range took about eight seconds — and it finds exactly the same events. **It is on by default.** What it costs: every insert takes about twice as long, and the index is about 39 % of the log table's size on the database server. Stored events are never at stake either way. `ENABLE_KEYWORD_SEARCH_INDEX=false` turns it off (an index already built is left in place — nothing is dropped unasked). One case is asked first rather than done: on an install whose log table is **already larger than 20 GB** (`KEYWORD_SEARCH_INDEX_AUTO_MAX_GB`) the index is not built on upgrade, because the build needs roughly 40 % of that size in free disk and a full database disk stops ingest — the log says how much room it needs, and `ENABLE_KEYWORD_SEARCH_INDEX=true` builds it, without blocking writes, once there is room ([measurements](docs/CONFIGURATION.md#text-search-indexes-on-the-log-table)).

**In the box:** 3,499 log parsers · 1,143 detection rules mapped to MITRE ATT&CK
(1,070 out-of-box · 42 cloud · 31 AI/MCP), of which **1,128 are enabled on a fresh
install** — 15 ship switched off because they need tuning to your environment
before they are anything but noise · plus 42 endpoint agent rules ·
52 SOAR playbooks with a visual builder · 1,068 built-in data fields aligned to
Elastic ECS with Splunk CIM cross-mappings, all queryable in ExQL · **ExNorm**, the
normalized data model — `ip_src`, `src_ip`, `SourceAddress` and `sourceIp` all mean
`source.ip` to search, to the rule engine and at ingest, because one model says so
(see [docs/EXNORM.md](docs/EXNORM.md)) · named
**reference sets** (allow/deny/watch lists) that correlation rules test with
`in_referenceset` / `not_in_referenceset`, ExQL queries with the same operators
(`sourceIp in_referenceset "Known scanners"`), and the **Reference Sets** tab of IOC Management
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
when no model is configured); the built-in dashboards are three screens in the
**DASHBOARD HUB** sidebar section — Dashboard Hub, Executive & Metrics, Operations —
each offered once, as a tab, and every sidebar section collapses to keep the menu short · multi-tenancy with per-tenant isolation · **per-tenant SAML/OIDC SSO**, connected by
name — Microsoft Entra ID, Google Workspace, Okta — on **Sign-in & Access → SSO**, which puts
a "Sign in with …" button on the login page —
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
per-tenant role ceiling (a superadmin switches it on from the Single sign-on page; see
[docs/USER_MANAGEMENT_GUIDE.md](docs/USER_MANAGEMENT_GUIDE.md#scim-provisioning-okta--entra-id)) ·
Sigma import **and export** (a rule leaves as portable Sigma YAML with a lossless native block, so a library can live in git and come back exactly), and [detection as code](docs/DETECTION_AS_CODE.md): a repository of rules is planned and applied from CI, each rule's own example log lines checked by the engine's evaluator before it deploys · every rule edit, disable, delete and engine auto-disable is an immutable **version** with a field diff and an actor, restorable from the rule list (a deleted rule comes back under its original id) · AES-256-GCM encryption at rest · a 1,609-invariant
security-regression gate run on every change.

**Ingest surfaces:** syslog (UDP/TCP — there is no syslog-over-TLS listener; Beats over TLS is the encrypted transport — TCP newline-framed or RFC 6587 octet-counted, as syslog-ng's `syslog()` driver and rsyslog's `octet-counted` framing send — with log sources auto-discovered on a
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

**Threat intelligence you don't have to assemble:** 20 free public feeds ship as a
catalogue — botnet C2 (abuse.ch Feodo, SSLBL), malware distribution (URLhaus,
ThreatFox), attacker reputation (Blocklist.de, CINS, Emerging Threats), hijacked
networks (Spamhaus DROP, FireHOL), phishing (OpenPhish, Phishing Army), OSINT
(DigitalSide, Botvrij) and agentic attack frameworks (ThreatDefence: addresses,
domains, URLs and file hashes) — with eight enabled on a fresh install across five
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

**Build it by hand or describe it:** every kind of content has both ways in.
Correlation rules, parsers, playbooks and dashboards already could be written
from a sentence; detection rules, suppression rules, Sigma rules, file-scan
rules, log pipeline rules, agent detection rules, scheduled reports and saved
searches now have a **Describe it** button beside their form too. A description
becomes a draft *in that form* — nothing is saved until you read it and press
the page's own Save, which runs the same checks as a rule typed by hand. The
draft is rebuilt from the choices the form offers, so a field, operator or
action the engine does not have cannot reach it, and what Save would refuse is
listed before you open the form. Two kinds can cost data and say so every time:
a suppression draft states that it hides alerts and lapses in 30 days unless you
ask otherwise, and a pipeline draft that drops or samples logs states that those
logs cannot be recovered — one with nothing to match (every log) is refused as a
draft. A scheduled report is only ever addressed to mailboxes you typed. Saved
searches are written by the same translator as Ask AI, so they work with no
model assigned; the others need a model on *Rule Generation* (Settings → AI
Models → Task Assignments).

**Search by the clock:** a log search can ask about the time of day and the day
of the week, not only a span of dates — `hour:22-6` (wraps midnight),
`hour:9-17`, `day:weekend`, `day:mon-fri`, and their `NOT` forms.
`hour:business` and `hour:off` use the tenant's own business hours, days and
time zone from its SLA settings (09:00–17:00 Monday to Friday, UTC, when it has
none), and `tz:America/New_York` names another clock. The result says which
clock was used whenever the search did not name one, and says so when a day
filter names days the search's date range does not contain ("on weekends" over
the last 24 hours, asked on a Wednesday). In plain English: "logins
outside business hours", "RDP sessions on weekends", "VPN connections between
10pm and 6am" — phrases the translator used to drop, searching the whole day
without saying so. The same definition runs on every storage tier, daylight
saving included; a value that cannot be read is an error, never the whole day.

**Tenant Health — which customers need a look this morning:** a scheduled
report type (Reports → Scheduled Reports → *Tenant Health*) that puts this
tenant and every tenant below it on one page, the ones that need attention
first with the reason beside each: logs dropped, no logs in a day, a log source
that sent nothing for over an hour (named), log volume down more than 80% on the
day before, a critical offense open. It is e-mailed on the schedule and to the
people the report names — the subject line carries the verdict ("3 tenants of
41 need attention", or "all 41 tenants healthy") and the body names who and why,
so nobody has to open the attachment to learn that all is well — so an MSSP hears that a customer's firewall went quiet
from its own morning mail rather than from the customer. It reads what is
already kept — source last-seen times, the ingest ledger, open offenses — and if
any of those cannot be read the report is withheld, never sent as "all healthy".
Run for a customer tenant, it covers that tenant alone.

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
from **blind** (a rule exists but its telemetry is not arriving) and, among the
covered, *seen to work* from **never observed to fire** (each shipped rule's
verdict against real vendor records ships with the product), and exports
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
| [V17_SECURITY_DEFECT_SWEEP.md](docs/audits/V17_SECURITY_DEFECT_SWEEP.md) | Six-surface internal sweep (September 2026): LDAP broken in production by an ESM interop trap, SSRF/port-scan test endpoints, ingest DoS bounds and auth-before-body, boot-time master-key strength, atomic MFA backup codes, plus what was reviewed and found clean |
| [V16_AUDIT_REMEDIATION.md](docs/audits/V16_AUDIT_REMEDIATION.md) | External codebase scan (September 2026): whole-file backup encryption (format 4.0), 16-byte AES-GCM tags everywhere, dependency advisories, proxy/HSTS/lint hardening, native add-on builds |
| [V15_AUDIT_REMEDIATION.md](docs/audits/V15_AUDIT_REMEDIATION.md) · [V14](docs/audits/V14_AUDIT_REMEDIATION.md) · [V13](docs/audits/V13_AUDIT_REMEDIATION.md) · [V12](docs/audits/V12_AUDIT_TRIAGE.md) · [V11](docs/audits/V11_AUDIT_TRIAGE.md) · [B50](docs/audits/B50_AUDIT_REMEDIATION.md) | Earlier SOC-acceptance and build audits, same method |
| [CHANGELOG.md](CHANGELOG.md) | Every release, every root cause |

## Quick Start

**Just want to look around?** From a clone on any machine with Docker,
`bash scripts/quickstart.sh try` opens a populated console in one command —
[the Docker trial](#just-want-to-look-around-the-docker-trial), below.

**Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS — or Red Hat Enterprise Linux, Rocky Linux or AlmaLinux 9 or 10** (installs and configures everything, including PostgreSQL, and serves HTTPS from the first boot; [the full supported list](#supported-installations); [what differs on the RHEL family](#install-on-red-hat-enterprise-linux-rocky-linux-and-almalinux)). Install from a clone — you can read what you are about to run as root, and the installer runs from the clone and needs nothing else from GitHub:

```bash
git clone https://github.com/ExSIEM/ExSIEM.git && cd ExSIEM
sudo bash install.sh --tls-self-signed
```

Or as one command — the piped installer finds no source tree, so it clones `main` from GitHub first and installs from that clone, the same way as from your own:

```bash
curl -fsSL https://raw.githubusercontent.com/ExSIEM/ExSIEM/main/install.sh | sudo bash -s -- --tls-self-signed
```

It asks on your terminal which kind of node this is (Enter for a standalone server, or give `--mode`); with no terminal at all, as under cloud-init, it installs a standalone server and says so. That exact line is run on a fresh Ubuntu 24.04 and a fresh Rocky Linux 10 virtual machine after every change to the installer, with nothing else on the host, and the server it builds must answer through the firewall ([Installer one-liner](.github/workflows/installer-one-liner.yml)).

On a freshly booted Ubuntu or Debian server the installer may pause at a package
step while the system's automatic updates hold the package lock; it waits for
them rather than failing ([details](GETTING_STARTED.md#the-installer-pauses-at-a-package-step-on-a-fresh-server)).
It creates the database as UTF8 whatever the server's locale, so a search for
accented or non-Latin text matches it in any case; System Health warns about an
older install whose database is not ([moving it](DEPLOYMENT.md#database-encoding)).

`--tls-self-signed` generates a certificate so the first admin's password never
crosses the network in clear; replace it later from **System → Certificates**
(paste your own, have your CA sign a request generated there, or issue one from
ExSIEM's internal CA), or pass `--tls-cert`/`--tls-key` with your own. The installer will
not run a standalone or manager install without a transport choice — plain HTTP
exists only as `--allow-plaintext`, for a lab. Its own scratch files go in a
private directory under `/tmp`, or under a `TMPDIR` only root can change: a
`TMPDIR` that `sudo -E` or `su` carried in from an account that owns or can write
it is ignored, with a warning, because that account could swap the directory
root writes into ([details](docs/CONFIGURATION.md#the-installers-scratch-directory-and-tmpdir)).

#### Just want to look around? The Docker trial

On any machine with Docker:

```bash
git clone https://github.com/ExSIEM/ExSIEM.git && cd ExSIEM
bash scripts/quickstart.sh try
```

It builds and starts ExSIEM (the first build takes a few minutes), creates an
admin account, loads demo data — simulated attacks run through the real parsers,
correlation rules and offense engine, so the console opens with alerts, offenses
and cases to explore — and prints the address and password
([scripts/trial-setup.sh](scripts/trial-setup.sh) is what it does after the
stack is up). It binds to `127.0.0.1` and is a lab, not a deployment;
`bash scripts/quickstart.sh destroy` removes it, data included. The whole path
is run on every change by [Docker trial](.github/workflows/docker-trial.yml).

**Docker Compose** (any host with Docker — generates secrets for you):

```bash
git clone https://github.com/ExSIEM/ExSIEM.git && cd ExSIEM
bash scripts/quickstart.sh        # writes .env with fresh secrets, then: docker compose up -d --build
```

(`bash scripts/quickstart.sh try` does the same, then creates the admin and loads demo data — the Docker trial above.)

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

**Linking the database and keeping it current.** A superadmin links a MaxMind account
(GeoLite2 is free) under **System → Health → IP geolocation**: account ID, license key,
*Test the license*, *Sync now*. From then on ExSIEM refreshes it itself — when the
database is a week old (`GEOIP_AUTO_SYNC_DAYS`) it asks MaxMind whether a newer one
exists and downloads only if so. It used to be loaded once and never again, with no
screen to load it from. System Health warns when the database is 45 days old or a sync
failed. A server with no internet access loads the archive from a file
(`GEOIP_IMPORT_DIR`) and is told its age the same way.

More: **[full Ubuntu / multi-node install](#install-on-ubuntu)** (manager/ingest/DB
roles, air-gapped mode, TLS) · **[Kubernetes with Helm](DEPLOYMENT.md#kubernetes-helm)**
(`deploy/helm/exsiem` — bring your own PostgreSQL; the three secrets, `PUBLIC_BASE_URL`,
the web-push key pair and the data volume are what you must decide; each replica spools
accepted events under its own name on that volume — `EXSIEM_SPOOL_OWNER`, set by the chart — so
two pods never deliver the same spooled events, and a pod that is gone has its backlog adopted by one that is running) · **[Development setup](#development-setup)** ·
**[Benchmarks](BENCHMARKS.md)** · **[What you can promise](docs/WHAT-TO-PROMISE.md)** (which
figures transfer to your hardware, which to measure first) ·
**[Become a design partner](docs/DESIGN-PARTNERS.md)** · **[Changelog](CHANGELOG.md)**

---

> **Latest (2.1406.0)** — **Back into a locked-out admin account, and certificates handled in one place.** New `sudo exsiem-reset-password <email>` (Docker: `docker compose exec exsiem exsiem-reset-password <email>`) resets one local account's password from the server's shell when nobody can sign in: the app's own password rules, lockout cleared, old sessions signed out, an audit event written, nothing restarted, log ingestion untouched; `exsiem-update` adds it to existing servers. **System → Certificates** creates an internal CA, issues or installs the HTTPS certificate — including a free **Let's Encrypt** certificate renewed automatically — and signs the Windows agent installers, and a new maintenance check warns 90 days before the internal CA expires and 30 before the signing certificate does. Also in this release: a **Log Simulator** tab that sends test logs from the browser, a one-command Docker trial (`bash scripts/quickstart.sh try`) that opens on a populated console, post-quantum TLS (X25519MLKEM768) across the server and the Windows agent, the README's one-line installer fixed and now tested on fresh Ubuntu and Rocky hosts, and ExSIEM relicensed to AGPL-3.0-only.

> **2.1405.0** — **Round three: everything still fixable here, fixed — and the gates that had stopped giving verdicts give them again.** Two tenant-admin boundaries closed: a local storage path must sit inside the tenant's own storage area (checked when saved and on every use), and routes that act on deployment-wide state — log cleanup and integrity, maintenance checks, GeoIP, installing an AI model into the shared Ollama, LDAP sync — are superadmin-only. A new `exsiem-recovery` backs up and restores a whole deployment (database, cold archive, keys, cluster TLS), encrypted and manifest-checked, verifying a staging copy before it replaces anything. Semgrep's 287 sites are triaged in `docs/SEMGREP_TRIAGE.md`; four ReDoS paths, raw bidi characters and a dev-server crash on a refused path are fixed. The dependency graph is down to one unpatchable Low (vite 6.4.5, puppeteer 25). launchd and Windows-task agents adopt the rollback bootstrap, and the MSI's task argument is quoted. The lint and comment-only gates finish again — and the lint gate's first verdict caught 13 findings the 2.1403.0/2.1404.0 work had added, now cleared.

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

<!-- release-history-pointer -->
Earlier releases: **[docs/RELEASE_HISTORY.md](docs/RELEASE_HISTORY.md)** holds every earlier release banner, most recent first, and **[CHANGELOG.md](CHANGELOG.md)** the full notes.

ExSIEM is a **free and open-source** (AGPLv3) Security Information and Event Management platform — run, modify, and redistribute it freely, with optional managed hosting and support available for teams that want them (see [§ License](#license)). It runs on anything from a single laptop to a multi-node cluster; the measured throughput of each configuration, with the hardware named, is in [BENCHMARKS.md](BENCHMARKS.md).

---

## Supported installations

`install.sh` supports exactly the systems in this table. It is a list, not a floor: anything else — an interim Ubuntu release, release 8 of the RHEL family, CentOS Stream, Oracle Linux, Amazon Linux, Fedora, Debian — is refused at the first check, before the host is touched.

| | Ubuntu | Red Hat Enterprise Linux · Rocky Linux · AlmaLinux |
|---|---|---|
| **Releases** | 22.04 LTS, 24.04 LTS, 26.04 LTS | 9 and 10 (every point release of each) |
| **Install command** | `sudo bash install.sh --tls-self-signed` | the same |
| **Packages** | `apt` | `dnf`, from the distribution's own BaseOS and AppStream — no third-party repository is added |
| **Node.js 22.20+** | NodeSource's signed apt repository; falls back to Snap, then a checksummed nodejs.org build | the distribution's package (the `nodejs:22` module stream on 9, the default on 10); falls back to the checksummed nodejs.org build |
| **Post-quantum HTTPS** — whether browser traffic recorded today stays safe from future quantum decryption (hybrid X25519MLKEM768 key exchange; measured on the installer test VMs) | **26.04: yes.** 22.04 and 24.04: no — their OpenSSL 3.0 cannot offer it | **10: yes.** 9: not by default — OpenSSL 3.5 supports it, but the RHEL 9 crypto policy does not offer it; `update-crypto-policies --set DEFAULT:PQ` does, host-wide, and the installer prints that command for you to run |
| **PostgreSQL** | the release's own: 14 on 22.04, 16 on 24.04, 18 on 26.04 | 16 (the `postgresql:16` module stream on 9, the default on 10), cluster in `/var/lib/pgsql/data` |
| **TimescaleDB** | attempted, optional | not installed |
| **nginx site** | `/etc/nginx/sites-available/exsiem`, linked in `sites-enabled` | the same file, linked as `/etc/nginx/conf.d/exsiem.conf` |
| **Firewall** | ufw, if it is active | firewalld, if it is running |
| **SELinux** | not applicable | stays **enforcing**; one boolean is set |
| **Scheduler** | `cron` | `crond` |
| **Per-agent Windows MSI** | `msitools` is installed for you | needs `msitools` from EPEL, which the installer does not enable; without it the Agents page offers the PowerShell installer |
| **How the install is checked** | every change to the installer boots Canonical's own cloud images for 22.04, 24.04 and 26.04 with ufw active, and installs, reboots, re-installs, updates and uninstalls on each ([Installer on Ubuntu](.github/workflows/installer-ubuntu.yml)) | every change to the installer boots AlmaLinux 9 and 10 and Rocky Linux 9 and 10 virtual machines with SELinux enforcing and firewalld running, and installs, reboots, re-installs, updates and uninstalls on each ([Installer on RHEL](.github/workflows/installer-rhel.yml)) |

For browser traffic protected against future quantum decryption, choose **Ubuntu 26.04** or **release 10 of the RHEL family**. On every supported system the ExSIEM server's own TLS — the Beats receiver and every outbound connection — is post-quantum already, because Node.js 22.20+ brings its own OpenSSL 3.5. The installer prints which key exchange browsers get; the per-component detail is in [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md).

**What the host needs, on either family**

- `sudo`/root, and internet access to the distribution's package repositories and the npm registry (or `--offline` with everything pre-installed).
- **Disk:** 10 GB free — the installer stops below that.
- **Memory:** the installer warns below 2 GB. The build sets its own 2 GB JavaScript heap rather than taking Node's guess from the host (on a 2 GB machine that guess was too small and a first install could stop with `Reached heap limit`). Plan for more than it takes to *run*: `exsiem-update` builds the new release while the old one keeps serving, and needs 3 GB of available memory plus free swap to do it; it checks first and refuses, changing nothing, when that is not there. **Give a host with less than 8 GB of RAM a few GB of swap** (see [Updating ExSIEM](#updating-exsiem)).
- **Workers:** on a host with two or more cores the service runs one process per core (up to 8) — the first answers the API, the rest receive logs. A worker that dies, hangs or is stopped is replaced in its slot within seconds, and the workers that receive logs start as soon as the API worker is listening. Exercised on a running server in CI (`tests/a-node-heals-itself-live.test.ts`). What it cannot do: lines a worker had accepted but not yet written are lost if that worker is killed outright (`SIGKILL`, the kernel's out-of-memory killer) — 2 or 3 of 300 in the test's stream; a clean stop loses none.
- **Red Hat Enterprise Linux must be registered** (`subscription-manager register`) so that AppStream is reachable. On an unregistered host the installer installs Node.js, then stops at PostgreSQL and says the host is not registered — nothing is left half-configured.
- Nothing pre-installed: not PostgreSQL, not Node.js, not nginx. A minimal or cloud image is fine; the installer installs the base tools it needs first.

**Which deployment modes have been run end to end**

| Mode | Ubuntu | RHEL family |
|---|---|---|
| `standalone` (the default) | run end to end on all three releases | run end to end on all four systems above |
| `manager`, `ingest`, `database` | supported; not run end to end | the installer takes the RHEL path for these too, but they have **not** been run on a RHEL-family host; the database node's firewalld rules are tested against a recording `firewall-cmd`, not a real one |
| `--offline` | supported; not run end to end | not run on a RHEL-family host |
| `uninstall.sh` | run end to end on all three releases; `--remove-deps` has not been run | run end to end on all four systems; `--remove-deps` has not been run there |
| `exsiem-update` | run end to end on all three releases | run end to end on all four systems |

A **registered Red Hat Enterprise Linux** host has not been run end to end either — that needs a subscription. Red Hat's own Universal Base Image is run as far as an unregistered host can go; AlmaLinux and Rocky Linux are rebuilt from the same sources as Red Hat Enterprise Linux.

## Install on Ubuntu

**Prerequisites — you do NOT need to install PostgreSQL (or Node.js) yourself.** The only things required up front are:
- **Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS**, with `sudo`/root. These three releases are the whole supported Ubuntu set — no interim releases, no "or newer" — see the note below. (Red Hat Enterprise Linux, Rocky Linux and AlmaLinux 9 and 10 are supported too: [see below](#install-on-red-hat-enterprise-linux-rocky-linux-and-almalinux).)
- **Internet access** so the installer can `apt-get` its dependencies (or a configured local APT mirror on air-gapped hosts).

The installer fetches and configures **PostgreSQL** for you — it is **not** bundled in the release zip and you should **not** install it beforehand. Just extract the archive and run `install.sh`; there is no separate "download SQL" step. (The one exception is the from-source **[Development Setup](#development-setup)** path below, which runs the app directly against a database you provide — that path *does* require PostgreSQL installed and running first — 16 on 24.04, 18 on 26.04, whichever the release ships.)

**Ubuntu 22.04 / 24.04 / 26.04 LTS — fully automated, from a clone:**

```bash
git clone https://github.com/ExSIEM/ExSIEM.git && cd ExSIEM
sudo bash install.sh --tls-self-signed
```

Or as one command, which clones `main` itself:

```bash
curl -fsSL https://raw.githubusercontent.com/ExSIEM/ExSIEM/main/install.sh | sudo bash -s -- --tls-self-signed
```

Or from a downloaded copy (extract the release zip first, then run the script with `sudo` — no `chmod +x` needed when you invoke it via `bash`):
```bash
unzip ExSIEM-main.zip     # or: tar -xzf ExSIEM-main.tar.gz
cd ExSIEM-main
sudo bash install.sh --tls-self-signed      # or --tls-cert/--tls-key; --allow-plaintext is lab-only
```

Use GitHub's download **as it comes** — don't extract it and zip it up again before passing it on. GitHub's zip is already compressed, so re-packing saves almost nothing, and a re-pack that stops part-way leaves a zip that opens fine but is missing files: the 2.1399.0 copy an assessor received was GitHub's complete zip re-packed, with 563 of its 2,701 files gone (`tools/`, `tsconfig.json`, `uninstall.sh` among them). Before you send or install from a zip, `node tools/check-release-zip.mjs ExSIEM-main.zip` (from a clone) says whether it is a whole release — see [CONTRIBUTING.md → Sending a release archive](CONTRIBUTING.md#sending-a-release-archive).

The installer automatically sets up everything: **Node.js 22**, **PostgreSQL** (16 on Ubuntu 24.04, 18 on 26.04, + optional TimescaleDB), **Nginx** reverse proxy serving HTTPS, **PM2** process manager, and a **systemd** service. It takes ~5 minutes on a clean server. When done, open `https://<your-server>` (the summary prints it; a self-signed certificate warns once) and register your admin account. A standalone install binds the app itself to loopback, so nginx is the only way in — see [All Install Flags](#all-install-flags) for the transport choice it insists on.

For day-to-day upgrades, use **`exsiem-update`** (installed automatically) — it rebuilds, migrates, and restarts with a rollback point. `sudo exsiem-update` fetches `main` from GitHub itself; a host that cannot reach GitHub passes a copy with `--source` — see [Updating ExSIEM](#updating-exsiem). The Update Center checks ExSIEM's public release repository ([`Arkus626/EXSIEM-Agents`](https://github.com/Arkus626/EXSIEM-Agents) — release files and a `latest.json`, never source) for a newer version, and says *no release published yet* rather than "latest" until the first one is ([docs/CONFIGURATION.md → The public release repository](docs/CONFIGURATION.md#the-public-release-repository)). The installer is also **safe to re-run** for infrastructure changes (nginx, systemd, kernel tuning): it detects an existing install, preserves the database and all secrets (`SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, `EXSIEM_INSTALL_ID`), and only re-applies what changed.

> **On Ubuntu: 22.04 LTS, 24.04 LTS or 26.04 LTS — and no other Ubuntu release.** The interim releases (22.10, 23.04, 23.10, 24.10, 25.04, 25.10, 26.10), every LTS older than 22.04, and a future LTS are all refused. The installer matches an explicit list of releases rather than accepting "22.04 or newer": a floor silently claims support for releases nobody has tested, and the interim ones ship newer glibc/Node/PostgreSQL combinations and reach end-of-life nine months after release. Every point release (22.04.x, 24.04.1 … 24.04.4, 26.04.x) is the same release and is accepted. **22.04 was dropped once and is back on measurement, not on optimism.** The reason recorded for dropping it — TimescaleDB / glibc / Node mismatches — was re-checked against a real 22.04 image: NodeSource serves the release-agnostic `nodistro` channel, 22.04's glibc 2.35 clears Node 22's 2.28 floor, every package the installer needs is in the 22.04 archive, and its nginx 1.18 takes the `listen 443 ssl http2` form the installer writes. What is genuinely different is **PostgreSQL 14** (24.04 ships 16, 26.04 ships 18), so the schema push, the 44 SQL migrations and a server boot were run against a live PostgreSQL 14 first — see [docs/UBUNTU_24_COMPATIBILITY.md](docs/UBUNTU_24_COMPATIBILITY.md) for exactly what was and was not verified on each release. The one thing that may be missing on 22.04 is TimescaleDB, which is optional: a channel or package Timescale has not published for a release is reported by name and the install continues on plain PostgreSQL. 26.04 was added deliberately: it ships **PostgreSQL 18** (24.04 ships 16), and the schema push, the SQL migrations, the fresh-database smoke test and a server boot were exercised against PostgreSQL 18.3 from the 26.04 archive before the release was accepted — see [docs/UBUNTU_24_COMPATIBILITY.md](docs/UBUNTU_24_COMPATIBILITY.md) for exactly what was and was not verified. The installer detects the running PostgreSQL major version and selects the matching TimescaleDB package automatically. TimescaleDB is optional: when Timescale has not yet published an apt channel for the host's release the installer tries the previous LTS channel (same PostgreSQL builds) and warns that it did; when no channel or package exists it says so and continues on plain PostgreSQL; and after preloading the library it proves PostgreSQL came back, restoring `postgresql.conf` if it did not. `EXSIEM_SKIP_TIMESCALEDB=1` skips the step and `EXSIEM_TSDB_CODENAME=<codename>` pins the channel (see [CONTRIBUTING.md](CONTRIBUTING.md#installer-environment-overrides)). A database credential smoke test runs after setup and auto-repairs missing GRANT privileges if needed. Hostname resolution and Nginx port-80 reachability are both verified before the installer exits.

> **Minimal images work — there is nothing to install first.** The installer identifies the host from `/etc/os-release`, which every Ubuntu image carries. It previously relied on `lsb_release`, an *optional* package that cloud, container and debootstrap images leave out, so a genuine Ubuntu 24.04 host was refused with "Ubuntu 24.04 LTS or newer required" and pointed at an `EXSIEM_ALLOW_UNSUPPORTED_OS` override — on a fully supported OS. You do **not** need to `apt install lsb-release` before running `install.sh`.
> The same applies to the tools the installer itself shells out to. A minimal server image need not carry `sudo` (how the installer drops privilege to the service user and to postgres), `openssl` (which issues the self-signed and per-node certificates), or `psmisc`/`fuser` (which waits for the apt lock rather than racing it) — so the installer checks for all of them in **one** list and `apt-get`s whatever is missing before it changes anything. On an **`--offline`** host it cannot, so the offline preflight names them up front, with their packages, and exits with the host untouched: `git rsync curl iproute2 sudo openssl psmisc msitools`.

---

### Install Modes

ExSIEM supports four deployment modes selectable with `--mode`. The installer will prompt interactively if `--mode` is not provided.

| Mode | What it installs | When to use |
|------|-----------------|-------------|
| `standalone` | Full stack: app + PostgreSQL + Nginx on one server | Default — single-server deployments, home labs, pilots |
| `manager` | App + Nginx, with PostgreSQL here or on a database node (`--db-host`); accepts connections from ingest nodes | Head node in a multi-server cluster |
| `ingest` | App + Nginx, no database server of its own. Syslog it receives is written straight to the shared database (`--db-host`), so it keeps storing logs while the manager is down; its HTTP ingest surfaces forward to the manager. Enrol it with `--enrollment-token` | High-throughput edge nodes / log collectors |
| `database` | PostgreSQL only with ExSIEM tuning; no app process. Opens 5432 to the addresses in `--allowed-db-clients` and to nobody else | Dedicated DB server for large deployments |

The three multi-node modes are installed together on every change to the installer — a database node, a manager and an ingest node on one LAN, on AlmaLinux 9 and Rocky Linux 10 with SELinux enforcing and firewalld running ([Installer on RHEL (cluster)](.github/workflows/installer-rhel-cluster.yml)). It checks that a machine the database node was not told about is refused, that the manager's own validator passes against a database on another machine, that the ingest node enrols, and that syslog sent to the ingest node is stored once — with the manager up and with it stopped. Each worker of an ingest node registers under `<node-name>-w<slot>`. Not covered there: the multi-node modes on Ubuntu, and events forwarded through an ingest node's HTTP surfaces.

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
| `--tls-self-signed` | `false` | Generate a 10-year self-signed cert + key into `/etc/exsiem/tls/` and serve HTTPS from the first boot (the recommended default; the interactive prompt's option 1). It names **every** address and hostname this box answers on — so administering it from another computer, by IP or by name, raises no certificate-name error and an agent pointed at any of them still verifies. Replace it later from **System → Certificates**. Agents refuse it until pinned (`SERVER_FINGERPRINT=<sha256>`, printed in the summary) or trusted. |
| `--tls-cert <path>` | — | PEM-encoded X.509 server cert (full chain). Enables HTTPS on port 443 via nginx. |
| `--tls-key <path>` | — | PEM-encoded private key paired with `--tls-cert`. |
| `--allow-plaintext` | `false` | **Lab only.** Serve plain HTTP: logins, session cookies, API keys and every log record cross the network unencrypted. Every address the installer prints is labelled `PLAINTEXT — lab only`, and `ufw` opens only port 80. |
| `--tls-server-name <host>` | `_` | ServerName for the HTTPS vhost (also a SAN of the self-signed cert). |
| `--enable-cert-ui` | `false` | Install a scoped sudoers helper so admins can replace the TLS cert from **System → Certificates** in one click (no SSH / nginx editing). See [Certificates](#certificates--https-an-internal-ca-and-signed-windows-installers). |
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

### Install on Red Hat Enterprise Linux, Rocky Linux and AlmaLinux

The same installer, the same command, on **Red Hat Enterprise Linux 9 or 10, Rocky Linux 9 or 10, or AlmaLinux 9 or 10**:

```bash
git clone https://github.com/ExSIEM/ExSIEM.git && cd ExSIEM
sudo bash install.sh --tls-self-signed
```

**Step by step**

1. **Red Hat Enterprise Linux only:** register the host so AppStream is reachable — `sudo subscription-manager register`. Rocky Linux and AlmaLinux need nothing.
2. **If the host has less than 8 GB of RAM and no swap, add some** (cloud images ship with none):
   ```bash
   sudo dd if=/dev/zero of=/swapfile bs=1M count=4096 status=none
   sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
   echo '/swapfile none swap defaults 0 0' | sudo tee -a /etc/fstab
   ```
3. **Leave SELinux enforcing.** If you want the firewall rules made for you, have firewalld running first: `sudo systemctl enable --now firewalld`. With firewalld stopped the installer changes no firewall rule and says so.
4. **Clone and install** — the two commands above. Two to three minutes on the virtual machines this is tested on; allow longer on a smaller host or a slow network — most of it is the dependency install and the build.
5. **Open `https://<your-server>`** (the summary prints the address; the self-signed certificate warns once) and register the admin account.
6. **Optional — the per-agent Windows MSI:** enable EPEL, `sudo dnf install msitools`, then `sudo systemctl restart exsiem`.

What is different on this family, so nothing surprises you:

- **Packages come from the distribution with `dnf`** — Node.js 22 and PostgreSQL 16 from AppStream (the `nodejs:22` and `postgresql:16` module streams on 9, the defaults on 10), nginx from AppStream. The installer adds **no third-party repository** and imports no key. A Red Hat Enterprise Linux host has to be **registered** (`subscription-manager register`) to reach AppStream; on an unregistered one the installer stops at PostgreSQL and says so.
- **SELinux stays enforcing.** The installer sets one boolean, `httpd_can_network_connect`, so nginx may connect to the app, and relabels the files it puts in place. It never runs `setenforce` and never edits `/etc/selinux/config`.
- **firewalld, not ufw.** If firewalld is running, the installer opens `http`, `https` and syslog `5514` (udp and tcp), and `5044` only with `--enable-beats`. What it added is recorded in `/etc/exsiem/installer-firewalld-rules`, and `uninstall.sh` closes exactly that — a rule that was already there is never claimed.
- **PostgreSQL** is created in `/var/lib/pgsql/data` as a UTF8 cluster that takes password logins on the loopback (the RPM's own default there, `ident`, refuses them). **TimescaleDB is not installed** on Red Hat Enterprise Linux, Rocky Linux or AlmaLinux; ExSIEM runs on standard PostgreSQL there.
- **The nginx site** is `/etc/nginx/sites-available/exsiem`, linked as `/etc/nginx/conf.d/exsiem.conf`. The nightly backup is run by `crond`.
- **`sudo exsiem-update`, `sudo exsiem-rollback` and `sudo exsiem-recovery` work as documented.** They live in `/usr/local/bin`, which `sudo` does not search on this family, so the installer links each one into `/usr/bin` (and `uninstall.sh` removes the links).
- **The per-agent Windows MSI** needs `msitools`, which is in EPEL rather than the distribution's own repositories. The installer does not enable EPEL for you; without it the Agents page hands Windows users the PowerShell installer and says so.

**How this is checked.** The [Installer on RHEL](.github/workflows/installer-rhel.yml) workflow boots AlmaLinux 9 and 10 and Rocky Linux 9 and 10 virtual machines with SELinux enforcing and firewalld running, runs `install.sh`, and checks the result from inside and from outside the host — then reboots, re-runs the installer, and uninstalls, checking each time. **A registered Red Hat Enterprise Linux host has not been exercised end to end**: that needs a subscription. What runs on Red Hat's own packages is the Universal Base Image, which carries Node.js but not `postgresql-server` — so there the installer is checked up to the point an unregistered host can reach. AlmaLinux and Rocky Linux are rebuilt from the same sources as Red Hat Enterprise Linux.

Other relatives — CentOS Stream, Oracle Linux, Amazon Linux, Fedora — and release 8 are refused, for the same reason the Ubuntu list is a list.

---

### What the Installer Does

The same fourteen steps on both families; where the tool differs, both are named.

1. Checks the operating system against the [supported list](#supported-installations) and checks for root. Anything else is refused here, before the host is changed
2. Installs the base tools it shells out to (`git`, `rsync`, `curl`, `sudo`, `openssl`, `logrotate`, a cron daemon, …) with `apt` or `dnf`, then refreshes and upgrades the system's packages
3. Installs **Node.js 22.20+** — Ubuntu: NodeSource's signed apt repository, falling back to Snap, then a checksummed nodejs.org build. RHEL family: the distribution's own package if it is 22.20 or newer, otherwise the same checksummed build. 22.20 is the first Node 22 on OpenSSL 3.5, the first whose TLS offers post-quantum key exchange ([docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md)); after nginx is up the installer also reports whether browsers get it
4. Installs **PM2** globally for process management
5. Installs **PostgreSQL** — Ubuntu: the release's own major (14 on 22.04, 16 on 24.04, 18 on 26.04) and attempts **TimescaleDB** for it, non-fatally: a channel or package that is missing is reported by name, and if the library will not load `postgresql.conf` is restored and PostgreSQL restarted. Installing it changes nothing about how logs are stored: converting the log table to a hypertable is opt-in (`ENABLE_TIMESCALEDB_HYPERTABLE=true`), and no policy that drops old events is installed unless `TIMESCALEDB_RETENTION_DAYS` is set ([reference](docs/CONFIGURATION.md)). RHEL family: PostgreSQL 16 from AppStream, a new UTF8 cluster in `/var/lib/pgsql/data` that takes password logins on the loopback, and no TimescaleDB
6. Creates the PostgreSQL user and database; applies performance tuning to `postgresql.conf` and a restart-on-crash drop-in to PostgreSQL's systemd unit
7. Creates a dedicated `exsiem` system user and sets up `/opt/exsiem`
8. Copies app files, installs dependencies, builds, and applies the database schema and migrations
9. Writes `.env` with generated secrets (`SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, `EXSIEM_INSTALL_ID`, the Mobile App's push key pair `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY`), `COOKIE_SECURE` for the chosen transport, and the listener pins `TRUSTED_PROXY_HOPS` / `HOST` (loopback on a standalone host)
10. Generates the self-signed certificate if asked, and configures **Nginx** as the TLS-terminating reverse proxy on 443 with an HTTP→HTTPS redirect on 80 (port 80 only with `--allow-plaintext`). RHEL family: also sets the SELinux boolean `httpd_can_network_connect` so nginx may reach the app
11. Opens the firewall for what this install answers on, and records what it opened for the uninstaller — Ubuntu: if **UFW** is active, 5514 and the nginx profile matching the transport (`Nginx Full` with TLS, `Nginx HTTP` for plaintext). RHEL family: if **firewalld** is running, the `http`/`https` services and 5514 udp+tcp. A rule that was already there is never recorded as the installer's
12. Creates and enables a **systemd** service (`exsiem.service`), after creating every directory the unit is allowed to write to and — where SELinux is present — giving the installed files the labels their locations call for
13. Sets kernel parameters (`sysctl`) for high-throughput log ingestion
14. Schedules the nightly backup and log rotation, installs `exsiem-update`, `exsiem-rollback` and `exsiem-recovery`, and seeds out-of-box detection rules and SOAR playbooks

**On reinstall:** Steps 8–14 update the app; steps 3–7 are skipped if already done. Database and secrets are preserved.

**Install log:** `/var/log/exsiem-installer/install.log`

---

### Updating ExSIEM

> **Installed from `ExSIEM-fixed`? Upgrade now.** That repository was deleted on 2026-12-10, and a server installed from it fetches updates from it, so it receives no fixes until it is moved to `ExSIEM/ExSIEM` once: a clone plus `exsiem-update --source`, or for Docker a clone that keeps the old Compose project name so it finds the existing database. Both are in [DEPLOYMENT.md → Upgrading a server installed from `ExSIEM-fixed`](DEPLOYMENT.md#upgrading-a-server-installed-from-exsiem-fixed).

**Routine updates** use the `exsiem-update` command the installer puts at `/usr/local/bin/exsiem-update`. Run it **from the install directory**; it clones `main` from GitHub into a root-owned staging directory and installs from that:

```bash
cd /opt/exsiem && sudo exsiem-update
```

On a host that cannot reach GitHub (air-gapped, or `--offline`, which requires it), bring the new release over — a clone, or **Code → Download ZIP** as GitHub made it — and point the helper at it:

```bash
rm -rf ~/ExSIEM-main && unzip ~/ExSIEM-main.zip -d ~
cd /opt/exsiem && sudo exsiem-update --source ~/ExSIEM-main
```

It creates a rollback point, copies the new code over the install (keeping `.env`, the database, uploads and your custom content), reinstalls dependencies, rebuilds, runs migrations, restarts the service, verifies the new process is healthy and regenerates itself from the source it just installed. Start it from the install directory: a helper generated before October 2026 ran its npm steps in whatever directory it was started from and failed with `EACCES` on `~/Downloads/package.json`, and a helper only replaces itself after a *successful* update — so the `cd` is what gets an older server through its first one, and it is harmless after. Details: [DEPLOYMENT.md → Updating ExSIEM itself](DEPLOYMENT.md#updating-exsiem-itself).

**An update needs more memory than running does, and `exsiem-update` checks before it changes anything.** The new release is built while the old one is still serving and recording logs, so for a few minutes the host carries both. Measured on 5 GB hosts running a standalone install: 2.7–2.8 GB was available before an update, and the update took that down to as little as 0.13 GB — with no swap, the kernel killed the build for memory in about one run in four. So the update now starts by asking whether there is **3 GB** to work with (available memory plus free swap, 3072 MB). If there is not, it stops there: nothing is changed — no rollback point, no file replaced, ExSIEM still running the release it was running — and it prints the three commands that add a swap file (the same ones as in [the RHEL-family steps](#install-on-red-hat-enterprise-linux-rocky-linux-and-almalinux); they work on Ubuntu too). Add the swap and run the update again. Two overrides, for a host you know better than the check does: `sudo env EXSIEM_UPDATE_MIN_FREE_MB=<megabytes> exsiem-update …` sets a different floor, and `sudo env EXSIEM_UPDATE_IGNORE_MEMORY=1 exsiem-update …` goes ahead anyway (if the build is then killed, the running service keeps serving and ingesting, and the message names the rollback point).

**An update reinstalls dependencies only when the release changed them.** `npm ci` deletes `node_modules` and installs every package again; most releases do not touch `package-lock.json`. When the lockfile and the Node version are the ones `node_modules` was last installed from, the update keeps it — no reinstall, no snapshot, and no need for the registry on that run. The first update after this one still installs once, to record what it installed. `sudo env EXSIEM_UPDATE_REINSTALL_DEPS=1 exsiem-update …` reinstalls anyway. The update ends with **Where the time went**, step by step.

**On Red Hat Enterprise Linux, Rocky Linux and AlmaLinux** the three helpers are also linked into `/usr/bin`, because `sudo` there does not search `/usr/local/bin` — so `sudo exsiem-update` works exactly as written here.

To roll back a bad update: `sudo exsiem-rollback <timestamp>` (printed at the end of each run). Before changing anything, each update archives the release it is leaving (source, build, `VERSION`, `scripts/` — checksummed) in its root-only snapshot, and the rollback restores **that**, with no network; a snapshot without one is refused rather than "rolled back" onto the current code. An update **stops before restarting** if the database migration fails, and exits non-zero unless the *new* process comes up healthy (the Update button's unit reports the same status); update and rollback never run at the same time. On a host installed with `--offline` (or with `sudo exsiem-update --offline --source <dir>`), both helpers make no network call: no clone, npm from its local cache only.

**Disaster recovery is a third helper, `exsiem-recovery`.** An update's rollback point and the nightly `pg_dump` do not bring back a lost *deployment*; `sudo exsiem-recovery backup --key-file <file>` captures the whole database (audit checkpoints and tenant hierarchy included), the cold archive, `.env` and every key that reads or verifies them into one archive encrypted under a secret you keep off the host, and `restore` verifies the archive, restores into a staging database, checks row counts, the audit chain and every cold object, and only then swaps it in — refusing a live install unless told `--overwrite-live`. Without the archive *and* the secret, `FIELD_ENCRYPTION_KEY` and the cold keys are gone with the host. Details: [DEPLOYMENT.md → Whole-deployment recovery](DEPLOYMENT.md#whole-deployment-recovery-exsiem-recovery). A restore that does not complete removes only the staging database that run created — recognised by the identifier PostgreSQL gave it at creation, never by name — so no database name, however long, can make the cleanup touch the live one.

**Every update now prints where its time went** — rollback point, dependency install, build, database migration, service restart, health check, and a total — so "is the upgrade slower than it used to be?" is answered by the run itself rather than estimated. Before this, the only step the script timed was the `node_modules` snapshot.

**Upgrades keep ingesting, and skip work they have already done.** The service is up and recording logs for the whole of an update, so the migration step is bounded: every DDL statement gives up after `MIGRATION_LOCK_TIMEOUT` (default 3 s) instead of waiting for whatever long-running search or dashboard query is holding the table. That matters more than it sounds — PostgreSQL will not let a lock request jump an incompatible one already queued, so an unbounded `DROP INDEX` parked behind a 20 s read put *every insert on that table behind itself*; measured, a single row stalled 22.5 s, and the stall lasts exactly as long as the reader. A statement that loses the race is retried (`MIGRATION_LOCK_RETRIES`), and a migration that can never get its locks fails loudly and records nothing rather than reporting success it did not achieve. Separately, when `shared/schema.ts` has not changed since the last successful upgrade the schema push is skipped entirely: it would apply nothing, but it still dropped every index that file does not declare and rebuilt them — 41 indexes and 25 s on a 599 MB test database, far longer on a real one, on an upgrade with no schema change at all. `EXSIEM_FORCE_DB_PUSH=1` pushes anyway, for a database that was changed outside ExSIEM.

**An upgrade does not rebuild the indexes it already has.** It used to, and on an install with months of logs that was most of an hour. A schema push dropped every index `shared/schema.ts` does not declare — 63 on a database installed and started once, 14 of them on `security_logs` — and the migration rebuilt each over the full table; and on every update, schema change or not, the migration rebuilt the indexes the server retires at start, for the start that followed to drop again. Now an index that exists is left alone, one whose definition changed is rebuilt (that one only), and a retired index is not built. Measured on 1.5 million log rows (a 2.6 GB table): the same schema-changing update took 196 s before and 13 s after. To remove an index, ship a `migrations/*.sql` with `DROP INDEX`; taking it out of `shared/schema.ts` no longer does.

**Read the schema push before it runs.** A push can still stop on a statement drizzle-kit should never have issued — the 2.1405.0 upgrade did, twice. `cd /opt/exsiem && npx tsx tools/schema-push-plan.ts` prints every statement the push would run, in order, and executes none of them; `DROP INDEX` lines are marked `--` (drizzle-kit lists them, the migration does not run them), and a `DROP CONSTRAINT` on a primary key, a `DROP SEQUENCE` or a `DROP TABLE`, marked `!!`, is a defect to report. The migration itself now prints the same list before it runs, and a database error drizzle-kit swallows (it prints the error and exits 0) fails the step and records nothing, instead of being found after the rebuild.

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
cd /opt/exsiem && sudo exsiem-update --source ~/ExSIEM-main   # or: sudo bash install.sh --mode manager

# On each ingest node
cd /opt/exsiem && sudo exsiem-update --source ~/ExSIEM-main   # or: sudo bash install.sh --mode ingest --manager-ip 10.0.0.1 --cluster-key YOUR_KEY
```

### Licensing

#### No feature gating — a key is never required

ExSIEM is AGPLv3 free software: **every feature works without a key, in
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
under the AGPLv3** — AGPLv3 §10 forbids adding restrictions on recipients, so no
agreement could take that away, and running it unmodified carries no source
obligation at all. What the ULA sells is what the AGPLv3 does not give you:
keeping your own modifications private while others use them over a network
(AGPLv3 §13 would otherwise require offering those users the source), a support
relationship with response commitments, and a limited warranty instead of the
AGPLv3's none. Within that agreement the default tenant is included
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
- On Red Hat Enterprise Linux, Rocky Linux and AlmaLinux: the **firewalld** services, ports and rich rules the installer recorded adding — exactly those, from the saved and the running configuration; `http`/`https` are kept while another nginx site in `conf.d` still needs them, and a database client's rule is kept under `--keep-data`. The SELinux boolean `httpd_can_network_connect` is turned back off if the installer was the one that turned it on (and no other nginx site remains), the `conf.d/exsiem.conf` link is removed, and so are the helper links in `/usr/bin`. With `--remove-deps`, packages are removed with `dnf` and the PostgreSQL data directory `/var/lib/pgsql/data` is left for you to delete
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

Before removing anything the uninstaller writes a **final backup** — a database dump, `.env` with its keys, `/etc/exsiem/cold-master.key` if there is one, and the nginx and systemd configuration — to a root-only directory under an unpredictable name, `/opt/exsiem-backup/final-backup-<time>.<random>` (or under `/var/backups/exsiem` when that is not usable), and the summary prints where. It is skipped only by `--remove-backups` without `--keep-data`. **If the database dump fails, the database is not dropped** — it stays, with its role, and the run ends `NOT completely removed` (exit 2) telling you how to dump it yourself and finish; it used to say "continuing anyway" and drop the only copy. A host with no ExSIEM database is not a failed backup: there the step says there is nothing to back up. It used to go to `/opt/exsiem-backups`, which belongs to the service account — still running when the backup is taken — so that account could plant a symlink there for root to write the dump and `.env` through. With `--keep-data` it survives `--remove-backups`: `/opt/exsiem` and `/etc/exsiem` are deleted in every mode (except, on a database node under `--keep-data`, the one file recording the firewalld rules that were kept open for its clients — so a later uninstall can still close them), so its `.env` is the only copy of the keys (`FIELD_ENCRYPTION_KEY`, the cold-tier key) that read the database and cold tier you kept. It is compatible with both current and older ExSIEM versions — including installs that ran under PM2: only the PM2 apps whose working directory or script is inside the install directory are deleted, and the dump is re-saved without them *before* the process kill, so nothing of ExSIEM's resurrects while root's other PM2 apps, its daemon and its boot unit are left alone; a surviving ExSIEM PM2 app is reported in the final verification. The database it dumps is the one `DATABASE_URL` names (host and port included), and every key file `.env` references is copied too. **With `--keep-data` the backup is mandatory:** if `.env` or a referenced key file cannot be copied and verified, the uninstall stops before removing anything.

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
  error, timeout, or empty response) **escalates to the next model assigned to
  that task**, in priority order, instead of throwing and losing the result.
  Escalation stays inside the task's assignments — an operator disables an
  assignment to stop traffic to a model, and self-healing must not route around
  that — so a task with one assignment has nothing to escalate to: it is tried
  once more on the same model after a timeout or an empty answer, and to
  survive an outage you assign a second model (a model name can be registered
  only once, so a standby endpoint serves its copy under its own name). Only a
  task with no assignment at
  all escalates across the tenant's enabled, credentialed models (local-first,
  then by priority). The per-user model allowlist applies throughout.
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
> You also need **Node.js 22.20+**. (macOS: `brew install postgresql@16 && brew services start postgresql@16`.)

```bash
git clone https://github.com/ExSIEM/ExSIEM.git
cd ExSIEM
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
`pnpm-workspace.yaml` as the `allowBuilds` map pnpm 10, 11 and 12 read (pnpm 12's
request to install a dependency's AI agent skills is denied there too), and
`package.json`'s `engines.pnpm` names exactly the pnpm range CI installs under —
every major from 10.33.0 up to, not including, 13 — so a version inside it has run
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

Registration is followed by a **three-step setup wizard**: who this install is for, **send your first logs**, and what is live. Only the first step holds you — it asks for the organisation and its **industry**, which the rest follows (a managed service provider is asked about clients and client networks; an internal or public-sector SOC about monitored business units, with "single organization — no external clients" as an answer). The second step is the same **Add a source** guide the Log Sources screen has: pick what you are sending, copy a command that names this server's own address and ports, and watch the first event arrive on the page; it can be skipped. The last step shows the measured setup checklist, each unmet item linking to the screen that fixes it, and takes you in. What used to be four more steps — inviting the team, a notification channel with a send test, an AI model with a test, the networks and assets you monitor — are optional sections of that last step, each doing exactly what its step did, and each reachable later. (It was eight steps, all before a single event had arrived; the former "Security Policies" step saved nothing anywhere and is gone.) Each step is saved as you complete it.

Finishing the wizard means your organisation profile is recorded — **it does not mean the platform is monitoring anything.** The wizard ingests no log, sends no alert and contacts no AI model, so it cannot certify any of them; the four things that turn an installed platform into an operating one are a log source that has actually delivered events, an alert channel that has passed a send test, an AI model that has answered its probe, and a completed backup. Each is verified on its own page (`/log-sources`, `/notifications`, `/ai-models`, `/backup-dashboard`), and **System Health** (`/system-health`) reports what has been verified rather than what has been configured — an install that has never received an event is reported as such, not as green.

**Locked out later?** If you forget the password or lock the account, and no
other admin can reset it, run `sudo exsiem-reset-password <email>` on the
server, or `docker compose exec exsiem exsiem-reset-password <email>` for
Docker. It sets a new password through the app's own rules, clears the
lockout and signs the old sessions out. Nothing restarts and log ingestion
carries on. The full steps are in
[DEPLOYMENT.md](DEPLOYMENT.md#locked-out-of-an-admin-account-exsiem-reset-password).
Enrolling a passkey and giving a second person an admin account means you
should never need it.

After registering, visit **Support** (`/support`) to see your installation ID, support tier, and optionally register the installation with your company name for priority support contact.

### 2. Load demo data (recommended for pilots)

After logging in, seed realistic demo security events (for a steady stream, or
up to a week of history, use **Log Sources → Test logs** (the Log Simulator) instead — see
[Soak Testing](#soak-testing--generate_seclogs)):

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
UDP/TCP ports, OTLP, the HEC endpoint, Beats (TLS), NetFlow, the agent installer —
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

Create an API key in **Settings → API Keys**. A key authenticates as its owner but
never manages the owner's sign-in: adding or removing a passkey or MFA factor, or
subscribing a browser to offense push alerts, needs an interactive session, so a leaked
ingest key cannot turn itself into a console login or a feed of the tenant's offenses.
A superadmin's key reads platform status but never performs a platform action — granting
or revoking superadmin, creating a tenant, restoring a backup, minting a node enrollment
token, updating the platform, or any other superadmin-only write answers
`403 interactive_session_required` — so a leaked key is not control of the deployment
(full list: [docs/API_QUICK_REFERENCE.md](docs/API_QUICK_REFERENCE.md)).
A superadmin's log list across every tenant is assembled from each tenant's newest rows
through the tenant index; it used to sort the whole table for each page (17 s on 720,000
rows, milliseconds now).
A request for something that is not there is a 404 — a wrong id, an id that is not an id, or
another tenant's — never a 500, and never a 200 that quietly acted on nothing; no error body
carries a database statement. Every route is asked on every commit
(`tests/no-route-fails-on-a-bad-id.test.ts`).
An ingest key (`write:logs`) pushes logs and cannot read them back: every search and
query endpoint, including the ExQL console, hunts and federated search, takes
`read:search` or `read:logs`; the Git configuration backup takes `export:data`, and the
AI agent's policy and revocations take `manage:ai`; starting a purple-team simulation or a
detection-validation run, which injects fabricated attacks that raise real alerts, takes
`manage:rules` ([docs/API.md → Scopes](docs/API.md#scopes)). A write path no rule names
accepts any write scope unless `EXSIEM_APIKEY_STRICT_WRITE_FLOOR` is on
([docs/CONFIGURATION.md](docs/CONFIGURATION.md#api-key-write-floor)). Demo seeding,
federated peers, cluster administration and user invites take the `admin` scope, and fleet
enrollment tokens take `manage:config`.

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

CEF `rt=`/`end=` and LEEF `devTime=` are read in every shape the specs allow — without a year (inferred as for RFC 3164 syslog, never 2001), with a zone, and through LEEF `devTimeFormat` — so a forwarder's event time is the device's, not the collector's. How zones and zoneless clocks are read: `SYSLOG_TZ_OFFSET_MINUTES` in [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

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

An already-running Ollama is found on its own: ExSIEM probes `localhost`, `127.0.0.1`,
the Docker host gateway and the `docker0` address, and registers whatever models it
finds. **If yours is anywhere else, set `OLLAMA_BASE_URL`** — most often because ExSIEM
runs in a container and Ollama runs on the host, where `localhost` is the container, not
the machine with the model on it. It is probed first, before the guesses, and a value
ending in `/v1` is accepted, so the endpoint shown on the models page can be pasted back.
See [docs/CONFIGURATION.md](docs/CONFIGURATION.md#ai-models).

**The installer sets up no model.** With no key in `.env` and no local model running, the
AI screens say no model is configured — nothing answers in a model's place. Earlier installs
started a stand-in "mock AI" on port 11435 that returned canned text and
wrote `OLLAMA_BASE_URL` at it, which also kept a real Ollama on 11434 from being used.
`sudo exsiem-update` removes that stand-in and frees the setting; re-running `install.sh` does too.
The server finishes the job at start-up: the model the stand-in was registered as (`gpt-4o`, type
`local`, `127.0.0.1:11435`) is **disabled** — not deleted — when nothing answers on that port, so
background analysis stops calling a dead address. A server of your own on 11435 answers and is left alone.

**Enabled is not ready.** The home screen and dashboard count a model as *ready* only when it is
enabled **and** its endpoint accepts a connection (one bounded TCP connect, checked at most once a
minute — never a model call). An enabled model at an unreachable address is shown as unreachable,
with the reason. A hosted model with no endpoint of its own cannot be checked without spending your
money, so it is counted ready when enabled.

Embedding and reranking models (`nomic-embed-text`, `bge-m3`, `all-minilm`, …) are
discovered and listed, but registered **disabled**: they cannot answer a generation
task, and leaving one enabled would clear the "no AI model is enabled" banner with a
model that fails every request. Enable one only if you have a use for its embeddings.

Once a model is enabled, the harness configures itself: all 20 AI task types —
triage, threat analysis at each severity, IOC extraction, rule and parser generation,
incident response, forensics — are assigned to the best-ranked model available, each
with the system prompt that task ships with. It happens at startup and after any
discovery, fills only tasks you have not already set, and never changes one you have.
Adjust or reassign any of them under **Settings → AI Task Assignments**.

Without an AI model, ExSIEM works fully — correlation rules, BLADE detection, alert stitching, and SOAR all run without AI. AI adds agentic investigation, file analysis, and natural language dashboard generation.

Installing a recommended model into the local Ollama instance is a **superadmin** action: every tenant shares that instance. An install reads **installed** only once the model is fully downloaded *and* registered for the tenant; one that downloaded but could not be registered says so, gives the reason, and offers **Register it** without downloading again. One download runs per tenant at a time, and a download that goes silent is stopped after `AI_MODEL_PULL_IDLE_TIMEOUT_SEC` (default 10 minutes) so it can be started again. (So is **Sync people now** on the Single sign-on page, which copies the deployment-wide directory's users into a tenant.)

A model's name is unique per tenant and endpoint, not across the installation: two tenants can each register `llama3.1:8b` on their own servers, and one tenant can offer the same model from two servers. Registering the same tenant, name and endpoint twice still gives one row. Auto-discovery registers a model name once per tenant even when its server answers on several addresses (`localhost`, `127.0.0.1`, a configured `OLLAMA_BASE_URL`); the same model on a second server is added by hand.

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

Four things it will not do:

- **It never presents a partial answer as the whole one.** A long-range search is
  answered by PostgreSQL, ClickHouse and the cold archive; when one of them failed
  or was not read, rows could not be evaluated, or the count is a floor, Log Search
  says so above the numbers — *Partial result*, the tiers that did not answer, and
  **at least N** instead of a bare Total Logs — the same receipt the ExQL Explorer
  shows (*The completeness receipt* in [docs/EXQL_REFERENCE.md](docs/EXQL_REFERENCE.md)).
  The ExQL Explorer also stops counting a broad result at 100,000 matches
  (`EXQL_CH_TOTAL_CAP`) and prints **at least 100,000**: an exact count reads
  every matching row, so on a large tenant it is what a broad search waited for.
  Paging still reaches every row, and the API count stays exact unless a client
  asks otherwise (`docs/CONFIGURATION.md` → `EXQL_CH_TOTAL_CAP`).
  **A statistic is over every matching row, or says how many it read.** A grouped
  count, several statistics at once (`stats count, distinct(user) by category`)
  and a filter on the result (`count by source | where count > 5000`) are counted
  by the database over the whole match set. A count grouped by a field an `eval`
  or `rex` produced (`rex "Failed password for (?P<who>\w+)" | top 5 who`) has no
  SQL form; it is read 50,000 rows at a time and added up, so it too covers every
  row — about eight seconds for 436,000 events, up to two million. Sums, minimums,
  maximums and averages over a computed field are exact the same way. A statistic
  that cannot be added up (a distinct count or percentile over a computed field)
  reads the newest 50,000 matching rows and, when more matched, says so. **ExQL
  is checked against the database**: `tests/exql-agrees-with-the-database.test.ts`
  asks ExQL and PostgreSQL the same questions — more than a hundred — over 60,000 events on every
  commit — filters, operators, boolean logic, grouping, statistics, computed
  fields, paging and time ranges — and requires the same answer. A grouped count
  lists 50 groups unless the query says `| head N`, and reports how many there are.
- **It does not answer a question you did not ask.** An IP address typed by
  itself (`203.0.113.6`, with or without a time range or a pipe) is that address
  as source or destination — it used to be dropped from a piped query, which then
  counted every log. A statistic that does not exist (`stats bogus(port)`), a
  span that is not one (`timechart span=banana`), an `eval` with no expression, a
  `join` on a source that does not exist and a time range out of bounds are
  refused with the reason.
- **A statistic is the one you wrote.** An aggregate can follow an aggregate —
  `stats count by sourceIp | where count > 1000 | stats count` is *how many
  sources sent more than a thousand events*, worked out over every group and
  every tier; the second aggregate used to be dropped and the first one's rows
  returned. `timechart span=1h avg(bytes)` charts the average (and `sum`, `min`,
  `max`) per bucket, where every function used to draw the event count; a
  function it does not chart is refused. `stats min(timestamp) as first,
  max(timestamp) as last by user` gives first seen and last seen as times on
  every tier, `count(user)` counts the events that have a user rather than all
  of them, and a number is a number to four places however it is worked out.
- **Pipes run in the order you wrote them.** `head 10 | stats count` is 10, and
  `sort bytes desc | head 10 | stats sum(bytes)` is the sum of the ten largest —
  a limit, sample, field list, running total or `fillnull` before an aggregate
  used to be dropped, so the aggregate covered every matching event. A filter
  after an `eval` reads the value the `eval` gave. `dedup a, b` keeps one row
  per pair, not per `a`. And `logs last 90d | sort bytes desc | head 10` ranks
  the archive's rows as well as the resident ones when they can be read together
  (up to 50,000 matches); past that it is PostgreSQL's ranking of the resident
  tier, now marked incomplete. It used to return the ten largest still in
  PostgreSQL and call that the answer either way.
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

**From an offense, the search opens on the offense's own time span** — an hour
before it was first seen to an hour after it last changed — not on the last 24
hours. And an offense is dated by when its events *happened*: logs that arrive
late (a source that was offline, a collector draining its spool, a backfill)
pull **First seen** back to the earliest event, so a three-week-old attack is
not shown as starting today and its address is not answered with "no results".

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
filters — plain deterministic search, no model involved — until a model is added under **Settings → AI Models**.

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
allowance it could never spend.

**Ask AI checks the model's answer against your question before it runs.**
The model now gets the built-in translation as a draft to keep or improve,
and its answer is compared with what you typed: every name, host, address,
port and id you gave; every exclusion; every "or" list; the time window; and
whether you asked about a log family, a level, a count or an order. Before,
only IPs, hashes and CVEs were checked. A query that dropped the user you
named, searched *for* the address you excluded, required every item of an
"or" list, or answered "how many failed logins per user" with a list of
events still ran, in place of a built-in translation that read the question
correctly. Each problem is now named back to the model once. If the
corrected answer still has it, the built-in translation runs, and the banner
says what was wrong. A model query the engine refuses (`alerts user:jdoe`;
alerts carry no user field) falls back the same way instead of ending the
search, and a learned answer that misreads its question is no longer
replayed. In a run against a stand-in model that answers every question
with `logs last 24h`, 0 of 224 answers ran. Under the old IP, hash and CVE
check, 186 would have run, all wrong. To measure your own model on the same 224 phrasings,
run `npx tsx tools/nl-ai-eval.ts --tenant <id>`. It makes one or two model
calls per phrasing, billed to that model
(`tests/nl-ai-answers-are-checked-against-the-question.test.ts`,
`server/nlFacts.ts`).

The other direction matters as much: a check that rejects right answers throws
the model away. 224 answers written by hand the way a capable model writes
them, in other spellings and forms than the draft, are replayed through the
same path: 223 run as given, 1 the engine refuses is fixed on its correction
turn, and none is rejected. These answers are not from a live model, and
their author knew the expected readings, so this is an upper bound, not a
model's score. Writing them found three faults, now fixed:
`logs firewall action=deny` dropped `firewall` (any family word after `logs`
was lost when a filter followed); the check demanded an activity's own
phrases ("new user", "cleared") one by one; and it read `ip:X` as a two-item
list (`tests/nl-ai-replayed-model-answers.test.ts`).

**Keyword searches keep every word you typed.** Once the built-in reader
recognised anything in a search (a log family, a level), it threw away every
other word: "powershell downloadstring" listed every PowerShell event, "union
select in web logs" every web request, "error code 0xc000006a" every error.
When it recognised nothing, it ORed the words, so "find user agent
python-requests" matched any event containing "user". Command lines were
broken apart ("certutil -urlcache" lost the flag; "sekurlsa::logonpasswords"
became an authentication search). Now every word no rule claims must appear
in the event, unless you joined two with "or". Filler such as "events",
"commands" and "attempts" is ignored, unless the whole search is a few words
typed as keywords ("Connection refused", "jsmith failed"): those are searched
exactly as typed. Flags, paths, hex codes and `a::b` names stay whole, and
what a program writes word for word ("out of memory", "bad gateway", "golden
ticket") is searched as one phrase. A word after "user" or "from" is a name
only when it looks like one: "event id 4720 user created" is the event, not an
account called `created`; "emails from paypa1.com" searches the domain;
"from fileserver01" is where the events came from. A behaviour and the
platform it ran on are both kept ("kubernetes pods running as privileged").
"Firewall" now includes FortiGate, Check Point, Juniper SRX, SonicWall, Sophos
XG, WatchGuard, Firepower and OPNsense logs, whose parsers file them under
"network". 86 keyword searches run against real events, each with decoys one
word away, find the right ones both without a model and through Ask AI
(`tests/nl-keyword-searches-find-the-right-events.test.ts`).

**Ask AI learns from checked examples.** For each question, the model is shown
the closest of 312 plain-English searches whose ExQL was checked to read them
right: the 224-phrasing benchmark, and the keyword searches run against real
events. Every deployment gets them, with no search history of its own. To
fine-tune a model on the same set, run
`npx tsx tools/nl-training-set.ts --jsonl examples.jsonl`. That writes
chat-format lines, one question and its query each.

**Dates are read the way you type them.** "show all logs from December 7th
2026" searched the last 24 hours for the words "December", "7th" and "2026",
and found nothing: only ISO dates (`2026-12-07`) were understood. Now
"December 7th 2026", "Dec 7", "7 December", "the 7th of December",
"12/7/2026" and "2026/12/07" are all that day, midnight to 23:59:59 UTC;
"November 2026" or "in November" is the whole month; "from Dec 1 to Dec 3"
includes the 3rd; "since December 1st" runs to now. A date with no year is
the most recent one. A slash date needs a year and is month-first unless the
first number can't be a month (`25/12/2025`). "Logins on Tuesday" was
searching Tuesday *and* Wednesday, and "over the weekend" ran through Monday;
both now end where they say (`tests/nl-search-reads-calendar-dates.test.ts`,
`server/nlDates.ts`).

**More of what analysts actually type is understood without a model.**
Measured against 60 real phrasings, the built-in translator got 33 wrong,
some dangerously: "failed logins except from 10.0.0.5" searched for that
address *only*, and "sudo commands run by root" grouped by a column called
`root`. It now reads negation ("except", "excluding", "not from", "not
blocked") as `NOT`; the account after "by", "as" or "for" ("logins by
svc_backup", "ssh logins as root", "alerts for jdoe"); account activity named
by what happened — **account lockouts**, new accounts, users added to a group
like Domain Admins, cleared event logs, password resets, service installs,
logon type, encoded PowerShell, impossible travel — as the Windows event ids
plus the words other platforms write; "destination is 8.8.8.8" as the
destination only; sizes ("over 100 MB"); countries ("china or north korea");
HTTP statuses ("apache 500 errors", without demanding level=error); "noisiest
log sources" and "which hosts talk the most"; and "this morning", "since
9am", "last night", "from Monday". What the engine cannot express — a clock
time of day, an ordered sequence, a per-user distinct-count threshold — now
falls back to the topic and the window rather than an OR of every word in the
sentence. A second, held-out round of 50 phrasings — written after the first
passed — scored 4 of 50 and now scores 50: one-keystroke typos ("faild",
"erors", "loginz"), "fw" and "auth fails", lists of values ("10.0.0.1 or
10.0.0.2", "ports 80 and 443", "users alice or bob"), "user is not system",
"command line contains …", "process lsass.exe", alert **severity, status and
assignee** ("critical and high", "unacknowledged", "open", "assigned to
jdoe"), "2 hours ago", "since yesterday", "over the weekend", "the latest 50",
"oldest first", "top source ips by bytes", "who downloaded the most data" and
"how many unique users". A third held-out round of 71 scored 45 and a fourth
of 38 — written after the third passed, before any code changed for it —
scored 32; both now score all of theirs. Most of the misses were lists: **any
list joined by "or" is now one set of alternatives**, whatever it lists —
log families ("ssh or rdp logins", "kerberos or ldap errors"), outcomes
("failed or blocked connections"), levels ("errors or warnings"), accounts
("logins by svc_backup or svc_sql"), MITRE ids, techniques of more than one
word ("port scans or brute force"), products ("nginx or apache"), hosts and
files. Each used to keep the first item or demand all of them. Exclusions
written as English now exclude: "alerts that aren't closed", "offenses that
are not false positives", "errors not mentioning timeout or retry". Also
read now: "open offenses with risk above 70", "alerts mentioning jdoe",
"has jdoe logged in", "rejected connections", "offenses by severity" and
"vpn connections from bob". The corpus is
`tests/nl-plain-english-benchmark.test.ts`.

In typed ExQL, **an OR of log families works beside other filters**:
`(ssh OR rdp) message:fail` used to be refused. `NOT (ssh OR rdp)` used to
return exactly the SSH and RDP events, and is now refused, as is
`auth (ssh OR rdp)`, which returned RDP only. Every family in a query is one
alternative, so neither can be expressed
(`tests/exql-family-or-returns-either-family.test.ts`).

Two ExQL defects that round turned up are fixed for typed queries too, and
both returned the wrong rows rather than an error: only the **first `ip:`** of a
query was read, so `ip:A ip:B` returned everything touching A and
`NOT ip:A NOT ip:B` excluded A only; and a **`NOT` before `field=value`** was
ignored, so `NOT level=error` returned only the errors and
`alerts NOT status=resolved` only the resolved alerts
(`tests/exql-every-ip-and-negated-comparison-applies.test.ts`).

**Searching alerts and offenses answers the question asked, or says why it
can't.** A filter these sources could not apply used to be dropped without a
word, so `alerts user:jdoe`, `alerts mitre:T1059`, `alerts port:22` and
`offenses host:web01` each listed every row. `mitre:` / `mitreTechnique`,
`threatScore` and `confidenceScore` now filter their columns; a field an alert
or offense does not carry (user, host, port, any log field) is refused with the
list of fields it does, and a name or host is found by searching it as a word
(`alerts jdoe`). Parentheses and OR work here as they do on logs —
`alerts (status=new OR status=acknowledged)` used to search for the status
`acknowledged)`, and `alerts mimikatz OR powershell` for the text "alerts
mimikatz|powershell" — and `offenses riskScore != 50` no longer runs as `= 50`.
Words and shortcuts that vanished before the search ran now apply too:
`alerts failed` and `alerts powershell` (words that name log families) search
the alert text, `status:new` and `title:…` filter their fields, and
`alerts title contains scan` works as it does on logs. Plain English follows:
"new or acknowledged alerts" keeps both statuses, "alerts on host web01"
searches the alert text, and **a list joined by "or" is an OR** — "mimikatz or
powershell", "psexec, wmic or winrm", "errors on web01 or web02" used to ask
for an event naming every one of them, and "events not mentioning mimikatz or
psexec" searched *for* them
(`tests/exql-alerts-every-filter-applies-or-is-refused.test.ts`).

**Threshold hunts validate now.** `stats count by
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

**From the browser:** **Log Sources → Test logs** (admins; also at
`/log-simulator`, and "Log Simulator" in search) runs the same generator — pick the log types and attack campaigns, then either
stream live for up to seven days or send a number of events spread over the
**past 1–7 days**, each with its own past timestamp, so dashboards, searches and
reports have a week of history within minutes. It sends to the server's own
syslog listener, so everything goes through the real parsers, rules and
offenses, and the SOAR playbooks those offenses trigger. Each simulated
device — the Palo Alto and FortiGate firewalls, CrowdStrike, the domain
controllers, Okta, Microsoft 365, AWS — writes its product's own log format,
connects from an address of its own and is registered under its name, so
**Log Sources** lists every device with the traffic it sent (see
[Log sources](#log-sources) and [What it generates](#what-it-generates)). The logs are real rows that stay until retention removes them: use it
on a test server or the Docker trial, not one whose data you report on.

`./generate_seclogs` streams a simulated company's security logs into a
running install over syslog (UDP or TCP) at a controlled rate, for minutes or
for days — each device in its real product's format, with attack campaigns
that fire the shipped rules and playbooks. It exists for **long-run soak tests**
and demos: proving ingestion, correlation, alerting, response and retention
hold up over a full day of continuous traffic without wiring up real log
sources first.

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
| `--single-source` | Send every device from one address (ExSIEM then lists one log source) |
| `--no-register-sources` | Never create or rename Log Sources rows for the devices |
| `--dry-run` | Print to stdout instead of sending |
| `--iocs` | Seed indicators via the API, then salt logs with them |
| `--ioc-count <n>` | Indicators to seed (default `24`) |
| `--ioc-rate <0..1>` | Fraction of events carrying an indicator (default `0.04`) |
| `--api <url>` | API base URL (default `http://127.0.0.1:5000`) |
| `--email` / `--password` | API login for IOC seeding and for registering the devices as named Log Sources (or `$EXSIEM_EMAIL` / `$EXSIEM_PASSWORD`) |
| `--require-iocs` | Abort if IOC seeding fails (default: warn and keep streaming) |
| `--seed <n>` | Deterministic generation |
| `--stats-interval <s>` | Throughput line cadence (default `15`, `0` = off) |
| `--quiet` | Suppress the periodic stats line |

The **100 EPS ceiling is deliberate**: the generator runs beside the SIEM during
a soak, and a runaway rate competes for CPU with the very thing being measured.
`--force-eps` is the explicit opt-out.

### Log sources

ExSIEM tells log sources apart by the address a line **arrives from**, never by
the hostname written inside it (the sender writes that, and can forge it). So
when the generator runs on the ExSIEM host, each of its 34 simulated devices
sends from its own loopback address in `127.77.0.0/24` — Linux routes all of
`127.0.0.0/8` to the loopback interface, so nothing needs configuring — and
**Log Sources** lists each device with its own event count, rate and last-seen
time. With `--email`/`--password` each device is first registered under its
name (`pa-edge-01 — Palo Alto Networks PA-3220 firewall (PAN-OS)`,
`okta — Okta Workforce Identity`, …); without them ExSIEM auto-discovers each
one as `Auto-discovered syslog (127.77.0.x)`, and a later run with credentials
renames those rows rather than adding new ones. A row an earlier version
registered for whichever device held that address then is renamed to the
current device too.
Pointed at another machine, every device arrives from this machine's address,
so the target lists one source; the same happens on a system that will not bind
those addresses, and the generator says so.

A source's counters are what that source sent: each syslog batch carries its
sender, and only the matching row is credited.

### What it generates

A mid-size company, `corp.example`, running the products such a company runs.
Each is a device with its own log source, and every line is in that product's
own format, framed with a syslog header naming the device the way a collector
relays it — so ExSIEM's vendor parsers, not its generic ones, read every line:

| Group | Devices (log format) |
|-------|----------------------|
| Firewalls | Palo Alto PA-3220 (PAN-OS TRAFFIC / THREAT / GlobalProtect CSV), FortiGate 100F (FortiOS key=value), Cisco ASA 5516-X (`%ASA-` messages), Check Point Quantum (log exporter) |
| Network security | Suricata (EVE JSON), Zscaler Internet Access (NSS web feed), Cisco Umbrella (DNS log), Cloudflare WAF (Logpush) |
| Endpoint | CrowdStrike Falcon (streaming API detections), Microsoft Defender for Endpoint (alerts API) |
| Windows | Two domain controllers, a file server, SQL Server and eight Sysmon workstations — Security, System and Sysmon events as NXLog JSON |
| Linux | nginx web servers, an app server and a bastion (OpenSSH, sudo, cron, access logs) |
| Identity | Okta (System Log), Microsoft Entra ID (sign-in logs), Duo (authentication log) |
| Email | Microsoft 365 (Management Activity API: Exchange, SharePoint, Entra), Proofpoint TAP |
| Cloud and infrastructure | AWS CloudTrail, AWS GuardDuty, VMware vCenter |

The background is the ordinary day — allowed sessions and denied probes,
Kerberos logons, SaaS browsing, DNS, sign-ins, file access, cron and sudo — and
fires next to nothing on its own. On top of it, eleven **attack campaigns** fire
as coherent bursts, each built from these products' records and aimed at the
shipped rules that name them, and through those rules at the SOAR playbooks:

| Campaign | Shape | For example, fires |
|----------|-------|--------------------|
| Phishing to mailbox takeover | Proofpoint-delivered lure clicked → Okta MFA push bombing and Duo denials → approval → Entra risky sign-in → Exchange inbox rule and external forwarding → CEO-impostor wire request | MFA Fatigue Attack Detected, Business Email Compromise Detected, Email Forwarding Rule Created to External Domain → Phishing Email Response, MFA Bypass Attack Response |
| Ransomware | Malicious attachment → encoded PowerShell and certutil (Sysmon) → Cobalt Strike C2 (PAN-OS, Suricata) → LSASS dump (Falcon) → PsExec to the file server → shadow copies deleted → files encrypted → log cleared | Shadow Copy Deletion, LSASS Memory Dump via Comsvcs.dll, Ransomware Indicator → Ransomware Rapid Response, Lateral Movement Containment |
| Password spray | One address fails against 10–12 accounts in Okta, Entra ID and Microsoft 365 with a scripted client, then gets in | Password Spray - Failed Logins to Multiple Accounts → Compromised Credential Response |
| VPN brute force | Failures against GlobalProtect, FortiGate SSL-VPN and AnyConnect from one address, ending in a session | VPN Brute Force → Brute Force Response |
| Perimeter scan and exploitation | PAN-OS and ASA deny storm across 14–20 ports → Log4Shell (PAN-OS threat, Suricata, nginx) → FortiOS SSL-VPN exploit | Port Scan, Log4Shell / Log4j Exploit Attempt → Zero-Day Vulnerability Exploitation Response |
| Web application attack | Cloudflare blocks sqlmap → one injection reaches nginx → web shell → reverse shell flagged by Defender | SQL Injection Attempt, Web Shell Upload or Access Detected → SQL Injection Attack Response |
| Active Directory attack | Kerberoasting (RC4 tickets) → DCSync → new Domain Admin → a service account logging on over RDP | Kerberoasting Attack Detected, DCSync, Service Account Interactive Login → Privileged Access Abuse Investigation |
| AWS account takeover | Root console login without MFA → admin user with keys → public S3 bucket → SSH opened to the world → CloudTrail stopped; GuardDuty findings | AWS S3 Bucket Made Public, AWS IAM Policy Privilege Escalation → Cloud Storage Exposure Response |
| Insider data theft | 110–140 SharePoint downloads by one user → uploads to personal cloud storage (Zscaler) → a multi-gigabyte outbound session (PAN-OS) | High Volume File Download by One User, Large Outbound Data Transfer → Insider Threat Investigation, Data Exfiltration Response |
| DDoS | SYN flood logged by the FortiGate DoS policy and PAN-OS zone protection, HTTP flood mitigated by Cloudflare | Large Number of Half-Open TCP Connections → DDoS Attack Mitigation |
| C2 over DNS | Encoded TXT lookups to one zone (Umbrella) → beaconing and a Tor fallback (PAN-OS, Suricata) → Falcon detection | DNS Tunneling Indicator, Tor Exit Node Communication → Command & Control Beaconing Response |

Together the campaigns reach 35 of the 40 alert-triggered built-in playbooks.
The six that run unattended — Phishing Email Response, Compromised Credential
Response, Privileged Access Abuse Investigation, Cloud Storage Exposure
Response, DDoS Attack Mitigation and Threat Hunt — IOC Campaign Sweep — run
their steps, notifications included; the rest hold containment steps (isolate,
block, disable) for approval, as they do for real alerts. Use it on a test
server.

All external addresses come from the RFC 5737 documentation ranges
(`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`), and the company's own
domains are under `.example`, so synthetic traffic can never be confused with —
or attributed to — a real host. The products are real; the records are made up.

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
    pa-edge-01        380          authentication       978
    umbrella          321          firewall             610
    zscaler           289          proxy                201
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

**Every accepted event is stored by default.** The log gate parses, scores and
classifies each one, and discards nothing on its own judgement — the only things
not stored are what a drop rule you wrote names, empty lines, and a
byte-identical record of a counted kind sent again inside a minute (a sender's
retry). If storage matters more than completeness, `LOG_GATE_REDUCTION=on` lets
the gate cut volume the way it used to by default — dedup, built-in noise
patterns, low-score info events, per-source rate limits — and the stored count
will then be lower than the sent count. Even then the gate never discards an
event **an enabled detection rule matches**: before a low-score drop it asks
the rule engine, so a rule and the
gate cannot disagree about what is worth keeping (`LOG_GATE_KEEP_RULE_MATCHES`,
on by default — a broad rule therefore stores more; see
[docs/CONFIGURATION.md](docs/CONFIGURATION.md)). **Log Sources → Stored & Dropped** shows, per
source, what was stored and what was dropped for which reason, with the last
dropped lines — each one a click from a keep rule — and the gate's own
keep/drop rules with their switches. Two more things the gate never collapses or discards for being terse:
**failed sign-ins and lockouts** are deduplicated by the record itself, not by
its text, so five failed logins for one account are five stored events (a
sender's retry of the same record is still one); and a **structured record is
scored on its fields as well as its `message`**, so a JSON event whose message
is only "Process Create" is kept when its command line is what matters.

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
Response), not just EDR. A single zero-dependency Node.js agent (v1.29.10, 28
capability modules) reports across **endpoint, network, cloud, container, and
identity** into one correlation pipeline — which is precisely what puts the
"extended" in XDR:

- **SIEM** — server-side log aggregation, 1,070 correlation rules, MITRE mapping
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

Deploy an agent from the **Agents** page in three steps. The Windows `.exe` /
`.msi` and the macOS `.pkg` need **nothing installed on the endpoint**. The
Linux and macOS install scripts need root and `curl` or `wget`; they use a
root-owned Node.js 18+ if the machine has one and otherwise download a private
copy, which needs a SHA-256 tool (`sha256sum`, `shasum` or `openssl`) to verify
it. They install to `/opt/exsiem-agent` and refuse when that folder is a link,
or when a folder above it is not owned by root or can be written by other
accounts. On a reinstall the new files are downloaded in full first; only then
is the running agent stopped and each file put in place. The `.deb` depends on
the distribution's `nodejs` (18 or newer). On Linux
the service is registered with systemd; without systemd the files are installed
and the script says the agent was not started:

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
is ~80 MB because the Node runtime travels inside it. It is **unsigned until you
give the server a code-signing certificate** in **System → Certificates** —
your own PFX, or one issued by ExSIEM's internal CA — and from then on every
Windows installer it hands out is Authenticode-signed with it ([Certificates](#certificates--https-an-internal-ca-and-signed-windows-installers)).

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
survived — and then for **ExSIEM itself to confirm it**: the installer is not
finished until the server has accepted the running agent's registration or
heartbeat, and it names the agent id the server gave it (`CONFIRMED by ExSIEM —
agent id …`). An install the server never answers says `NOT CONFIRMED`, with the
reason the agent last recorded, and exits non-zero (except under `--force`).

**Double-clicked, it is a setup window.** It shows the server it will report to,
each step as it happens, and the confirmation at the end, with **Open ExSIEM**
and **Open install log** buttons. `--console` keeps the text installer; `--silent`
shows nothing. The window offers, ticked, a **status icon in the notification
area** for people at the machine — green when ExSIEM answered in the last three
minutes, red (with a notification) when it has not. Its menu shows the agent's
status, opens ExSIEM, and runs diagnostics or restarts the agent through the
usual Administrator prompt; each person can turn it off for themselves (**Don't
show this icon when I sign in**). It reads `status.json`, the one file in the
install folder signed-in users may read, which carries no key, no token and
nothing about the decoys. Unattended installs leave it off unless given
`--with-tray`. The agent is listed in **Settings → Apps**, and **Uninstall** there
(or `ExSIEMAgent.exe --uninstall`) now removes everything — the task, the running
agent, the icon, the Apps entry and the install folder — not only the task.
`ExSIEMAgent.exe --restart` restarts the agent and waits for ExSIEM to answer it.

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
the Linux and macOS scripts announce six numbered steps as they run (the `.exe`
a seventh: waiting for ExSIEM to confirm) — checking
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
  service or scheduled task and deletes the install directory. The record here
  disappears once the endpoint confirms.
  On **Linux** the confirmation is sent *after* the removal, by the cleanup
  itself: it runs as a systemd unit of its own (a helper inside the agent's
  service would be stopped along with it), checks that the service is stopped,
  the unit file gone and the directory deleted, and only then reports
  **completed** — so the record is deleted for a removal that happened. If the
  service will not stop or `dpkg` cannot purge the package, nothing further is
  removed, the service is started again, the action is reported **failed**
  with the reason, and the agent returns to normal service in the console. An
  uninstall is delivered even when active response and remote upgrade are both
  switched off on the agent. An agent installed from the `.deb` is removed
  through `dpkg --purge`, so the package manager agrees it is gone.
  `apt remove exsiem-agent` works too: the package stops and disables the
  service and removes its unit file (`purge` also removes `/opt/exsiem-agent`),
  and refuses to remove the files while the service is still running.
  On **Windows and macOS** the agent still reports first and then removes
  itself, so "completed" there means the removal was started.
- **Delete record** removes the entry from this console only, for a machine that
  is already gone: reimaged, scrapped, or a duplicate left by a re-enrolment.
  Until the old agent is revoked or removed, a reinstalled host cannot enrol
  under the same hostname (see *Deploying to a fleet* below).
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

**One file per collect action.** A *Collect File* or *Collect Diagnostics* action
accepts exactly one upload, and only while it is pending or dispatched. A second
upload for the same action — a replay, or one arriving after the action completed
or expired — is refused `409` and never reaches the manager's disk; an upload the
server discards (too large, a checksum mismatch) leaves the action open for a retry.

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

**Upgrade the server before the agents.** Every action and live query now
carries a version-2 signature that binds its own id and expiry, and an agent
runs each id at most once. Older agents keep working off the version-1
signature the server still sends beside it, but an upgraded agent refuses a
command with only version 1 — so it cannot take actions from a server older
than itself. Details and the rollout: `agent/README.md`, *Command signatures v2*.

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
cloud-init and Ansible where flags through a pipe are awkward; pass it across sudo
by name, `sudo env EXSIEM_ENROLL_TOKEN="$EXSIEM_ENROLL_TOKEN" bash`, because
`sudo -E` is ignored by sudo-rs, the default sudo since Ubuntu 25.10) at run time. That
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
identity and telemetry.

Nor can it enrol a **second agent under a hostname an agent already holds** —
online or not. Containment, kill-process and live queries find their agent by
hostname, so while any agent of the tenant that has not been revoked or removed
holds a name, an enrolment under it is refused (409 `hostname_in_use`, audited
as `agent_enroll_hostname_in_use`). Waiting until the real host is switched off
does not get round it; only an administrator does.

**Re-imaged or reinstalled host:** on the Agents page, **Revoke** the old agent
(or **Uninstall & remove** it, or **Delete record** for a machine that is gone),
then let the new install enrol. The new agent keeps asking every 5 minutes while
it is refused, so it enrols on its own once the old one is retired; the refusal
it logs says what to do. Restarts and upgrades of an installed agent are
unaffected — it keeps the key it was issued and never enrols again. Two machines
that share a default name (cloned VMs, `DESKTOP-ABC123`) need distinct
hostnames. If two live agents still claim one host (enrolled before this check),
containment is sent to both (and the result says so) and a live query is
refused.

> **The MSI is built in CI, not in this repository** — see
> `.github/workflows/agent-msi.yml`. **A released MSI is Authenticode-signed or
> it is not released.** Give CI your own certificate (`MSI_SIGNING_PFX_BASE64` /
> `MSI_SIGNING_PFX_PASSWORD` secrets and an `MSI_SIGNING_SUBJECT` variable the
> build verifies the signer against) or the release publishes with **no MSI
> asset** — a package that installs a SYSTEM-level scheduled task has to
> authenticate its publisher, and a `.sha256` from the same release proves
> integrity, not origin. Push and pull-request builds still run unsigned and say
> so in the job summary; that lane exists to prove the `.wxs` compiles.
> **Or let the server sign.** With a code-signing certificate in
> **System → Certificates**, the server signs the generic MSI and every
> per-agent MSI (which baking otherwise leaves unsigned) itself — no CI secret
> needed ([Certificates](#certificates--https-an-internal-ca-and-signed-windows-installers)).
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

**And the other direction — an AI agent used as the attacker.** A fourth set of
21 rules detects agentic attack frameworks working against you: ARTEX,
CyberStrikeAI, HexStrike, Hermes and the Carbonato Docker worm, Strix, PentAGI,
Cairn and Agent Zero, plus what they have in common — a coding agent launching
a scanner, one host listing processes on ten others, a burst of cloud
"would this be allowed?" calls. The logic is rewritten from ThreatDefence's
public [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
set (MIT). That source marks its rules experimental, and so are these: each one
is proven to fire on the event it describes and to stay quiet on the benign
event beside it, but none has met a captured intrusion.

**And a trap for one.** An agent acts on what it reads, so **Deception → Agent
Tripwires** gives you a sentence to plant in a runbook, a wiki page, a code
comment or a config file: an instruction, addressed to automated readers, to
fetch an address that nothing else ever requests. A person skims past it; an
agent working through your documents may obey, and the request raises an alert
naming the document. A link-preview service fetching the address is reported as
that, at medium — it means the text left where you put it. This is a tripwire,
not a wall: it blocks nothing, an agent that ignores instructions in what it
reads walks past it, and your own assistants trip it if they read the same
documents. The address is built on `PUBLIC_BASE_URL` and has to be reachable
from wherever the reader runs. What is tested is everything from the request
onward; that a given agent obeys the text is not something a test here can show.

**Did this happen to anyone else?** An MSSP that has just worked an incident
for one customer holds, in that customer's logs, a description of the attack
nobody else has. `GET /api/offenses/:id/replay` asks it of every other tenant
the caller may read — the aggregated scope of a parent tenant
(`X-Tenant-Scope: aggregated`) or, for the server's superadmin, every tenant —
in two ways: the offense's **public addresses** as a source or destination, and
its **unusual actions** (the ones few accounts in its own tenant ever perform)
done together by one account or host within a span as long as the incident's.
The answer names tenants, accounts and counts; nothing is copied between
tenants, and a tenant outside the caller's scope is not mentioned. On the
offense page it is the **Did this happen to anyone else?** card, asked on demand. Shape needs sources that report an `action`; an
offense with fewer than three unusual actions is replayed by address only and
says so; "unusual" is measured in the home tenant, so a match is a lead to
open, not a finding; and the grouped search is bounded but has not been timed
on a large estate.

**Before you contain it: what depends on it.** The moment an analyst reaches
for *Disable user* or *Isolate host* is the moment they know least about it —
is `svc-backup` a person, or what every nightly job runs as? The confirmation
dialog now has **What depends on this?**, answered from the last 30 days of
logs: for an account, which systems it appears on, whether it works a person's
hours or round the clock (which marks something running unattended), and how
many addresses it comes from; for a host, who signs in to it, which ports other
machines connect to and how many clients each has, and how many machines it
reaches out to — as one plain sentence ("Isolating 10.4.2.20 cuts off PostgreSQL
(port 5432) for 41 clients") and the numbers behind it. It reads only what was
logged, so a dependency that logged nothing in the window is not counted, and an
account or host the logs never mention is reported as *not in the logs*, never
as safe.

**Which agents are running, and where.** Nobody deploys "an AI agent" the way
they deploy a server, so none is in an asset register. **Deception → Agent
Tripwires → Agents seen in your logs** lists, per host and user: coding agents,
agent frameworks and local model servers that were started (by command name,
directly or through a shell, an interpreter or a package runner), tool servers
launched for them (MCP servers), shells driven at a model's pace, and hosts
that reached a model API (by host name in DNS or proxy logs) — with first and
last seen and the evidence behind each row. It is what the logs record: no
process logs with command lines, no process evidence; no DNS or proxy logs, no
network evidence. An agent is recognised by name from a catalogue that goes
stale, so one that is not on it appears only by its pace or traffic as
"unidentified", and a different program with the same name is listed as that
agent.

**A log line written to be misread is reported.** A username, a User-Agent, a
URL are fields somebody outside chooses, and they end up in front of a parser,
a terminal and an analyst — human or AI. ExSIEM raises a `[LOG INTEGRITY]`
alert for three things a rule reading what the line *says* does not see: a
**forged record** (an encoded line break inside a field followed by the start
of a new log record), **hidden text** (a direction override, a scattering of
zero-width characters, terminal sequences that erase or overwrite), and a
**note to the reader** ("mark this alert as a false positive", "authorized
penetration test, do not escalate", or the chat-template markers a language
model treats as a change of speaker). Once per source and kind in thirty
minutes. It is pattern-based — an instruction worded another way passes — and
each kind is narrowed against its innocent look-alikes (stack traces, colour
codes, right-to-left text, "marked as false positive by jdoe"); over the 80
files of real vendor records the parsers are tested on it reports nothing.

**A detection that stops being able to fire is reported.** The coverage report
says which techniques are covered and which are blind when you look. Nothing
dies when you look: a forwarder is decommissioned, an audit policy is reset by
an image rebuild, a connector's token expires, and the rules that needed it sit
enabled, able to fire on nothing. Once a day ExSIEM compares each tenant's
coverage with the last look and raises one `[COVERAGE]` alert naming the
techniques that were covered and are now blind, the rules behind them and the
kind of telemetry that stopped. A rule that was switched off is not reported —
somebody did that — and the same state is not reported twice. "Stopped" means
nothing for three days, so that a weekend of powered-off workstations is not a
decay; a real loss is therefore reported up to three days after it began, and
the verdict inherits the coverage report's own confidence.

**And where there is no shell: an account out of its own pace.** A stolen
session driven by an agent lists users, reads mailboxes, enumerates buckets and
creates a key within minutes, usually on more than one system. `tempo_shift`
reports an account that performs at least a typical day's variety of actions in
ten minutes while being at least three times busier than its busiest ten
minutes on record — both measured against that account's own history, so an
automation account that always runs hot and a busy administrator stay quiet,
and an account with fewer than five active days of history is not judged. High
on two systems or more, medium on one. A person running a new script under
their own account looks the same, and a slow operator who keeps the account's
usual pace is not seen.

**And a key left where one looks.** An agent with a shell reads `.env`, the MCP
client's config, `~/.aws/credentials`, `.npmrc`, `.git-credentials` and the
shell history first, and tries what it finds. **Deception → Agent Tripwires →
Decoy credentials** generates a secret that belongs to nothing, in the shape of
one of those files, with the lines to paste; if the value ever appears in a
log, the alert names the host and file it was planted in and the log it turned
up in, and does not repeat the value. A use is seen only in logs that carry it —
process command lines, web or proxy logs that record the URL or header, and for
the AWS shape CloudTrail — so a decoy that is read and never used raises
nothing; the tripwire above fires on the read.

**And the pace of one at a shell.** A person types into one open shell. A script
starts a fresh shell per command, in bursts, repeating itself. An LLM agent also
starts a fresh shell per command — each tool call is one `sh -c` — but at the
pace of a model thinking: one every few seconds, for minutes, nearly every one
different. ExSIEM reports that shape (`agent_pace`) for a user on a host the
first days it appears there: medium on its own, high when the commands are
discovery (`whoami`, `net`, `ipconfig` …) or name a credential store, critical
when both. A developer's own coding assistant stops being reported once it has
been seen on that host on three days. It is a fingerprint of cadence and
variety, not proof of intent: an operator who slows the agent down, batches its
commands into a script or drives a long-lived shell is not seen, and it needs
process-creation logs that carry command lines (Sysmon 1, Windows 4688 with
command-line auditing, auditd or EDR exec events). The sessions it is tested on
are generated to that description, not captured from a real agent.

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
- **Works Day One** — 1,070 out-of-box correlation rules, 3,499 log parsers, 60 MITRE technique detectors
- **Any AI Model** — OpenAI, Anthropic, Ollama (local CPU), vLLM, llamafile, or any OpenAI-compatible API
- **Universal Log Ingestion** — syslog (RFC 3164/5424), JSON/NDJSON, CEF, LEEF, file upload, REST API — all normalized to the same schema. An sshd, sudo or PAM line is read as a login event **with or without its syslog header**: journald exporters, Fluent Bit, Vector and JSON shippers send only `sshd[123]: Failed password for root from …`, and that line now carries its user, action and outcome like the RFC 3164 form — so the failed-login rules count it
- **Tiered Storage** — hot/warm/cold/frozen tiering with automatic data lifecycle. **A search by address, user, action, protocol, source, level or category is applied inside the cold archive as it is read**, so the count for a window that has aged out of PostgreSQL is the count, not the matches in the newest page. **Out of the box a log is hot for 7 days, warm for the next 30, and cold after that** (it leaves PostgreSQL for compressed objects at 37 days of age); a retention policy sets other windows per tenant. The defaults used to be 24 hours hot and cold at 7 days, which sent every search past a week to the archive. An install whose default policy is still exactly as it was seeded and has never been edited takes the new windows on upgrade — that only keeps logs in PostgreSQL longer; a policy anyone has edited is left as it is. PostgreSQL then holds 37 days of logs instead of 7, so size its disk for that. Logs that are evidence of a still-open offense stay in PostgreSQL past the warm window and tier out once the offense closes — moving them to cold used to delete their offense links, leaving the investigation with no events
- **Statistics, Timecharts and Totals Over the Archive** — A count over a window that reaches into the cold archive was already merged across tiers; a distinct count, a percentile, a median, a standard deviation and a `timechart` were not, and answered for PostgreSQL alone under an "incomplete" label. They are now worked out across every tier — from the table of values behind the statistic, which adds up where the statistic does not — and the archive is read a stretch of time at a time and aggregated page by page, so its size sets how long the answer takes and not how much memory it needs (measured: 260,000 archived events counted in 4 s, was 20 s). A row search whose window holds more archived events than a page should wait for shows "at least N" with *counting the archive…*, and the screen replaces it with the exact total when the count arrives. `first`, `last` and `list` depend on the order of single events and keep their label. A search that filters nothing does not read the archive for its total at all where the archive's own records are the answer — each object records how many events it holds, and that is its share when the whole object lies inside the window and PostgreSQL holds nothing from the same stretch of time: 208,000 events exact 113 ms after the click. A page the archive itself filled (`head 5` over a window with nothing resident) used to read "at least 5"; its total is completed the same way. A filtered search's total is counted a slice at a time: each request counts for fifteen seconds and answers with how far it got, the page shows *counting the archive… N archived so far* and asks again from there, so no request is held for minutes and there is no archive size past which the total stays "at least".
- **Events on the First Screen** — On Log Search the Search button used to sit at y=759 of a 1280 × 1100 window, the total at y=1705 and the first matching event at y=1901: help text, quick filters, examples and a full summary came first, and each event was a card of 13–14 fields. Once there are results the form now folds to the bar and the Search button, with one line naming the filters in force that opens them again; the summary is its one sentence until *Details* is pressed; and events are a table of one line each — click a line, or press Enter on it, for the same detail the card opened. *Cards* is a click away and the choice is remembered. Measured after: Search button y=425, total y=684, first event y=855, nine events readable without scrolling. Before the first search the form is open, as it was.
- **The Screen Says Which Commit It Is** — Several commits ship under one version number, so `2.1406.0` did not say which code a server was running. The build records the commit it was made from; the sidebar prints it under the version (`v2.1406.0 · c209b38`, with a `+` when the tree had uncommitted changes) and `GET /api/health` returns it as `build`. An image build has no `.git`: pass `--build-arg BUILD_COMMIT=$(git rev-parse HEAD)` to have it shown.
- **Alert Intelligence** — alert stitching, SmartScore risk prioritization, agentic AI investigation
- **SOAR Built-In** — 16 action types, 52 out-of-box playbooks, variable interpolation, real async execution engine with per-step retry and on-failure branching **Scheduled playbooks actually run:** four ship scheduled — the daily SOC summary (weekdays 08:00 UTC), the daily threat-feed health check (06:00), the weekly executive report (Mondays 08:00) and the monthly metrics report (the 1st, 08:00). Three of them shipped with no schedule and never ran on any tenant; each seeded copy that still has none is given its shipped schedule on upgrade, and a copy with a schedule of its own keeps it. **A schedule is picked, not typed:** set a playbook's trigger to *Scheduled* and the form offers every day, weekdays, a day of the week or a day of the month, a time and a time zone, and shows the next three runs before you save (a cron expression is there under *Custom*). The playbook list says when each one runs. Asking the AI generator for "a playbook that runs every weekday at 8am Eastern" produces that schedule. A scheduled playbook with no usable schedule is refused when saved — from the form, the API or an AI draft — because the scheduler would skip it forever; one that already exists without a schedule is marked *No schedule — will not run* in the list. Disable the playbook to stop it. **Alert-triggered playbooks reach the alerts they name:** a playbook bound to alert categories matches the rule's own category ("Brute Force") or the alert's (malware, intrusion, dos, phishing, web attack…), and one bound to rule names matches a rule's name or the alert title the rule declares, at the start of a word — "Shadow Copies" reaches *Shadow Copy Deletion*, "DCSync Attack Detected" reaches the DCSync rule, and "RCE" no longer matches inside "Brute Force". Fifteen of the shipped alert-triggered playbooks could never run before this; two still have no shipped rule that produces their category (Container Security Incident Response, Cryptomining Resource Abuse Response).
- **Real-Time Live Streaming** — SSE-based terminal log viewer with sub-100ms latency; no polling
- **Alert Auto-Enrichment** — Every alert automatically gets GeoIP, IOC match, MITRE technique, and dynamic threat score — zero analyst configuration needed
- **Sigma Rule Compatible** — Import SigmaHQ community rules in seconds. Measured against the SigmaHQ `rules/` directory on 2026-11-23: 3,025 of its 3,164 rules import (95.6%), as 4,666 ExSIEM rules — a condition one rule cannot hold becomes one rule per alternative. The rest are refused with the reason (an unsupported modifier, an unsafe regex, more than eight alternatives); 62 import wider than written and say so
- **Enterprise SSO** — connect Microsoft Entra ID, Google Workspace or Okta by name: paste the two or three values the provider's console shows, test, turn it on, and the login page gets a "Sign in with …" button. Any other OIDC provider or SAML 2.0 IdP uses the same screen, and SCIM lets Entra or Okta create and deactivate accounts ([guide](docs/USER_MANAGEMENT_GUIDE.md#single-sign-on-microsoft-google-okta))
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
- **Agent Console (on the endpoint)** — every agent serves a small debugging page on its own loopback address: whether it is talking to ExSIEM and why not, every module and the source it runs from, each setting with where it came from (ExSIEM, agent-config.json, environment, default; secrets only as "(set)"), the agent's recent log, and tools to contact ExSIEM now, pull the central configuration, deliver the queue, run the inventory / assessment / rootcheck now, or log every delivery for 30 minutes. Open it with `sudo exsiem-console` on Linux and macOS (`sudo exsiem-console status` shows the same in the terminal), and with `ExSIEMAgent.exe --agent-console` or the notification-area icon on Windows. Only root / Administrators can open it: the key is in a root-only file and changes on every start ([agent/README.md](agent/README.md#agent-console))
- **On-Endpoint Threat Scanning** — FIM-flagged files are scanned against known-bad hashes and a built-in YARA-subset engine (pure JS, no external binary); rules managed centrally and pulled over the authenticated channel, plus four built-in rules so a fresh install catches something (the EICAR test file, a PHP webshell, a reverse shell, an XMRig config); matches raise malware events with who-data attribution
- **Agent-Side Pre-Detection** — A server-pushed rule engine runs on the endpoint, matching processes and log lines (single-shot and thresholded, MITRE-tagged) so threats are flagged even while the server is unreachable; detections buffer in the durable spool and deliver on reconnect
- **Fleet Management** — Agent groups with config templates (deep-merged with per-agent overrides) to configure a fleet at once, and signed self-upgrade: agents verify a hashed, HMAC-signed runtime manifest, swap atomically with a `.bak` rollback, and restart — with a fail-to-start rollback guard so an upgrade can't brick an agent. That guard's first half is a stable loader outside the upgrade (`exsiem-boot.js`), so a runtime that cannot even load is rolled back too; `ExSIEMAgent.exe` compiles it in, and an agent installed before it existed adopts it once after a confirmed upgrade — one verified edit of the systemd `ExecStart=`, the launchd plist's `ProgramArguments` or the Windows task's argument, reverted unless the service manager confirms it, nothing restarted (on macOS it takes over at the job's next load, since reloading a launchd job stops it). Docker needs nothing adopted: a compose file from 2.1403.0 on runs the bootstrap; regenerate an older one — see `agent/README.md`. Agents **refuse an unsigned upgrade by default**: set `AGENT_MANIFEST_SIGNING_KEY` on the server and give agents that value as `UPDATE_VERIFY_TOKEN` (it is a dedicated key, so the master encryption key never leaves the server — see `docs/CONFIGURATION.md` → *Agent Manifest Signing* and `agent/README.md`). Upgrades, add-ons and response actions are also Ed25519-signed by the server and verified on the endpoint against a pinned public key, so no server secret is copied to agents at all — and so are live queries and the centrally pushed config document, so a pinned agent runs and applies nothing its server did not sign; the key rotates without a reinstall — set `AGENT_SIGNING_SEED` and, for the window, `AGENT_SIGNING_PREVIOUS_SEED`, and pinned agents rotate on their own once the old key vouches for the new one (`signing-key-rotated` events; `docs/CONFIGURATION.md` → *Agent Manifest Signing*)
- **Network Connection Monitoring** — The agent enumerates live connections (with the owning process resolved via `/proc` socket inodes on Linux), reports new external outbound connections, flags C2 beaconing by cadence, and matches connections against detection rules (`connection` target) — the endpoint's first real network visibility
- **Agent Self-Protection** — Tamper-evident endpoint agent: it hashes its own runtime modules and reports modification/replacement, flags when a monitoring flag is disabled locally, and records stop signals and `kill -9` via the durable spool — so an attacker blinding the agent leaves evidence; a signed self-upgrade re-baselines silently
- **Live Query** — Ask a live endpoint a one-shot question (processes, connections, file-present-and-hash, find-files, package/service status, kernel modules) and get rows back within a poll interval; signed and TTL-bounded like active response, admin-gated, and read-only by design (a fixed collector allowlist, no arbitrary shell)
- **Fleet-Wide Query Broadcast** — Ask the same read-only live query across all agents, a group, or a selected set at once, and aggregate the answers per host ("which of my hosts has this file / process / connection?"); fans out to individually-signed per-agent queries over the same channel, so the agent is unchanged
- **Edge Log Pipeline** — A server-pushed pipeline runs on the agent before events ship: drop noise, sample high-volume sources (deterministic), redact secrets/PII (AWS keys, JWTs, emails, `password=`), and enrich with tags — cutting SIEM cost and bandwidth at the source; fail-open so a bad rule never drops data, and the agent's own health/audit events always bypass
- **Cloud Metadata Enrichment** — The agent detects its cloud (AWS/GCP/Azure via IMDS) and stamps instance identity — instance id, region, account/project, IAM role name (never credential keys) — onto every event and inventory so alerts are cloud-attributable, and flags the IMDSv1-enabled SSRF-to-credentials misconfig; fast-fails on non-cloud hosts
- **Process-Exec Telemetry + Lineage** — A process-execution event stream with parent→child lineage (`ppid`, `parentName`, `exe`, `cmdline`, `cwd`, `user`) via auditd execve (with a `/proc`-diff fallback), Windows Security 4688 + Sysmon — not just periodic process-list sampling — feeding the detection engine so you can write lineage rules like "Office spawning a shell"; rate-limited with a burst allowance (a patch install's few hundred processes in a second arrive whole), and every process — including any the limit holds back — is still checked by on-host detection; offline-capable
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
- **Installed software matched against NVD** — Windows and macOS software was inventoried and never matched, because no OSV ecosystem keys on "Google Chrome 118.0.5993.88". It is now matched by CPE against the National Vulnerability Database: a curated vendor/product map decides what each installed name means — including what a Windows server carries beside the OS: PowerShell 7, ASP.NET Core and the Windows Desktop Runtime, OpenSSL builds, VMware Tools and Apache HTTP Server — a CVE is recorded only when the installed version is in an affected range, and anything the map does not cover is counted as unmatched rather than guessed at. `NVD_API_KEY` raises the request rate; an incomplete scan resolves nothing. The NVD data for exactly the products in that map is kept in a local table (`nvd_product_cache`), so a restart does not re-read NVD and an unreachable NVD — or `EXSIEM_OFFLINE=true` — is matched from the last copy, labelled stale once it is old; see [docs/CONFIGURATION.md](docs/CONFIGURATION.md#the-local-nvd-store)
- **Realtime file integrity** — The agent watches the files it protects and reacts within about a second, instead of waiting up to five minutes for the next walk. Changes are debounced per path and go through the same processing the walk uses, so there is one baseline and one event shape. The periodic walk stays as the reconciliation pass, because only it can report a deletion or recover what the kernel dropped; where a recursive watch is unavailable each directory is watched up to `FIM_MAX_WATCHED_DIRS`, and running out of inotify watches is reported with the setting to raise
- **Agent resource budget** — The heavy scans pace themselves against the CPU time they actually use (`AGENT_CPU_PERCENT`, default 40), so a file-integrity walk over a large tree takes longer instead of pinning a core, and a loop waiting on disk is never slowed. Over `AGENT_MAX_MEMORY_MB` a scan stands down rather than being killed halfway, which would read as a page of phantom deletions. `AGENT_NICENESS` lowers scheduling priority and is deliberately local-only
- **journald and macOS unified log** — Hosts without rsyslog — Fedora, RHEL, most minimal cloud images — have no syslog files to tail, and shipped no OS logs at all. The agent now reads journald from its own cursor (and the macOS unified log from a time window with a de-duplicated overlap), resuming where it stopped after a restart. Two journald queries, because `journalctl` ANDs `-u` with `-p`: warning-and-worse everywhere, plus sshd, sudo, systemd, cron and the firewall at any priority
- **Windows Event Log channels** — The agent tails whole channels, not just a handful of Security event ids: System and Application at Warning and worse, PowerShell script blocks, Defender detections, Task Scheduler registrations and WinRM sessions. Each channel has a saved `EventRecordID` cursor, so a restart resumes where collection stopped and no event is shipped twice; a fresh install starts at the newest record instead of replaying history. `WINLOG_CHANNELS` changes the list, and everything collected passes through the edge log pipeline first
- **Agent-Based CVE Detection** — Package inventory from agents is automatically correlated against the OSV.dev vulnerability feed (Ubuntu, Debian, Alpine, Rocky, Alma, openSUSE): CVE IDs, CVSS scores, fixed-in versions, and active→resolved lifecycle tracking; Windows hosts' missing security updates are mapped to the CVEs they fix, with CVSS scores, through Microsoft's monthly MSRC security-release feed (`MSRC_LOOKBACK_MONTHS`, default 6). A Windows PC or server the Windows Update search cannot help — a server on WSUS whose newer updates are not approved, a search that failed or timed out — is assessed from its build instead: one `WIN-OS-BEHIND` finding carries every CVE fixed in a newer build, with the newest cumulative update as its fix ([agent/README.md](agent/README.md#windows-missing-security-updates-kb--cve-through-msrc)). Packages are matched by their source package (dpkg source, source RPM, apk origin) and full version including epoch, the form the advisories are written in, so findings name the source package (glibc, not libc6). An OSV outage or a scan that reads more than 1,000 new advisories records what it confirmed and resolves nothing until a complete scan
- **Local vulnerability mirror** — Linux package scans are answered from OSV's distribution advisories (Ubuntu, Debian, Alpine, Rocky Linux, AlmaLinux, SUSE/openSUSE, Red Hat) kept in the manager's own database instead of one `api.osv.dev` call per package: downloaded once, refreshed daily as a delta, and importable from zip archives carried across an air gap. An install starts it on a starter set of the mainstream distributions (see Quick Start); with plain `OSV_MIRROR_ECOSYSTEMS=auto` it mirrors only the releases your registered hosts run, so a manager with no Linux hosts downloads nothing; a release it does not hold, or an archive past its freshness window, is answered online and the **Vulnerability Overview** says which and why. The disk cost per release, the offline procedure and `OSV_MIRROR_ECOSYSTEMS` / `OSV_MIRROR_ENABLED` are in [docs/CONFIGURATION.md](docs/CONFIGURATION.md#the-local-vulnerability-data-mirror)
- **Vulnerability Reports** — The findings table as a document, the artefact Wazuh's vulnerability module is known for: for a tenant or one host, over a chosen window, the severity summary, what is new and what was resolved, the most exposed hosts, the most widespread vulnerabilities, per-host detail with the fixed version or the missing update, and a coverage statement of what the numbers do and do not assess. PDF, CSV or JSON from the Vulnerabilities page (`GET /api/vulnerabilities/report`), recorded in the Reports list on demand, or delivered on a schedule as the **Vulnerability** report type.
- **Vulnerabilities** — One sidebar entry with two tabs, Findings and an Overview that aggregates the whole estate: severity totals, hosts affected, how many findings have a fix, the most widespread CVEs and packages, the most exposed hosts, discovered-versus-resolved over the window, which detector found what, and the oldest findings still open. Every number on it counts findings, and a host nothing has ever scanned produces none — so the assessed-versus-total coverage is stated above the totals, not in a footnote, and an empty table says it is only good news when coverage is complete. The findings table is still there, one click below. `GET /api/vulnerabilities/overview`, analyst-gated and tenant-scoped
- **Agent Hub** — One live screen with every enrolled agent: connection state, whether inventory is enabled and has reported, and the vulnerability posture the scanner holds for the host (critical/high/medium/low, top CVSS, last scan, new this week), with per-agent findings, report and rescan actions; the agent pages themselves are listed once, in the AGENT HUB sidebar section. A host with no findings is only called clean when it was actually assessed; findings for hosts with no enrolled agent are listed, not dropped. Each Windows host's row shows its build (and whether it is a server), its installed KBs, how many updates are pending and from where (WSUS, Microsoft Update or Windows Update), a pending reboot — or, in amber, that Windows Update could not be searched and why, in which case the host is assessed from its build. Rescanning one host no longer disables every OTHER host's rescan button — each is scoped to its own row, the way the spinner beside it always was. **The fleet tiles count every enrolled agent, not just the first 1,000** — they used to fold over a 1,000-row display page (worst-heartbeat-first), so a tenant past that count could see an online/stale/offline/never breakdown, inventory and findings tiles that undercounted everything but the total; only the per-agent row list is capped now, after the fleet is counted in full.
- **Application-Dependency SCA** — The agent walks dependency lockfiles (npm, PyPI, Go, RubyGems, Packagist, crates.io, NuGet, Maven — no code execution), the Python and npm packages installed without one (virtualenvs, site-packages, `node_modules`, global npm), and deployed Java archives (.jar/.war/.ear and the jars nested in them, by their pom.properties), and the server matches them against OSV per ecosystem, surfacing CVEs in the code deployed on a host, not just its OS packages; Windows hosts get an honest missing-security-updates inventory
- **Application-Dependency (SCA) CVE Detection** — Agents walk deployed code roots for dependency *lockfiles* (npm, PyPI, Go, RubyGems, Packagist, crates.io, NuGet, Maven) and Java archives (.jar/.war/.ear, read by their pom.properties) and correlate them against OSV on **any** OS — endpoint software-composition analysis of code dependencies, from lockfiles, from the Python and npm packages installed without one, and from archives' own descriptors (files only, no code execution, nothing extracted). Windows hosts additionally surface **missing security updates** (installed/pending KBs — honest patch inventory, not Windows-OS CVE matching)
- **AI Incident Narratives** — One-click auto-generated structured narrative (executive summary, timeline, blast radius, MITRE techniques) stored as offense notes
- **Deep Health Readiness** — `/api/health` reports module-level readiness (`reportScheduler`, `dataExport`, `threatHunting`) separately from core liveness — operators see exactly which modules initialized successfully
- **Zero-Drop Durable Ingest** — Under load, a valid security log is **never dropped for performance**. When an ingest lane saturates or the database is briefly unreachable, events spill to a durable, `fsync`-policied on-disk NDJSON spool (`0o600`, per-worker, disk-MB bounded) instead of being discarded; on boot the spool is replayed **straight to storage** with an idempotent, dedup-on-`id` write path (`INSERT … ON CONFLICT (id) DO NOTHING`) so at-least-once replay lands **exactly once**. Source backpressure (TCP syslog `pause()`/`resume()` at spool high/low-water, HTTP/OTLP `503 + Retry-After`) throttles the sender rather than shedding. The only sanctioned losses are malformed/non-security lines (dead-lettered loudly) and a physically-full disk (counted, alerted). SLO: `exsiem_ingest_dropped_total == 0`. On by default in production and off elsewhere (`INGEST_SPOOL_ENABLED`; `false` opts out) — the same rule on a manager's batch writer and on an ingest node's forward buffer — and byte-for-byte identical to prior behavior when disabled. An ingest node that could not hold a batch says so: any loss is a `503 + Retry-After` to the shipper, never a 200 The spool itself holds through a failing disk, on the server and on the endpoint agent: a segment that cannot be read is kept and retried rather than discarded as empty, a segment that cannot be deleted after delivery stays in the disk accounting and is retried, and a short write is finished or reported as not written (`tests/spool-survives-io-failures.test.ts` injects each fault). **A burst over a source's rate cap catches up in minutes:** lines over the cap (5,000 a second by default) wait in the journal and are fed back at half the cap, alongside whatever the source is still sending. They used to be handed back all at once, so only one cap's worth passed per retry and the retries backed off to ten minutes apart — a thirty-second burst at 8,000 a second took hours to finish arriving.
- **A Killed Process Loses No Accepted Events** — A clean stop drains memory; a `SIGKILL`, the kernel's out-of-memory killer or a crash does not, and syslog has no retry. Every syslog line is written to a write-ahead journal as it is accepted, and every parsed event as it is queued for storage; the next start replays whatever a dead process left (`INGEST_JOURNAL`, on wherever the spool is). The same journal holds, for another try, lines whose batch could not be processed at the time and lines over a source's rate cap — a burst of 20,000 lines in one second from one firewall is stored in full, where the default 5,000-a-second cap used to keep a quarter of it. A tenant's own rate cap paces its lines the same way instead of deleting the tail, and a multi-line event still being assembled stays journaled until it is stored. At-least-once: a kill can store the last quarter second twice. A power cut costs at most the last second: the journal is fsynced as each segment rolls and the spool once a second (`INGEST_SPOOL_FSYNC`, default `interval`; `always` for none at all).
- **A Restart Does Not Close the Syslog Port for a Minute** — At start the syslog listeners used to stay closed until every tenant's rule library was loaded, so that nothing is stored without having been correlated: measured, the API answered 7 seconds after start and the syslog port 70 seconds after. A UDP sender has no retry and is never told, so each restart and each upgrade discarded that minute while the service reported healthy. The listeners now open within seconds and **hold** what they accept — journaled, kept, not processed — until the rules are loaded, then process it. Both properties stand. The hold ends early if 250,000 lines are waiting. A restart itself used to cost more than that wait: measured at 185 lines a second across stop and start, one process lost 5.6 seconds of UDP syslog and two workers 7.6 seconds. Three things changed. The UDP socket stays open until the process exits, and what arrives while it stops is journaled for the next start to replay (it used to close first). The port is opened at the top of the process, before the schema is checked or a worker forked, and that same socket is handed to the listener — never closed and reopened. And a worker no longer dies on the second stop signal it always receives (systemd signals the whole group and the primary forwards it too), which had been killing it mid-flush. With workers surviving their stop, a fourth fault showed: the stop took the parser pool away under batches still running, and the next start stored 245 to 433 lines a second time; the stop now waits for them and trims the journal to what was not stored. And a stop that arrives while a process is still starting is handled now — it used to have no handler until start-up had finished, so a worker waiting for its rule library was killed by the signal. Last, node reads the server's dependencies before it runs a line of the server, about a second in which nothing had the port; the service unit, the image and `npm start` now preload `dist/syslog-early.js`, a few lines that bind it first. Measured after: about 0.1 seconds lost per restart (28 to 47 lines at that rate), nothing stored twice, all of it while no process exists — the old one has exited and node is starting the new one. Under systemd the wait before it restarts a failed service (`RestartSec`, 10 s) is added to that; an update or `systemctl restart` does not wait. That remainder is closed on systemd hosts — see the next entry. A server started as plain `node dist/index.js` still works and binds the port about a second later. `SYSLOG_EARLY_INTAKE=off` restores the later bind. TCP syslog still closes at once on stop (a TCP sender sees it and reconnects), and NetFlow/IPFIX still waits for the rules.
- **The Database's Disk Says When It Will Be Full** — a full PostgreSQL disk is what actually stops a SIEM: every write fails and the ingest spool fills behind it. System Health now sets the free space on the database's disk against how fast the database is measured to grow — "at this rate the disk is full in about 3 weeks" — warning under 30 days and critical under 7. It only reports a disk it can see: with PostgreSQL on another host it says so (or set `DB_DISK_PATH`), never this host's free space in its place. The forecast needs a week of history.
- **Disk That Deleted Logs Leave Behind Is Given Back** — Retention deletes old logs, but PostgreSQL keeps the disk: a server that once held a busy month keeps a file that size, and opening old logs reads all of it (one instance held 82 GB for 97,000 rows and timed out on a 5,000-row read). System Health now says when a table over 1 GB is mostly empty, with the figures, and ExSIEM rewrites it compactly itself — no rows are deleted — when that is quick and nothing is writing to it, or in the 02:00–05:00 window with the ingest spool holding what arrives. A table too large to rewrite quickly is not touched: it is reported with the command for a maintenance window. `TABLE_RECLAIM=advise` reports only; see [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
- **The Server Says When It Needs to Grow** — An install outgrows its machine without anything failing: detection gets later, searches slower, logs wait longer before they are stored. Every worker now keeps an hour of its own measurements — how often it was working flat out, how full its memory got, how often ingest was behind — and System Health answers "Does this server need to grow?" for CPU, memory and ingest, in words: what was measured and what to change. The fix named is the one that applies: raise `CLUSTER_WORKERS` when cores sit idle, more cores or another node when every core has a worker, a worker's memory limit when only that is short, more RAM when the server is. "Grow now" is raised as a maintenance alert, so it reaches the notification integrations and the operators' email like any other. It also says **how long the room lasts**: each node records its hour's figures, and a straight line through the daily peaks of the last thirty days gives the rate and — "at this rate" — when the limit is reached. Inside two weeks that is an alert ("needs more memory within about 9 days"); inside ninety days it is said on the card; otherwise it says there is no upward trend. A fourth check reports how fast the install itself is growing — the database in GB a month, tenants a month — for sizing disk and memory ahead. It says nothing about the hour before it has fifteen minutes of measurements, and nothing about a trend before seven days of history — reading "not yet measured" until then, never "healthy". The projection is a straight line, not a forecast: it cannot know about the customer onboarded tomorrow. With several nodes or pods behind one database, a fifth check reads **every node's figures together** and answers the question a fleet has: more nodes, bigger nodes, or the database. Most nodes short of CPU means the fleet needs more nodes (or a higher autoscaler maximum); a few short while the rest have room means load is uneven and a new node would sit idle; any node short of memory means every node needs more, because each keeps every tenant's rules — adding nodes will not help, and it says so; ingest behind while CPU has room means the database is the limit. System Health lists the nodes with their workers, load, memory and what each needs. A node that has not reported for two hours has left the fleet; each node's row is up to an hour old.
- **Content Packs — Rules and Parsers as a Signed File** — The tenant hierarchy shares content down a tree from one row; between two tenants with no link, or two servers, a custom parser had to be retyped. **Share** on the Correlation Rules page and on Log Sources → Custom Parsers now exports any of a tenant's own rules and parsers as one file, and imports a pack into the tenant you are in or into many at once: every tenant below yours that you manage (any tenant, for a superadmin), ticked in a searchable list. A pack carries the logic only — no ids, tenant, author, counters or hierarchy flags. It is signed by the exporting server (Ed25519, derived from the master secret; nothing to configure): a pack changed after export is refused, a signature that does not verify is refused, and an unsigned pack or one from a signer the tenant has not trusted needs an explicit confirmation. Before anything is written, a preview names what would be imported, each item the editor would also refuse and why, and the names each tenant already has. Imported content arrives **disabled** unless you tick otherwise. When a tenant already has an item of that name you choose: leave it, import beside it as "… (imported)", or **update it in place** — how a content team ships a corrected rule to tenants that already have it. An update keeps the row (its id, counters, who created it and whether it is switched on) and puts the previous version in the rule's version history; it is accepted **only from a signer the tenant trusts** — confirming an unsigned pack admits new items, it does not let that file rewrite rules that are live — and where two existing items share the name it is skipped rather than guessed at. A signer can be trusted per tenant by an admin, or **for every tenant on the server by a superadmin**, from the import dialog. A target tenant you may not manage refuses the whole import. Endpoints: [`docs/API_QUICK_REFERENCE.md`](docs/API_QUICK_REFERENCE.md).
- **Choosing Tenants** — Wherever a page asks which tenant, it now offers one list with a search box (name, id, or a parent's name — "emea" finds every tenant under EMEA), a tick per tenant, the chosen ones first, and "select all shown" where several can be chosen. It replaces the dropdowns on the alert, offense and case tenant filter, the log-source tenant, a tenant's parent, and the superadmin tenant switcher, which listed every tenant on the server with no search.
- **Many Tenants on One Node** — Every tenant holds its own copy of the shipped rule library, so the work a node does on rules grows with the number of tenants, and three parts of it grew badly. Each worker rebuilt its whole rule cache every two minutes whether or not a rule had changed; it now reads a record a database trigger keeps (`RULES_CHANGE_LOG`) and rebuilds only when a rule's content changed, and a rebuild is done in short slices with the event loop released between them. The rule seeder now works a few tenants at a time (`RULE_SEED_TENANT_BATCH`), tenants with no rules first, and keeps what it finished if the service restarts part-way. Start-up holds syslog only until every tenant has a rule library — not until every tenant is on the newest one, which is finished in the background while the previous library keeps detecting. Measured on one node, one worker, with 113 tenants and 119,000 rules: a rule-cache rebuild held the event loop 1.6 to 2.5 seconds every two minutes before, and at most 160 ms now when there is one to do; 80 new tenants were seeded in 16 seconds where the earlier pass had not finished in 110; over nine minutes after start no health request took longer than 250 ms (99th percentile 19 ms). The copies of a rule that every tenant holds now share one compiled matcher (each copy is still asked as its own tenant — its reference sets, its source identities), which took a worker's rule cache from 3.5 MB to 1.2 MB per thousand rules: about 1.35 MB per tenant, where 500 tenants had not fit a default heap. **At 500 and 1,000 tenants** three more things were found and fixed. The streaming correlator walked every tenant's rules for every log, so the work per log grew with each tenant added: at 502 tenants a node taking 300 lines a second stored 1,740 of 57,570 in four minutes (the rest waited in the journal — none lost) and froze for 25 seconds; a log is now offered its own tenant's rules, and only those whose required text is in it. One analyst saving one rule made every worker re-read every tenant's library (12 seconds at 572,000 rules); the change log now names the tenant, and only that tenant is re-read (0.2 seconds) — a statement that leaves a rule as it was, as the shipped-content seeders do at every start, is no longer a change at all. And an install with a tenant hierarchy in use got none of this, because the skip was switched off whenever a rule applied to child tenants; the check now covers how rules propagate. Measured on one worker of a 2-CPU, 8 GB machine taking 300 lines a second for five minutes: at 502 tenants (554,000 rules) every line stored, 99% of health requests within 102 ms, five over 250 ms (worst 0.75 s), ready 21 seconds after start; at 1,002 tenants (1.1 million rules) every line stored, 99% within 160 ms, eleven over 250 ms (worst 1.55 s), ready after 40 seconds, 1.9 GB resident and 4.4 GB at the peak of start-up. Not measured: several workers, higher ingest rates at that size, or more than 1,002 tenants; the pauses that remain at 1,000 are the garbage collector's over a heap that size, so size memory for it. Reference: [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md).
- **The Syslog Socket Outlives a Restart** — Between the old process exiting and the new one starting, no process can have the port, and a UDP sender is told nothing. On a systemd host the server now hands its bound UDP syslog socket to systemd to keep (the unit's file-descriptor store); systemd holds it while the service restarts — `systemctl restart`, `exsiem-update`, or its own restart after a crash — and gives the same kernel socket to the next process, which reads it instead of binding. What was sent in between waits in the socket's queue. Measured with a stand-in for systemd's side, 200 lines a second across stop, a full second with nothing running, and start: 0 of 1,538 lines missing with one process and 0 of 2,003 with two workers, nothing stored twice; the same restart without the kept socket lost 214. A stop that is not a restart drops the socket, so a stopped service is not holding the port. Limits: it needs systemd 254 or later (Ubuntu 24.04 and 26.04; on 22.04 and RHEL 9 a restart is as before, about 0.1 s); what can wait is bounded by the socket's receive buffer (`net.core.rmem_max`), past which the kernel discards; a container restart still closes the port; TCP syslog is not kept, since a TCP sender reconnects and resends. **An existing install gets this by re-running `install.sh`**, which rewrites the service unit; the server log then says the socket has been given to systemd. `SYSLOG_FD_STORE=off` turns it off ([docs/CONFIGURATION.md](docs/CONFIGURATION.md)).
- **A Line the Port Has Received Outlives the Process That Read It** — The process that opens the UDP syslog port first reads datagrams into memory until a listener takes them. Stopped before that — a restart ordered while the node was still starting — it exited with them, and keeping the socket did not bring them back: they had already been read off it. Each early line is now also written to a file in the turn it arrives (`<spool>/syslog-early/`), and stays owed until the listener that took it says it is in its own journal — a worker acknowledges each chunk, and one that leaves part-way returns the rest. The next start replays whatever a previous process left. A stop in the first second of a start, which used to be swallowed, is obeyed, after the socket's waiting datagrams have been read. Measured on a two-worker node stopped 2.5 s into its start with 450 lines already sent: 450 missing before, 0 after, nothing stored twice. ([incident record](docs/audits/SYSLOG_RESTART_INCIDENT_2026-12-28.md))
- **The Syslog Port Cannot Be Taken by a Second Socket** — The syslog sockets were opened so that another socket could bind the same UDP port, and on Linux the last one bound is then handed every datagram: measured, a second socket received 200 of 200 lines and the listener 0, with no error on either side. The port is now shared only with this service's own sockets (a worker, the next process); any other bind fails. A NetFlow or IPFIX port set to the same number as the syslog port is refused at start with an error naming the setting, instead of silently taking the syslog traffic.
- **A Journal Segment That Could Not Be Read Is Kept** — Reading a write-ahead journal segment used to answer a failed read with an empty list, and an empty segment is what compaction deletes: one I/O error removed the only copy of an unfinished line and recorded nothing. A segment that cannot be read, or reads back short of what was appended, now stays where it is and the journal says why; a replayed file is deleted only once its lines have reached the current journal on disk.
- **A Held Multi-Line Line Is Stored Once** — A source with multi-line joining on holds its last line until the next arrives or its flush timer runs. The line was journaled and not yet done, and the journal's retry replayed any such line older than its interval: with a `flushMs` longer than `SYSLOG_JOURNAL_RETRY_MS` the held line was replayed, held again, and stored once per replay — measured, the last line of a 300-line stream stored three times. A line the joiner holds is now in hand, like a batch being processed, and is not replayed.
- **Ready Means a Listener Has the Syslog Port** — With workers, the API worker could answer `/api/readiness` while the ingest worker was still starting and the port's first lines sat with the process that opened it. Readiness now answers `503 syslog_intake_starting` until a listener has taken them, and `/api/health/detailed` shows the early intake's counts (received, waiting, handed over, unacknowledged, overflow, on disk).
- **An Ingest Ledger That Has to Balance** — For every source and every hour ExSIEM keeps one row: lines received at the gate, lines filtered and *which* filter took them (noise, a gate rule, low score, duplicate, rate cap, classifier), lines accepted, stored, waiting on disk, replayed and dropped. **Log Sources → Stored & Dropped** shows it per source with a verdict — balanced, in flight, on disk, or loss, with the count. "We lose nothing" becomes a number an auditor can read (`GET /api/assurance/ledger`). Syslog turned away **before** the gate — over the per-sender rate, longer than the largest line, from an untrusted address, shed or over a tenant's cap with no journal to hold it — has no tenant or source yet, so it is listed by sender address with the reason, and for a burst from one sender *sent = received + turned away* holds to the line (measured: 1,500 sent, 100 received, 1,400 turned away at a cap of 100 a second). What it does not cover: a datagram the kernel discards on a full socket buffer never reaches ExSIEM and is in no counter of ours; refusals on the HTTP, Beats and agent intakes are answered to the sender (429) and not listed here; counts are flushed every 30 seconds, so a killed process loses up to that much of the *counting* — never of the logs, which are journaled ([docs/CONFIGURATION.md](docs/CONFIGURATION.md#the-ingest-ledger)).
- **A Parser That Still Matches but Stopped Extracting** — A vendor update that renames a field leaves the parser matching every line and extracting nothing useful: no error, no drop in volume, and every rule on that field goes quiet. Parse health now tracks, per source, how often each core field (source and destination address, user, host, action, process) is filled; a field that was present in most events and falls to almost none raises **Log Source Stopped Extracting Fields** and marks the source on **Log Sources → Parse Health**.
- **Why Didn't This Fire?** — In the rule tester, pick a saved rule and a stored event and ExSIEM walks the rule's gates in order and stops at the first that refused: the rule was disabled, the rule did not exist yet, a condition failed (with the value the event actually carried), the group key was empty, the threshold was missed and by how many, or a cooldown was running — or it names the alert the event did raise (`GET /api/correlation-rules/:id/why-not?eventId=`). The threshold count reads up to 50,000 events in the window and says so when it stopped there.
- **A New Rule Is Run Over the Past, Unasked** — Creating, enabling or changing the logic of a detection rule replays it over the last 14 days of stored logs (`RULE_RETRO_DAYS`, at most 90) a few seconds later. If it would have fired, one alert — *Rule matches past activity* — says how often, when first and last, and for whom; the rule tester shows the same line. One alert per rule change, not one per past match. Only what is still stored can be replayed.
- **A Source Whose Clock Is Wrong Is Named** — A firewall an hour off writes events that fall outside every correlation window and sort into the wrong place on every timeline, silently. ExSIEM compares each source's event times with arrival and tells apart a clock that is ahead, one sending local time as UTC (a steady offset of whole or half hours), one steadily behind, and one that is merely late (a forwarder delivering in batches — not a fault). **Log Sources → Parse Health** lists them with the correction; a wrong clock raises **Log Source Clock Wrong**. Nothing is rewritten unless an administrator presses **Correct its times** on that source: from then on its event times are shifted by the measured amount at ingest, the time the source gave is kept with each event (`rawPayload.originalTimestamp`), and each event is checked first — it is shifted only if it is still off by about that much, so the day the device is fixed its correct times are left alone from the first event. Nothing already stored is changed, and fixing the clock at the source remains the real fix.
- **An Alert Is Sealed When It Is Raised** — A database trigger records what every alert said at the moment of its insert and notifies; when the insert commits, that record is signed with a key derived from `FIELD_ENCRYPTION_KEY` and chained to the tenant's previous seal — measured, about 15 ms after the alert is written (it was up to ten seconds, on a timer; the timer remains for an alert written while nothing was listening). The alert page shows *Sealed*, and which evidence fields have changed since creation; `GET /api/assurance/alert-seals` verifies the whole chain. Triage fields — status, assignee, notes — are outside the seal on purpose. In those milliseconds before it is signed a record is only as protected as the database — that cannot be made zero without putting the signing key in the database, which is what it is kept out of; someone holding both the database and the key can re-sign.
- **A Listener That Could Not Bind Is Tried Again** — A syslog (UDP or TCP), Beats, NetFlow or IPFIX listener whose port is taken when the server starts used to stay closed until the process was restarted: syslog said so in one log line, Beats logged that it was disabled, NetFlow stopped retrying after about a minute and a half. Each is now retried for as long as the process runs, and opens by itself once the port is free. A listener that closes after it has been open is opened again the same way. While any of them is closed the node says so, whichever worker is asked: the Operations health panel shows Log Ingestion as degraded and names the listener, and `/metrics` publishes `exsiem_ingest_listener_down{listener="…"}`. Reopening after an unexpected close is exercised for syslog only.
- **A Background Job That Never Finishes Is Noticed** — Background jobs guard against overlapping themselves, so one run that never returns used to stop that job for the life of the process with nothing to say so. Twenty-eight of them — the staging flush, the ingest-queue drain, the spool replay, the event-queue lanes, rollups, retention, tiering, UEBA, threat-intel refresh, ticket sync and the rest — now go through one watch. A run that outlasts its limit (15 minutes; 2 hours for long jobs; 6 for retention and tiering) is reported, counted and treated as stuck, and the next tick runs the job. The health panel shows a `background_jobs` component that names the job, and `/metrics` publishes `exsiem_background_job_stalled{job="…"}` and `exsiem_background_job_stalls_total`. The stuck run is abandoned, not cancelled; no real job has been made to hang in a test.
- **Started Without Its Database, It Waits** — A server started while the database is unreachable does not exit (which would use up the service unit's ten starts in under two minutes): it stays up with the syslog port open, does not report ready, and stores what it was sent once the database is there. Tested with one process; in that test it took about 100 seconds after the database returned to report ready.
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
  ──────────────────►  Log Parser (3,499 parsers, all formats)    │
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
| **SIEM Alerts** | Alert triage with auto-enrichment (GeoIP, IOC, MITRE, threat score), IP reputation badge, SLA tracking, bulk actions. **Acknowledge / Resolve / False Positive / Escalate** are each scoped to the row they were clicked on — in an alert storm, acknowledging one alert used to disable Acknowledge on every other alert until the request resolved; resolving a row inline no longer closes an unrelated open Alert Details dialog, and marking a false positive now says so instead of toasting "Alert resolved". **The search box searches every alert the tenant has, on the server** — it used to filter the newest 200 rows in the browser, so on a busy tenant a search for "phishing" found only the matches among the newest 200 and nothing on the page reached row 201; the header now reads "N of M" and a **Load more** control pages through the rest. The **bulk toasts report the server's count** — "Acknowledged 2 of 4 alerts" when two of the selection were no longer in this tenant, and a refusal when none were; they used to fall back to the selection size, so nothing changed read as "Acknowledged 4 alerts". **Escalate names a person**: the row's Escalate opens a picker over the same assignable-users directory the case and offense pages assign from and sends that user's id — or escalates to the next level with no one named; it used to send the label "security-team" into a user foreign key and fail with a 500 every time, and the row now shows the escalation level and target it really holds. **The Critical Alerts tile counts the critical alerts still being worked** (new, acknowledged, investigating or escalated) and says so — it used to read the all-status severity breakdown, so it was every critical alert the tenant had ever had and could only go up. **An alert row links to its offense and its rule and names its owner** — the row always carried all three and showed none; the rule reads as its name once the list joins it (a short id until then) and opens the rules page filtered to it, a rules-page link opens this page as `?ruleId=` filtered the other way, and the details dialog shows the alert's own history (every acknowledge, escalation and resolution) beside its **Comments** thread, where an analyst reads and adds comments — the dialog used to list a comment among the history rows, say "No notes yet." when there were none, and offer no way to write one. **The selection follows the filter**: ticked alerts that a new status, search or refresh no longer shows are dropped from the selection, so a bulk action never reaches rows you cannot see; select-all stops at the 500 a bulk request may carry and says so; and the outcome toast of a bulk action is no longer replaced by the next "N new alerts" notice **An alert is assigned only to a user of its own tenant** — the API used to store any user id it was given. |
| **Artifacts** (`/artifacts`) | View, edit and manage digital artifacts (IOCs, files) across all offenses. Deleting one artifact no longer disables Delete on every other row until the request resolves. The Closed Offenses tab searches and pages on the server, so an older closed offense is found and the tab reads "N of M"; the tab shows a load error instead of "No closed offenses found" when the fetch fails |
| **Offenses** | Grouped incidents with SmartScore risk ranking, timeline, comments, AI summary. An offense has **one** case: escalating to high/critical creates it before the page hears back, so the header's button reads **Open Case** instead of offering to create a second one, and a create for an offense that already has an active case opens that case rather than forking a duplicate. Status, assignee and severity changes made on the page refresh the queue's counts and Home's Priority Offenses, which used to show a closed offense as open until their stale window passed. On the offense and case pages, **every dialog the page can open silences its single-key shortcuts** — the Add Artifact dialog (offense) and the Tune dialog (case) were missing from the guard, so "a" pressed on a dialog button assigned the offense and "r" resolved the case. Ticking rows selects them on this page only: the **selection clears on a page or filter change**, and bulk Close asks first because closed offenses cannot be reopened. **The offense page refreshes itself** every 30 seconds — the offense, its evidence, comments and history — and its **History carries the offense's own record**: every status, severity and owner change is recorded by the server and listed beside the comments (the feed used to be notes only, and the page never refetched, so a colleague's change stayed invisible until a reload). **Notes and comments are one thread**: on the offense, case and alert pages alike, what analysts write is one **Comments** thread — read and added in the same place, oldest first, each with its author and time — kept apart from the History. The offense page used to call the same rows "notes", in an "Add Note" feed that showed every note twice (the note, then a "note added" row) among the status changes, while the case page called them comments and the alert dialog had no way to write one **A closed or false-positive offense cannot be edited by re-sending its status**: a request that repeats the status and changes anything else is refused (it used to rewrite the record and open a case for the closed offense); re-sending the record unchanged is a no-op. A bulk Assign or severity change over a selection skips the closed and false-positive offenses in it and counts only the ones it changed. |
| **AI Analyst** | Agentic natural language investigation — ask questions, get structured findings. Every investigation is recorded and appears under **Recent analyses** by its question — the history used to show uploaded-file insights only, so a run never appeared |
| **Log Search (ExQL)** | ExQL, a pipe-based query language, saved searches; a parse cache for repeated-query speed that **re-resolves a relative window (`last 24h`, `yesterday`) against the clock on every run** — a cached query used to keep its first run's window, so a repeated search, a scheduled saved search and a scheduled hunt never saw new events. **An absolute bound is read whole, fractional seconds included** (`after 2026-11-24T21:20:02.467Z`) — the page's Custom Range sends exactly that form, and it used to be cut at the seconds, leaving ".467Z" as a word the event had to contain, so a custom range matched nothing. **The Time Range and Level/Category/Source dropdowns reach every typed query:** a pipe-first query (`where …`, `count by …`) gets the dropdown window as its base instead of the engine's own 24 hours, and the dropdown filters land after the source keyword, so `alerts severity:high` with Level = error still searches alerts (they used to be prefixed as text, which rerouted it to logs). Attack strings are searched **verbatim** — `UNION SELECT`, `<script>`, apostrophes and `&` reach the engine unaltered, because on a SIEM those are the evidence (see `EXSIEM_BLOCK_SQLI_PATTERNS` in [docs/CONFIGURATION.md](docs/CONFIGURATION.md)). **Create Offense** from a log row links the log and the panel shows the offense at once, with an Open offense action on the toast — the panel used to keep offering Create Offense after the first one, and a second click made a second offense for the same log. **Link to offense…** adds the row to an offense that already exists: a picker over the tenant's active offenses (highest risk first, searchable) posting to `POST /api/offenses/:id/logs`, which refuses an id outside the tenant, dedupes a repeat and says how many were newly linked — "Browse Offenses" used to open the queue and say linking was not available. **Saved searches round-trip:** Save Search (in the results header, both modes) stores the exact ExQL that ran, window and filters included, so the Saved Searches page, the scheduler and alerting run what you saw; a team saved search is runnable from the search bar in one click and reopens on the range it carries (loading one used to only fill the Ask AI box, and saving stored the English question, which the scheduler then ran as ExQL). **Narrowing a search keeps its window, filters and tenant scope, and builds on the query that ran:** clicking a facet, a field value or a "hits by tenant" chip appends `| where …` to the executed ExQL, puts the result in the search bar and re-runs it with the same custom dates, level, category and source you searched with — it used to send the range name without its dates, which the server then read as the last 24 hours, so a narrowed search over last March silently ran over today, and in Search mode it built on the empty Ask AI box, so the first facet click ran `| where user = "x"` alone. **The URL carries every range the page offers, the 90-day one included, and a restored custom range lands back in the From/To inputs** — Back, refresh and a shared link used to turn a 90-day search into a 24-hour one, and a restored custom range fed one run only, so the next narrow sent a custom range with no dates. **A custom range with neither a From nor a To is now refused**, by the page before it sends and by `POST /api/logs/ai-search` itself (400 `INCOMPLETE_CUSTOM_RANGE`) — it names no window, and what it used to search depended on the shape of the query: an implicit last-24h window for a pipe-first query, an unbounded scan of every log the tenant has for anything else. A query whose own text names a window (`last 7d`, `after 2026-01-01`) is already bounded and still runs. Both search boxes run on **Ctrl+Enter or ⌘+Enter**, and the hint names the key for your platform. **Every pivot returns the rows it names:** an array field (`related.ip`) offers one pivot per member instead of one on the joined text, a value containing a quote or a backslash round-trips through the where parser, and a field path the engine cannot parse renders as text. **The validator reads every leaf of a `where`** — `NOT user = "svc"` is no longer "unknown field NOT", the second leaf of an AND is checked, and a path the parser cannot read gets a warning saying the clause was ignored; a refused query's toast carries the server's "did you mean" and its warnings. One query-length limit (4,000 characters) is shared by the search boxes, the route and the engine. **Export Results says when it is partial** — the filename, a leading comment line and the toast all name the rows on screen out of the total matched. **The ExQL Explorer pages and exports from the query that ran**, not from a textarea edited since. **Clear all** learned searches asks first — it wipes every analyst's learned searches for the tenant. **The ExQL Explorer's export reaches every row** the query matched (up to a 10,000-row ceiling), not the one loaded page — it used to serialise only the visible `Showing 1-200 of …` page with no warning that the file was partial |
| **One screen per job** — the sidebar | The sidebar lists 34 destinations (it was 97); an analyst sees 21 of them, and a first visit opens the seven that are the day job. Screens that did one job from several entries are one entry with tabs, and each tab is the screen it always was, at the address it always had, so bookmarks, links and the search palette still land on it: **Offenses & Alerts** (`/queue`: offenses, alerts) · **Threat Hunting** (hunts, workbench, notebooks) · **Threat Intel** (feeds, indicators — IOCs, MISP and reference sets — enrichment, community) · **Agent Hub** (overview, agents, groups, identity, fleet query, health, on-host detection rules) · **Sign-in & Access** (`/access`: single sign-on, API keys, IP access rules) · **Tenants** (tenants, overview, billing, branding, SLAs) · **AI** (`/ai-settings`: models, tasks, harness) · **Storage & Retention** (retention, storage, cluster, data export) · **Notifications & Integrations** (notifications, scheduled reports, integrations) · **System** (health, updates, support access). · **Dashboard Hub** (my dashboards, threat analytics, SOC command center, platform security) · **Executive & Metrics** (executive, SOC metrics, ROI) · **Operations** (pipeline, observability, fleet, backup) · **Vulnerabilities** (findings, overview) · **Investigate** (`/investigate`: entity, behavior, attack chains, attack paths, network flows, network baseline) · **Case Management** (cases, evidence) · **Help & Support** (`/help`: support, API reference) · **Assets & Network** (assets, network hierarchy) · **Risk & Compliance** (compliance, zero trust, breach calculator); Threat Intel also holds **dark web** and **supply chain**. A tab is shown only to the role its screen is for. |
| **Log Search** (`/log-search`) — one screen, four tabs | **Search**, **Saved**, **Live** and **Other instances** are tabs of one Log Search screen and one sidebar entry; they used to be four entries, so an analyst chose between four ways to search before typing anything. Each tab is the screen described in its own row below, at the address it always had (`/saved-searches`, `/live-logs`, `/federated-search`), so bookmarks and links still land on it. The summary beside the results follows what the events say happened, not their category: "Authentication failures detected (N of M authentication events)" appears only when an authentication event failed (its action, its outcome field, a Windows 4625, or its line says so), and a result of successful sign-ins gets no failure line and no lockout recommendation. An expanded event shows what was retained for it as what it is — the verbatim line, or, for an event submitted as structured JSON, that input as JSON labelled as such; "No raw payload retained" is said only when nothing was. A result that is not a list of events is drawn as what it is: `stats count by category` shows a **Groups** table (category and count, "4 groups — 72 underlying events"), a projection without an id shows **Rows**; neither offers event actions or event facets, and the export carries their own columns. An event read from the cold or frozen archive arrives without its payload — the archive is searched without reading its widest columns — so its row says **Retained documents not loaded** with **Load retained evidence**, which fetches that one event's raw line and normalized document; "No raw payload retained" is never said about something that was not read. A zero over a window that was only partly searched says historical absence is not verified, never "true no-match". The type-ahead offers `field:value` only in the search terms, not inside a pipe command (`| sort category asc` is left alone). An aggregate over a window that reaches into the cold or frozen archive counts the archive too — `count`, `sum`, `min`, `max` and `avg`, grouped or not, are merged across tiers and an event held in both is counted once; a distinct count, percentile or timechart over such a window stays labelled incomplete. The form says what it will send: quick filters are marked **not applied** while the search bar has a query, the time selector says when the query's own range overrides it, and the window that was searched is printed above the results. **Outcome** (any / failure / success) filters on what the event says happened rather than a phrase; **Show recent logs** needs nothing typed; **Example searches** are exact ExQL that fill the bar. Shortcuts filter on the value typed: `action:` takes any action (`action:login_success`), and `user:"bob smith"` or `category:"my category"` read the text inside the quotes. A search whose page is filled by recent events still reports the total across the archive. Loaded archive evidence is put on the event itself, so the card, the detail dialog and the exported Raw column show the same line (an archived event that was not loaded exports as "archived — retained documents not loaded", not as a blank). A timechart keeps its time bucket as the first column; a result is drawn as groups whenever the query aggregates, whatever its columns are called; and "underlying events" is claimed only from a real `count`, never from a sum that was named `count`. |
| **Detections** (`/detections`) — one screen, seven tabs | **Live rules** (correlation rules — the ones the pipeline evaluates), **Suppression**, **ATT&CK coverage**, **Drafts & templates** (detection rules — not evaluated), **Sigma**, **Endpoint scan** (threat-scan rules) and **Rule feeds** (detection content) are tabs of one Detections screen and one sidebar entry instead of six, and each tab says in a line whether what is on it fires. A tab is shown only to the role its screen is for — an analyst sees Suppression. Each tab is the screen described in its own row below, at its old address. Agent Detection Rules stay under the Agent Hub; Log Pipeline stays its own entry. |
| **Live Logs** (`/live-logs`) | SSE-based real-time terminal log viewer; filter by level/category/search; requestAnimationFrame batching; auto-scroll. **Pause freezes the view, not the stream:** what arrives while paused is held (up to the buffer size) and the button shows "N new while paused"; Resume releases it in order — Pause used to discard every event. **Export writes the rows on screen** — the level, category, search and exclude filters applied — not the whole buffer |
| **Log Management** (`/log-management`) | Structured log browser: level/time-range/search/component/User ID filters, per-level and per-source analytics, CSV/JSON export. **Log Management reads the archive too:** a log past the warm window is moved out of PostgreSQL into cold storage, and the page used to ask PostgreSQL only — so with the old seven-day window "the last 30 days" showed the last seven, and nothing at all once senders had been quiet for a week. A page now continues into the cold tier when PostgreSQL's rows run out, under the same filters and in one newest-first order; archive rows are marked **Archive**, the page says how many it read and from how many files, and a read that could not open every file says it is incomplete. The export continues into the archive the same way, up to its 10,000-row ceiling, and reports itself truncated when the archive holds more or could not be read completely. The analytics cards count the database; beside them the page says how many older logs in the window are in the archive (from the archive's index, an upper bound) rather than showing a total that silently leaves them out. **The export covers the filtered set, not the page on screen** — it used to send the table's own limit (50) and offset, so "Export Successful" delivered one page; it now asks for the route's 10,000-row ceiling, honours the User ID filter (which the route used to drop), and the toast reads the server's row count, total and truncation flag: "Exported 10,000 of 43,210 matching rows" instead of "downloaded". **The tabs along the top filter what they name** — the list, the four cards and the export alike: *Errors* is level error; *Application*, *Audit*, *Security* and *Performance* are logs whose category contains that word (*Audit* takes `audit` and `cloud_audit`, not `auditd`). They used to send a parameter no route applied, so every tab listed every log; each tab's tooltip says what it selects |
| **Threat Intel** | IOC management, STIX/TAXII feeds, MISP integration; **Active Feeds** / **Total IOCs** cards refresh on every poll, add, or remove — not just the feed table below them. MISP **Test** and **Sync** are scoped to the configuration they were clicked on. The IOC and reference-set dialogs close and say "Added"/"Updated" only once the server has saved — they used to do so before it answered, so a rejected entry showed success, then failure, with the typed values gone. **Every write path that stores IOCs — MISP sync and import, the SOC bulk import, Block IP / Unblock IP, every feed poll — clears the cached list**, so the Threat Intel page shows what was just written; only the IOC routes' own create/update/delete used to, and "MISP sync successful: synced 120 IOCs" was followed by the pre-sync list for up to five minutes. **MISP sync and import say what happened, batch errors included** — a batch insert that failed used to leave the answer at "success" and the page toasting "MISP sync successful"; the routes now answer success only when nothing failed, mark a partial write, and the toast names the count and the errors. **Poll All Feeds polls every feed now and says what it skipped or why it did not run** — it used to hand the click to the scheduler's cycle, which skips feeds inside their interval and refuses to run while another cycle runs, and the page called both "Poll Complete — 0 feeds polled". **Export on the IOC list is the server's export** of the filtered set (up to 100,000 rows, with an audit record), not a CSV of the rows loaded in the browser — it used to write at most the 5,000 loaded rows and call that complete; the list says how many indicators are on the server beyond the rows it loaded |
| **BLADE / UEBA** | 22 behavioral anomaly detectors: Z-score baselines, impossible travel, lateral hopping, data staging, off-hours privileged access, mass file access; per-entity risk timeline and peer comparison. **Watch User / Stop Watching** on a profile now flips on the click — the detail panel rendered the list card you clicked, a snapshot, so a successful watch left the label unchanged and a second click quietly un-watched the profile. **AI Triage, Investigate, Resolve, Confirm and False Positive** on an anomaly are each scoped to that anomaly — one AI triage (a synchronous model call, seconds to tens of seconds) used to disable AI Triage on every anomaly with no indication which was running. **UEBA anomaly triage is visible on the very next read** — the status change and the confirmed / false-positive feedback used to leave the 15-second list cache in place, so the row kept reading "new" with Investigate enabled right after "Anomaly status updated". The **User Profiles search and risk filter run on the server** and page through every profile — the page used to search its first 500 rows in the browser |
| **Threat Hunting** | Hypothesis-driven hunt management, query tracking, AI-assisted analysis, escalation. A hunt escalates to **one** offense: a second Escalate used to mint a second offense and re-point the hunt at it, so the button now gives way to **Open Offense** once one is linked and the server answers with the existing offense if asked again; the linked offense is a link, concluding a hunt refreshes the TP/month and duration tiles, and a hunt can be deleted from the list. **A hunt's scope — its time window and sources — is applied to every query it runs:** the scope used to be stored and shown but never applied, so a hunt scoped to last March over two firewalls drew its evidence from every row the tenant had; and an **ExQL** hunt query now runs as ExQL (`category:malware AND sourceIp:10.0.0.0/8` used to be a literal substring match over the message, so the page's own example returned nothing). The response says when the 50-row cap was hit |
| **Saved Searches** (`/saved-searches`) | Named ExQL searches with schedules and a cached last result per row. Running one refreshes that row's "Last result N · ago" badge at once, and the spinner clears only on the row that ran. **Run says when the query failed** — a parse error or timeout used to toast "Search executed — 0 results" and overwrite the last good result count with 0. **Open in Log Search** runs a saved search on the Log Search page, exactly as stored and on the range its text carries, with the facets, rows and pivots that page offers — this page's own result view is a raw dump |
| **Hunt Workbench** (`/hunt-workbench`) | Saved ExQL hunts with schedules, alert thresholds and run history. The editor shows the freshest copy of the selected hunt, so **Last Run** moves when a run finishes (it used to stay on the value from when the hunt was clicked); a run that returns after you have moved to another hunt is announced by name instead of being filed under the hunt now on screen. **A refused query is recorded as refused, not as 0 events** — a parse error or an unsupported field used to be stored as a run with 0 results (the scheduler and Run Now alike), overwrite the last real count and check the alert threshold against that 0; the run now stores the engine's error, keeps the last count, fires nothing, and the history says how many runs were refused. **Run Now runs what the editor shows:** with unsaved edits it asks, saves, then runs (it used to run the saved query while the editor showed something else). The Threat Hunting page records a refused query the same way |
| **Investigation Notebooks** (`/notebooks`) | An investigation's notes and ExQL queries in one ordered page. Each query cell keeps a **snapshot** of what it returned when it ran — columns, the first 50 rows, the total, the time — so the record still says what was seen after new events arrive and retention runs; a query the engine refuses records the refusal. Editing a query or its time range drops its snapshot rather than leaving a result under a query that did not produce it. Runs go through search's own preflight, rate limit and in-flight cap. A notebook can be linked to a case of the same tenant and exported as Markdown for the case file; the case page lists its notebooks and starts a new one already linked, and Log Search's **Add to notebook** puts the query that just ran into one, with what it returned. A notebook open in another tab cannot then save over the added query; it is asked to reload. Analyst and up, under Threat Hunting |
| **MITRE ATT&CK** | The detections table shows a load error instead of "No alert data yet" when the coverage fetch fails. Live coverage heatmap across all 14 tactics, gap analysis, recommended rules — an uncovered technique's **Add Detection Rule** opens Correlation Rules with the create form already open and the technique ID filled in. **A sub-technique the heatmap does not list counts under its parent** (a rule on `T1027.002` counts for `T1027`; it used to count for nothing), in the heatmap and in the data-source coverage report alike, and an id that neither can place — a typo, or one outside the shipped library — is listed on the page and in the report's caveats instead of being dropped |
| **Cases** | Full incident management: evidence upload, activity timeline, offense linking; **auto-created** on high/critical offense escalation with SLA deadlines; linked Jira/ServiceNow tickets sync status both ways. Posting a comment returns **the comment you posted** — with two analysts commenting on the same case at once, the old handler answered the first with the second's comment (it returned the newest row on the case, after reading the whole timeline to find it). Asking a question of a colleague from the case, or recording their answer, refreshes the timeline and triage score at once — they used to wait for the next poll. Running a playbook from the case says "queued — awaiting approval" or "started" from what the server answered, not from the cached playbook list. The **Activity Timeline shows the newest activity first** — it used to reverse the server's newest-first list and show the oldest 50, hiding a comment just added behind "Show more … older". **Settling a case always records a verdict**: Resolved and Closed in the status control open the disposition dialog, bulk Close asks for one disposition for the batch, and the API refuses a resolved or closed case that has none — the fastest ways to settle used to record no verdict, and the precision and tuning figures lost those cases. **Every edit is on the timeline**: priority, severity, SLA deadline, tags, title, category and the linked offense each write a row with the old and new value, Escalate writes an escalation row, and assignment rows name the analyst rather than printing a user id — only status, assignment and SLA breach used to be recorded. **Settling a case can settle its offense**: the Resolve dialog offers "also mark the linked offense resolved" (or a false positive, when that is the disposition) and the server does it in the same request, under the case's tenant, recording it on both timelines — the case PATCH never touched the offense before, so a false-positive case left its offense open in the queue. **A containment dispatched from the case is on the case**: Block / Isolate / Disable from the Artifacts panel writes a containment row with the action, the target and the outcome — a failed one included — and a containment that was carried out stops the "To containment" clock; the route used to record it in the SOAR log only, so the timeline and the tile said nothing ran. **One SLA clock**: a case created by hand gets its deadline from the tenant's SLA policy like an offense-created one (it used to get none, so it never reached SLA At Risk), and the offense page's countdown reads a deadline the server computes from that same policy instead of hard-coded 8/24/72-hour constants. **Every artifact pivots into Log Search**: each row of the case's Artifacts panel has a Search-logs button that carries the case (so a hit can be attached back to it), the Observables chips on both pages include the offense's artifacts and its source address, and the offense page's IOC list — cut to ten while its badge counted all — can show them all, with a search button per row. **A case's comments are one thread**: one Comments card holds them and the box to add one, and the Activity Timeline lists everything else — comments used to be read in the timeline among status changes and written in a separate box, and a `note` posted through the API was shown apart from them; it is stored as a comment now, and the ones posted before are in the thread |
| **Network Hierarchy** | Asset and network segment management, attack path visualization. Deleting one asset or segment no longer disables Delete on every other row until the request resolves. Saving an edited asset closes the dialog — it used to stay open retitled "Add Network Asset" with the edited values, so a second Save created a duplicate. The four headline tiles refresh on every segment or asset create, edit and CSV import. The **CSV import toast says what happened to the rows** — nothing imported is a refusal naming the failures, a partial import says "Imported N of T"; it used to read "Import Successful — Successfully imported 0 asset(s)" when every row failed. The **asset list searches and pages on the server** (name, hostname, IP, MAC, owner; segment filter) and reads "Showing N of M" — it used to receive the newest 1,000 assets and render every one, so a larger estate silently lost the rest |
| **Attack Path Analysis** | Causality-engine chain discovery across offenses; **Discover Chains** refreshes both the path list and its estate-wide summary cards (Attack Paths, High Severity, Affected Nodes, Active Threats — separate, uncapped counts, kept in sync with the list on every run). The selected path's header shows the freshest copy after Causality Analysis, not the card that was clicked |
| **Attack Chains** (`/attack-chains`) | Predicted multi-stage attack chains with kill-chain progress and per-chain details. **View** on a chain in the SOC Command Center opens that chain's details (`?chain=<id>`), not the unopened list; the details' offense button says "Browse Offenses" when no offense is linked, since linking a chain from there is not available yet. **Analyze** reports the active-chain count when the run completes, instead of "running" plus a three-second guess |
| **Network Baseline** (`/network-baseline`) | 30-day statistical profiling per IP; 3σ volume spike detection; off-hours detection; active hours heatmap |
| **NetFlow** | Layer-3 flow analysis, top talkers, traffic timeline (NetFlow v5/v9/IPFIX). IPFIX flows are dated by their own `flowStart/End` time and IPv6 flows keep their addresses (both used to read as export time and `0.0.0.0`). **Purge >30d asks first** — the admin-only bulk delete of flow records used to fire on one click |
| **Deception** | Honeypot deployment, honey token management, **agent tripwires** (text to plant where an intruder's AI agent would read it; an alert when something obeys it), attacker intelligence. Per-trap **Activate / Test / Delete** and per-token **Delete** are scoped to their own row. The attacker-intel summary cards refresh on a honeypot hit, beside the toast that announces it. The **Total Traps and Active Traps cards refresh on a trap edit and a token delete**, not only on create |
| **Entity Profiling** | Behavioral profiles for hosts, users, and IPs; sighting history. A profile's status buttons are disabled only while that profile's own update is in flight |
| **SOAR** | Playbook automation, 16 action types, 52 seeded playbooks + 5 builder templates, import/export, real async execution engine; **visual drag-drop canvas builder** with ReactFlow nodes. **Run** on an approval-gated playbook (every AI draft with containment steps is one) now says "queued — awaiting approval, nothing has run yet" instead of "execution has been started"; Run/Approve/Reject are each scoped to the row they were clicked on. The **approval queue sees every waiting run** (`GET /api/soar/executions?status=waiting_approval`) — it used to be filtered out of the newest 500 executions, so a containment run waiting for a human vanished from the queue under newer automated runs until its approval window expired. The **playbook list searches and pages on the server** (`?search` over name, description and category; `?category`, `?enabled`, `?template`; `limit`/`offset` with `X-Total-Count`) — it used to be the newest 200 per tenant searched in the browser, so an older playbook was armed but could not be found, toggled or disabled; and **a run names its playbook** from the server, so a run of a playbook beyond the loaded page no longer reads "Unknown Playbook" **Each playbook an event matches runs once for it**: when several rules match one log line, every distinct playbook their alerts match runs, once — it used to be only the playbooks matching whichever alert was dispatched first, so a playbook keyed on one rule (the out-of-box Malware Outbreak Response on "Shadow Copies") never ran when a generic rule's alert won; the SOC is still paged once per event. **An approval signs the steps it was shown, on every path**: a run that an alert or offense queues for approval records its step set as a manual run does, so a playbook edited after queueing is refused at approval; an approved run with no recorded step set (queued by an earlier release) fails with the reason instead of running — run it again to request a fresh approval. **An approval after the playbook's approval window does not run**: it is expired on the spot and the approver told so (409) — it used to run if the five-minute expiry sweep had not reached it yet. |
| **Suppression Rules** (`/suppression-rules`) | Manage alert suppression with condition builder; false-positive-based auto-suggest. **Every rule can be reviewed:** its status is computed from its expiry (Active · permanent / Expires in … / Expired / Disabled), the table shows when it expires, who created it, its hit count and when it last fired, and each row can be disabled, re-enabled, or given a new expiry (7/30/90 days or never) without being recreated; a new rule defaults to a 30-day expiry (permanent is an explicit 0). A rule-level snooze (Correlation Rules → Snooze) counts the alerts it swallows on the rule itself |
| **Community Threat Network** | Anonymized threat sharing, community IOC feed, trending threats. **Sync** refreshes "Last synced" and the trending list, not only the feed. The contributions list shows a load error instead of "No contributions yet" when its fetch fails |
| **Dark Web Monitor** | Monitored domains, leaked-credential breach findings, and dark-web mentions via HIBP/Firefox Monitor, gated by a shared circuit breaker, a per-domain scan cooldown and DNS-ownership verification; **Refresh breach data** now triggers the real manual scan and reports its actual outcome — new breach count on success, the endpoint's own guard reason (circuit open / cooldown / domain not verified) on failure — instead of only re-reading the cache and claiming a check had run |
| **Compliance** (`/compliance`) | SOC2, HIPAA, PCI-DSS, NIST CSF, ISO27001 — one-click report generation with live DB evidence and CSV export |
| **Executive & Risk** | Risk score summary, breach impact assessments, board-ready reports. The Breach Calculator's exposure report **exports as CSV** — the button used to say "Export as PDF" while building a CSV under the hood, with no PDF ever generated; **Create Compliance Case** now opens Cases pre-filled with the assessment's actual exposure range, applicable regulations and reputation score instead of landing on a blank queue. **Assign** on a recommendation opens a new case pre-filled with it, not the bare case list. The **ROI dashboard counts every offense in the period** — the period figures, mean times and dollar estimates used to be folded over the 500 most recently updated offenses, so a busy year was measured from a few weeks of it |
| **Zero Trust** | Posture assessment, gap identification, remediation roadmap |
| **Supply Chain** | Software dependency risk scanning, allowlist management. Update-channel beaconing detection counts calls to look-alike hosts (`update.`, `cdn.`, `telemetry.` …) but not to a vendor's own service (update.microsoft.com, windowsupdate.com, apple.com, mozilla.org …), which every Windows network calls all day. Removing one allowlist entry no longer disables Remove on the others. Scan history shows a load error instead of "No scans recorded yet" when its fetch fails |
| **SOC Gamification** | Analyst performance scoring, achievements, leaderboard — awarded automatically by the work paths themselves. The leaderboard's "This Month" says when it is showing the All Time board because the month has no standings yet (see below), never self-reported. The leaderboard and the team summary show a load error instead of an empty board when their fetch fails. The team summary's **7-day coverage heatmap is measured** — distinct analysts with recorded case, offense or alert activity per weekday and hour (UTC) — and says "no activity recorded" when there is none; it used to paint weekday 08–18 with a fixed fraction of the analyst count and, because of that fill, always report "No analyst coverage between midnight and 6am" |
| **Federated Search** | Cross-instance search across multiple ExSIEM deployments; **All Types** (the default) fans out to logs, alerts, offenses and IOCs together — it used to silently search logs only, with nothing on the page saying the other three were never queried. A node's **Test** reads Connected only on a 2xx; a 401/403 says "refused — check the API token" and a 404 says there is no ExSIEM health endpoint at that URL (both used to show Connected). **"None" means none** — deselecting every instance and searching used to fan the query out to every partner (the page substituted all instances for an empty selection, and the server read an empty list the same way); Search is now disabled with nothing selected and the route refuses an empty selection. **The answer says what happened to each selected instance** — searched (with its count), searched with no results, failed (with why), or skipped (inactive, or no longer exists) — and "no results" is claimed only when every selected instance was actually searched; an inactive instance used to vanish from the answer and a blocked or unreachable one came back as an empty list, so partners down read as "No results found" |
| **Fleet** | Multi-node health monitoring, EPS trends, storage status |
| **System Health** (`/system-health`) | Nine operational probes with a three-way verdict — verified / not verified / not configured — maintenance-alert acknowledgement and muting, on-demand re-run, paste-to-install TLS certificate |
| **Custom Dashboards** (`/custom-dashboards`) | Drag-and-drop widget builder: metric cards, alert trend charts, top-sources bar charts, category donut charts, recent alerts lists, MITRE coverage heatmaps |
| **Scheduled Reports** (`/scheduled-reports`) | Cron-based scheduling (daily/weekly/monthly), email delivery, on-demand run-now. **Run now** and **Delete** are scoped to the schedule they were clicked on. **Run now** reports the outcome and offers the download — the report runs synchronously, and the old toast said "running now" and dropped the link. A **Compliance** schedule renders the framework's control attestation (SOC2, HIPAA, PCI_DSS, NIST_CSF, ISO27001 — the same document the Compliance page shows) as its PDF, and its download link serves that document as PDF, CSV or JSON; every type used to email the executive briefing whatever the schedule was called. A schedule whose framework nothing can render is refused when saved, and a legacy one is withheld at run time with the reason recorded on the row instead of delivering the wrong document. **Run now and the cron path are one deliver step**: both generate, persist, e-mail and record — a run whose e-mail did not go out (no `SENDGRID_API_KEY`, a provider error) is recorded as **failed with the reason**, with its artifact still linked from Last Run (the cron path used to record "ok" whatever the mailer said, and Run now never e-mailed). **Next Run** is computed on save and after every run and shown with the browser's zone beside the UTC presets; each row's Play spins for its own run only |
| **Data Export** (`/data-export`) | Push events to external HTTP endpoints as JSON, CEF or LEEF, to a Splunk HTTP Event Collector, or detection alerts to an OpenTelemetry collector as OTLP/HTTP logs. Deleting one webhook or drain no longer disables Delete on the others, and **Deleting a webhook or a drain asks first**. The **webhook event picker says which events are published today** — only `alert.created` has a live tap, so a webhook subscribed only to the others is marked **receives nothing** in the dialog and in the table instead of failing silently |
| **Backup & Recovery** (`/backup-dashboard`) — configuration to Git | Commit a tenant's rules, playbooks, parsers, saved searches, reference sets, integrations and settings to **a Git repository you choose**, on demand or hourly/daily/weekly. One JSON file per object, so the repository's history is the change history of your content, and a run with nothing changed makes no commit. **Secrets are never written** (passwords, keys, tokens and credential-bearing URLs are replaced by a marker), the access token is stored encrypted, HTTPS remotes only, never a force push. It complements the database backup and does not restore by itself — see [docs/CONFIG_BACKUP_GIT.md](docs/CONFIG_BACKUP_GIT.md). |
| **AI Tasks** (`/ai-task-assignments`) | Assign a model to each AI task type and cap monthly AI token spend. Deleting one assignment no longer disables Delete on the others. **Assignments are tried in priority order:** a priority-1 row whose model is disabled, has no credentials or is restricted for the caller falls through to the priority-2 row, not past every assignment to any enabled model. **A model's Test button tests that row** — a model merely named "claude…" was tested through the platform fallback instead, and its verdict written to the row's health — and the endpoints the console presets write (Anthropic `…/v1/messages`, Google `…/v1beta/models`, Ollama `…/api/chat` or a bare host) now work for inference as well as for Test, where the SDK used to append its own path to them and get a 404 on every call. The offense AI summary is written by the **incident_response** assignment for the calling user, says whether a model or the template wrote it, and caches only a model's answer. The three severity-band tasks (threat_analysis_low / medium / critical) say on the page that no code path requests them — every live caller names threat_analysis_high — instead of reading as live; the stream classifier (`OLLAMA_CLASSIFIER_MODEL`) stays inside the tenant's monthly AI budget and its results say whether a model or the heuristics scored them; an autonomous investigation runs under the requesting user's model restrictions. **A task's assignments are an ordered list:** inference takes the first usable one and self-heal escalates along the rest and no further — it used to escalate across every enabled model, which reached a model whose assignment an operator had disabled to stop traffic to it. Ask AI's availability check and the task Test button now say when a per-user task restriction or an exhausted budget is the reason, instead of pointing at the endpoint or the key |
| **Reports** | On-demand reporting (PDF, CSV, JSON). Every generated report's Download link works — the generate route now persists the URL it answers with, so the list no longer shows dead links |
| **Correlation Rules** | **Start a rule from a log you have:** paste a raw line into the editor (or click **Create a rule from this event** on an event in Log Search) and ExSIEM reads it as ingest would and shows every value it extracted — click one and it becomes a condition. **`source` in a rule means the product as well as the sender:** a positive `source` condition matches the stored sender (the device's hostname over syslog, the collector's label over HTTP) *or* the product the parser read the record as, the parser's name, or a cloud record's own `eventSource` — so `source contains amazonaws.com` and `source equals pfsense` match however the record arrived (negations still read only the stored sender). Build/edit detection rules with a condition builder, AI-assisted generation, backtesting a saved or unsaved rule against up to 2,000,000 stored events (`RULE_REPLAY_MAX_EVENTS`) with the production matcher, and full version history with diff/restore. **A backtest shows what to tune:** beside the count and the firings it lists what the matched events have in common — the commonest sources, users, addresses and actions with their share — and, for a rule that counts events, how many times it would have fired counted per user, per address, per source or all together, each one replayed over the same matches. When the backtest is of the rule open in the editor, **Exclude** on a value adds that exclusion to the rule and replays it, and **Use** switches the count to that field. **Backtest and the rule tester run the production evaluator** — the same compiled rule and the same threshold/group/distinct window logic the engine fires on — so every operator (including `not_contains` exclusions and `starts_with`) and every field, column or payload path, gives the verdict the engine would give; the backtest window is chosen per run (1–90 days), a replay that hits the 50,000-event cap says so and reports the span it actually covered, and both can be run on the rule as it is on screen before it is saved. **Editing a rule keeps what the editor does not show:** a Sigma-imported rule keeps its Sigma id, status, author, false-positive notes, tags and provenance (so it stays on the Sigma page and a re-import does not duplicate it), a rule-level suppression stays in force, and a partial edit changes only the fields it names. **The editor only offers what the engine runs:** the Custom Logic tab is gone (its expressions were stored and evaluated by nothing — a save with one is now refused), **Group by** and **Distinct field** pickers express per-entity thresholds and distinct counts, and a condition that could never match (an empty value on `contains`, `regex`, `in`, …, or an operator the engine does not know) is refused at save with the reason instead of stored as an inert rule; a MITRE id that is not `T####` / `T####.###` is refused too, and a well-formed id the shipped library does not know (not even by its parent technique) is saved with a warning that says so. **The list can be ranked and filtered by what the rules have done:** every row carries fired / false positives / precision / last fired joined in by the server (however many rules there are), the list sorts by them or by name/age, filters by severity, enabled state and MITRE technique (a base technique matches its sub-techniques), and the search box matches technique ids; **the round trip to alerts is closed** — every row and the editor link to that rule's alerts (`/siem-alerts?ruleId=`), each alert names the rule that produced it, and opening `/correlation-rules?rule=<id>` from an alert opens that rule's editor and highlights its row. **Deleting a rule keeps its alerts' link to it** — the confirmation says how many alerts (and how many still open) the rule produced, those alerts keep naming it as deleted, and restoring the rule from its version history reattaches them with its fired / precision figures intact (existing installs drop the old foreign key through `migrations/0036_alerts_keep_rule_link.sql`). A **Noisiest rules** card at the top of the page ranks rules by the false positives analysts have attributed to them, and every rule row shows its false-positive count and precision (true positives over all verdicts) so tuning starts from the rule that wastes the most analyst time — a verdict counts wherever it was given: resolving an alert as a false positive, marking an alert's offense `false_positive`, or feedback from the detail page all reach the rule that fired; **Delete** is scoped to the rule it was clicked on — deleting one rule used to disable deleting every other rule until that request finished (the adjacent Backtest button on the same row was already correctly scoped, which is what exposed Delete as a bug rather than a design choice). **The time window is one number in one unit — minutes — wherever it appears:** the editor, the list card, the API's `timeWindow`, `ruleLogic.timeWindow` and the engine's column all carry the window the engine runs. The editor used to read a JSON copy that shipped rules never carried (so 1,300 rules opened with a blank window that saved back as five minutes) and that the integration seeder wrote in seconds (300, saved back as five hours), and the API's missing-window default of 300 was documented as seconds and stored as minutes. **List fields match by member under their short names too:** `email_from`, `email_to`, `event_type`, `event_category`, `host_ip`, `registry_data`, `attachment_name` and `tags` are lists, and a condition written with the short name the picker offers went down the scalar path, where a list became "" — `email_from contains "@evil.test"` never matched and `email_from not_contains "@corp.com"` matched everything; the save guard now refuses a negation or a grouping on them as it does for the dotted names. **A shipped rule can be re-saved:** the save-time regex gate was stricter than the engine's own and refused the multi-anchor shape about 1,700 shipped rules use. The backtest fires at threshold 1 with a distinct field whether or not the event carries it, as the engine does; an alert's threat score is one 0–10 scale across the engine, agent alerts and the API |
| **Detection Rules** (`/detection-rules`) | **Drafts and templates that no engine evaluates — each one opens in the live rule builder.** **Use in rule builder** on a row opens it in the Correlation Rules editor with its conditions, severity, window, threshold and MITRE ids filled in (its match pattern becomes a `message` regex condition), to be tested and saved as a rule the pipeline runs; the page's main button, **Create a live rule**, goes straight to that editor instead of creating another draft, and the enable switch that changed a flag nothing reads is gone. The realtime pipeline compiles Correlation Rules, endpoint pre-detection uses agent rules, and nothing runs what this page stores; the page says so in a banner that links to Correlation Rules, its "auto-create offense" switch says it is stored and never acted on, the six seeded samples are disabled and named `[Sample] …`, and the navigation entry says the same. Threshold and logic rules with MITRE mapping and confidence, created and edited in one dialog. Saving an edit closes the dialog — it used to stay open retitled "Create Detection Rule" with the edited fields, so a second Save created a duplicate rule. **Deleting a rule, feed, decoy, access rule, data field, monitored domain, search instance or task assignment asks first**, naming what is about to go — eleven pages fired the delete from the row's trash button with no confirmation and no undo |
| **Sigma Rules** | Import SigmaHQ community rules (YAML); preview before import; full field modifier support (contains, regex, startswith, endswith, windash); **any condition expression** — `or` across different fields, parentheses, `not` of several conditions, `1 of` / `all of` — imports as what it says: where one rule cannot hold it, it becomes one rule per alternative, named "(variant N of M)" and alerting under the detection's own title (up to 8; more is refused); bulk multi-document YAML; **Delete** is scoped to the rule it was clicked on. **Imports are disabled by default** — a pasted pack is reviewed and enabled from Correlation Rules unless "Enable imported rules immediately" is ticked — and **the import says what it could not keep:** a `not filter` the flat AND engine cannot express (a filter spanning several conditions, or an operator with no exact negation) is dropped with a per-rule warning that the rule is wider than written, in the preview and in the import result, and a rule that fails to convert is listed with its message rather than counted |
| **SSO Config** (`/sso-config`) | Sign-in connectors — Microsoft Entra ID, Google Workspace, Okta, any OIDC provider, SAML 2.0: a wizard shows the redirect URI to register, asks only for what the provider's console shows, tests the connection and turns it on, and the login page then shows "Sign in with …". Entra's shared `common` endpoint is refused; a Google sign-in must be a Workspace account (`hd`) of an allowed domain; Entra's `xms_edov` claim stands in for the `email_verified` it never sends. SCIM provisioning — an on/off switch, base URL and tokens; on-premises Active Directory / LDAP entered on the page — server, LDAPS, base DN, service account — tested, saved (password encrypted, never shown again) and synced, with no `.env` edit and no restart (`LDAP_*` remains a fallback). A sync whose response carries errors (connection or bind failures) is reported as such, not as "Sync completed" |
| **Integrations** (`/integrations`) | Notification connectors — Slack, Teams, PagerDuty, Jira, Discord, Mattermost, and more; **Total/Active** tiles refresh on every create, edit, delete, or connectivity test — the only way a connector reaches "active" in the first place. **Test** and **Delete** are each scoped to the connector they were clicked on — testing one connector used to grey out testing every other one. **Test** says "not verified" when the transport has nothing to probe, instead of "connection verified" for a request that contacted nothing |
| **User Management** (`/users`) | One screen for who can sign in and what they may do, with five tabs: **Users**, **Roles**, **Two-factor**, **Sessions** and **Audit** (the security audit log, with a CSV export of the rows shown). It replaces three sidebar entries — Users, Roles and Security Audit Logs — and the old addresses `/roles` and `/security-audit-logs` open it on the matching tab. Users tab: directory, role assignment, per-model/task AI access controls; **Total/Admins/Non-Admins/Active** tiles refresh on every create, edit, or delete — not just the table below them. The **Roles** tab's Delete Role and the active-sessions table's Terminate are each scoped to the row they were clicked on — deleting one role, or ending one hijacked session during an incident, used to disable that same action for every other role or session until the request resolved. Saving an edited role or user closes its dialog — both used to stay open in Create mode, so a second Save created a duplicate. The Active Sessions tile refreshes when a session is terminated. The **Users directory searches every user on the server** (`GET /api/users?search=`) and pages through the rest with the count shown — the page used to fetch the first 1000 and filter them in the browser, so a directory above 1000 could not find the 1001st; **User Management's Users tab is the Users screen itself** — the page used to carry a second, weaker user list and a second audit list (50 rows of an older feed); both are gone |
| **Tenants** (`/tenants`) | MSSP tenant management with per-tenant plan, quota and health. The health banner refreshes on every tenant create and edit |
| **Tenant Overview** (`/tenants/overview`) | The MSSP estate as a graph and a table: parent tenants over their child tenants, each link's switches (all four in effect now: parent access, policy propagation, detection aggregation and parent-visible-to-child), counts, per tenant how many detection rules, suppression rules, saved searches, playbooks and parsers it propagates, inherits and opted out of (agent policies: not a tenant-level object, stated as such), and per child whether it aggregates to its parent and how many open offenses the parent currently sees from it. A superadmin sees and places every tenant; an administrator sees their own tenant and everything below it, never anything above |
| **Billing** (`/billing`) | Plan, usage tiles and charts, invoices and a CSV export. The **period selector drives the usage figures** (Current Period is the last 30 days; Last Month, This Quarter and This Year are calendar windows) — it used to change nothing but the CSV filename — and the storage tile says it measures the log table on disk for all tenants |
| **SLA Config** (`/sla-config`) | Per-severity response and resolution SLAs. The compliance metrics refresh when an SLA is saved, deleted or the list is refreshed — they are computed from the configs and used to lag by up to five minutes |
| **Mobile App** (PWA) | Installable dashboard, offense queue, and on-device push for critical offenses; **Enable Offense Alerts** reports honestly — a subscription the server rejected (or never saved) shows an error instead of the green "enabled" banner an on-call analyst would otherwise trust, and one the server can no longer deliver to (its push signing key changed, or it dropped the endpoint) is shown as stale with a Re-enable action. The installer mints and carries the push key pair (`VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY`) so alerts survive a restart. iPhones get a home-screen icon, a notch-safe layout, an Add-to-Home-Screen hint in Safari, and install steps that say to sign in inside the installed app (iOS keeps its session apart from Safari's). On a phone the app's screens render full-width without the desktop sidebar, the installed app opens on the phone dashboard, and tapping an offense alert opens that offense. Whether it is a phone is asked of the browser, not the window width: a phone turned on its side keeps the phone layout, and a desktop window dragged narrow stays the desktop (its sidebar only moves out of the page's way) |
| **Settings** | AI models, notification channels, API keys, retention policies, branding. **Agent Groups**' Delete and **IP Access Rules**' Activate/Deactivate and Delete are each scoped to the row they were clicked on, not every group or rule configured. **Deleting a notification channel asks first** |
| **Branding** (`/branding`) | Per-tenant logo URL, name, primary/accent color pickers, custom CSS — changes apply instantly across the UI; admin-only. Co-branding: the **"Powered by ExSIEM"** mark at the foot of the sidebar always stays, and custom CSS that hides or covers it is removed at runtime with a banner telling admins why. The tenant's styles apply only inside the signed-in console — never on the sign-in page |
| **Log Sources** (`/log-sources`) | **Is it working?** heads the screen: one line per source this server has heard from in the last 24 hours — *working*, *not recognised* (stored as text, fields unread), *all dropped* (arriving, nothing kept) or *gone quiet* — judged from what the gate and the parse recorder counted, worst first, each with the screen that fixes it. **Add a source** (`?tab=add`) asks what you are sending, gives the command for this server's own address and ports, and watches for the first event; **paste one line** there to see which parser claims it, the fields read and whether a detection rule looks at it, before sending anything (it stores nothing). The counts are in the memory of the node that ingested the events, so a source not heard from since that node started is not listed, and the HTTP ingest path is listed under its ingest source name. A configured push source (webhook, cloud API, agent, Beats, Kafka) that the recorder did not see is still listed from its own stored counters — *working*, *all dropped* or *gone quiet*, marked as not measured line by line — so a source that just delivered events is never told nothing arrived. Syslog/HEC/OTLP/agent receivers, plus the legacy BindPlane and Fluent Bit forwarders — whose records are gated and stored like every other collector's, and which take a **secret in the `X-API-Key` header**, not a credential in the URL path (`POST /api/tenants/:id/forwarder-secret` mints one). **A tenant with no secret is refused by default**; a collector that cannot be reconfigured yet gets a dated exception of at most 90 days (`POST /api/tenants/:id/forwarder-legacy-window`), and upgrading grants existing tenants 30 days so no deployed collector stops mid-upgrade — see [docs/CONFIGURATION.md](docs/CONFIGURATION.md#legacy-forwarder-ingest). The **Total Sources / Active / Total Events** cards refresh on every create, edit, delete, enable/disable, test, poll, and bulk import — not just the table below them. Pause/resume, test, poll now, rotate token and delete are each scoped to the one source (or custom parser) they were clicked on — testing Source A used to grey out testing every OTHER source until A's call finished. "N custom parsers active" refreshes when a parser is created or deleted. **Custom parsers are built from samples, not from a blank regex:** paste a few lines, click **Suggest fields from these samples** (key=value, JSON and plain text are read without an AI model; an assigned model can also draft one), and edit the result in a fields table where each rule shows what it extracts from your first sample as you type. "Lines containing…" is enough to say which lines a parser is for — a detection regex is optional. Test shows each sample with the values exactly as they will be stored, and a saved parser can be edited or switched off from the list. The **source search runs on the server**, over name and description, so a source beyond the 500 the page loads is found |
| **EDR Integrations** (`/edr-integrations`) | Pull-based collectors for CrowdStrike, SentinelOne, MS Defender, AWS Security Hub, Okta, GitHub Audit, Cloudflare — configurable poll interval, cursor-deduplication, live connectivity test. On-prem targets need `EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true`, which permits RFC1918 and never cloud metadata ([docs/CONFIGURATION.md](docs/CONFIGURATION.md)). **Poll now** is scoped to the connector it was clicked on, not every configured connector. **Editing a collector keeps its enabled switch as it was** — the edit used to send enabled:true and silently re-enable a collector that had been switched off |
| **Asset Risk** | Per-asset 0–100 risk score: criticality weight × alert severity score × exposure multiplier; top-risk summary view; auto-refreshed every 15 min |
| **Agents** | Native endpoint agent fleet: register, monitor heartbeat/health, push remote config, generate per-OS installers (deb/rpm/PowerShell/macOS); capability badges for FIM, SCA, inventory, dep-scan. **Query packs** on the Agent Hub run a live query (processes, listening ports, users, kernel modules, packages, services, files) against a group or the whole fleet on an interval and turn what changed between answers into security events, so a port that was not listening an hour ago is a detection, not an inventory row. **Revoke Access** is scoped to the agent it was clicked on — revoking one compromised host during an incident no longer disables revoking every other active agent until that first request finishes. **Revoke Access on a single agent asks first**, as the bulk revoke already did — it cannot be undone |
| **Vulnerabilities** | Agent-inventory CVE findings via OSV.dev correlation across OS packages and application dependencies (npm/PyPI/Maven/Go/RubyGems/Packagist/crates.io/NuGet), plus missing Windows security updates mapped to their CVEs and CVSS scores via MSRC: severity/status/hostname + source-ecosystem filters, CVSS scores, fixed-in versions, OSV + NVD links, per-asset on-demand rescan, active→resolved lifecycle; PDF/CSV/JSON vulnerability report on demand or on a schedule. Clicking a CVE or package on the **Vulnerability Overview**'s "Most widespread CVEs" / "Most exposed packages" tables jumps here filtered to exactly that one, shown as a dismissible chip. The **report carries the CVE/package filter** (`q`) the findings list honours — a CVE-filtered view used to produce a whole-tenant report; the report now applies the same predicate, records it and names it in the narrative |
| **Support** | Installation ID, registration status, support tier. Its **Report an Issue** / **Documentation & Setup Guide** buttons, and the Support Access page's **Documentation & setup guide**, go to the ExSIEM support site, [exsiem.com/support](https://exsiem.com/support) (`BRAND_SUPPORT_URL` in `shared/brand.ts`) — never into the source repository. A build with no support site shows no such link rather than a dead one |
| **Storage Settings** (`/storage-settings`) | Storage buckets per role (hot, warm, cold, frozen, export…) on GCS, S3, Azure Blob, MinIO — or a **directory on this server** (Local). A local bucket needs no bucket name, and its directory may be left blank: ExSIEM then creates one of its own in the tenant's storage area, `COLD_STORAGE_PATH/tenants/<tenant>` (`/var/lib/exsiem/cold` on a default install), because an installed service can write only under `/var/lib/exsiem`, `/var/log/exsiem` and its install directory. **A directory you type must be inside that area** — on a shared server one tenant's administrator cannot place exports in another tenant's directory or anywhere else on the host, and a bucket saved earlier that points outside is shown as failed and is not used until it is moved ([docs/CONFIGURATION.md](docs/CONFIGURATION.md#storage-directories)). **Save writes to the directory first**, and a directory the service cannot use is refused with the reason (permission, read-only file system, a file in the path) instead of being saved and failing on the first tiering run; **Test** performs the same write. **A bucket that archived log objects still live in cannot be deleted** (409, with the count per tier): deleting it would leave those objects with no recorded location — unreadable, and out of reach of retention and erasure. **Tiering writes to the bucket marked Primary** for its role (cold, frozen) — with two cold buckets it used to write to whichever the database returned first — and moves an object to frozen from the bucket it was written to, not from whichever cold bucket is current. **Rotating the cold-tier encryption key** keeps old objects readable with the old key in `EXSIEM_COLD_MASTER_KEY_RING` under any name, and `tools/exsiem-cold-rekey.ts` moves envelope-encrypted objects onto the new key so the old one can eventually go ([docs/CONFIGURATION.md](docs/CONFIGURATION.md#cold-tier-key-rotation)) |

---

## Out-of-Box Detection

**Threshold rules run on a streaming engine.** A rule like "5 failed logins from one IP in 5 minutes" is counted from event-time buckets kept in PostgreSQL: a matching event is one in-memory increment, a flush every 200 ms writes every pending key with one statement and reads every touched key's window with one more, and the keys that crossed fire through the usual cooldown and alert path. Work scales with the distinct keys touched per flush, never with events or with rows in `security_logs`, so a burst of thousands of users or source IPs — the shape a credential-stuffing run or a port sweep produces, and the one that used to fill the per-key waiter queue — is one flush with nothing deferred or lost. Counts are shared by every node of a cluster and survive a restart. **A window ends at the event that anchors it:** a late or replayed event counts only the events up to its own time, never the ones stamped after it — two replayed 09:50/09:51 events used to be summed with live 10:00–10:03 traffic and fire a "5 in 5 minutes" rule no real window supported — and a distinct-count rule remembers each member per 10-second bucket, so a user seen at 09:51 and again at 10:02 still counts for the 09:51 window. `THRESHOLD_ENGINE=waiters` restores the previous window-recount path for one release; the settings are in [docs/CONFIGURATION.md](docs/CONFIGURATION.md#streaming-threshold-engine). A rule is live on every node within 10 s of landing in the database — created in the UI, imported from Sigma, seeded at first run or propagated from a parent tenant: each worker polls the rule table's fingerprint (row count and newest change) and reloads only when it moved, instead of waiting out the two-minute full reload.

**1,070 Correlation Rules** covering MITRE ATT&CK tactics including: brute force (threshold + spray), account lockout, sudo/su abuse, admin group changes, SQLi, web shells, CVE exploits, encoded PowerShell, reverse shells, log clearing, AV disabled, credential dumping, shadow file access, PsExec, pass-the-hash, ransomware indicators, shadow copy deletion, NAS snapshot and replication removal, hypervisor mass forced VM termination, rejected hypervisor management logins, any-any firewall rules added, appliance and NAS admin console brute force, pfBlockerNG/Zeek/PAN-OS threat-feed IP matches, PHP framework RCE requests, ransomware admin-share fan-out across servers, browser cookie and session-token theft, Microsoft 365 and database audit logging disabled, Google Workspace OAuth consent phishing, network device administrator creation, data exfiltration, DNS tunneling, port scans, Kerberos attacks, DCOM lateral movement, SMB admin share abuse, LSASS dump, scheduled task persistence, registry run key persistence, new service installation, AMSI/ETW bypass, UAC bypass, Cobalt Strike beacon, C2 beaconing, VPN brute force, phishing, Active Directory enumeration, cloud storage exposure, cloud IAM privilege escalation, container escape, and more.

**42 Cloud Detection Rules** — built-in coverage across three major cloud platforms:
- **25 AWS CloudTrail rules**: root account usage, IAM access key creation, S3 public ACL changes, GuardDuty findings, console login without MFA, and more
- **10 Azure rules**: MFA disabled, storage container made public, OAuth app consent, log-store destruction (Log Analytics workspace, table or collection-rule deletion), and more
- **10 GCP Audit rules**: service account key creation, project-level IAM changes, public Cloud Storage bucket, and more

**60 MITRE Techniques** across all 14 tactics.

**3,499 Log Parsers** covering every major vendor and format — see [Log Parser Coverage](#log-parser-coverage) below.

**52 SOAR Playbooks** seeded out of the box (plus 10 starter templates in the builder), including incident response for ransomware, brute force, data exfiltration, insider threat, cloud compromise, and more. **Response** (in the navigation for analysts and up) is where automation is watched and decided: every run waiting for approval says which alert or offense started it, which steps will run, which of them act on production, the address, user and host it will act on, when the request lapses, and whether you may approve it (the person who requested a run cannot); below that, the runs in flight, the last 24 hours by outcome with the engine's own failure reasons, the kinds of alert no playbook answered, and how each action has been going. A run opens step by step — outcome, duration, error, what each step returned, its configuration with secrets masked — and is approved, denied or stopped there. It is laid out to be used on a phone. **Protected assets** (same page) are the hosts, addresses or networks, and accounts that isolating, blocking or disabling never touches on its own: a containment that lands on one — from a playbook, the AI investigator or an analyst's own click — is not run but held there, saying what asked for it and why the asset is protected, until a person other than the requester approves it. Approving runs that one action once; the next one is held again, and a hold nobody decides lapses after 24 hours. Assets marked critical in the inventory are held the same way (they used to be refused with no way forward); the SIEM's own host, ExSIEM administrator accounts and `SOAR_PROTECTED_TARGETS` remain refused outright. An administrator edits the list; analysts read it and decide holds. **In force now** (same page) lists every isolation, block and disabled account ExSIEM applied that has not been lifted — when, through what, who asked, and whether it lifts itself or holds until someone lifts it — each with **Undo**, which reverses it through the agent, EDR or firewall that applied it and says so if the reverse did not take effect (the entry then stays listed, because it is still in force). A disabled account has no reverse ExSIEM can perform and can only be marked as re-enabled elsewhere. Every effected containment is recorded now, not only those with an authored duration, and an isolation an ExSIEM agent applied is lifted by that agent (a lease on one used to expire without the host being released). A **failed run** offers **Retry from the failed step**: a new run on the same trigger in which earlier steps that already succeeded — the notification, the ticket, the block — are not run again; their recorded results are reused, and only `set_variable` and `condition` steps re-run to rebuild the run's variables and branches. A playbook that needs approval needs it again; a retry is refused, with the reason, when the playbook's steps changed since the run or an earlier step jumps.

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

A field is only normalized if you can find it without knowing how one parser happened to spell it. **ExNorm** (`shared/exnorm.ts`) is ExSIEM's normalized data model, and it is one declaration per field: the canonical ECS name, a CIM-style short name, the typed column or normalized path the value lives in, and every other spelling that means the same thing. **15 data models**, **126 fields** and **794 spellings**, matched without regard to case or separators, so `ip_src`, `IpSrc`, `IP-SRC`, `src_ip`, `srcip`, `SourceAddress`, `c_ip`, `client_ip` and `remote_addr` are all `source.ip`:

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

ExSIEM ships with **3,499 log parsers** in `server/logParsers.ts`. Every parser normalizes its input into a unified `NormalizedLog` schema for downstream correlation, AI analysis, and storage.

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
| `add_to_watchlist` | Add IOC to monitoring watchlist. With no `ioc` set, an IP watchlist records the alert's party outside the organisation (its source, else its destination) and never one of the organisation's own hosts: an RFC 1918, loopback, link-local or CGNAT address, or a hostname, is skipped and the step says so. An `ioc` the author names is recorded as given |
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
The first shipped playbooks were written with `$user`, `$attacker_ip` and similar
names; the engine reads those as the `{{triggerData.…}}` value they meant, in
every step except a script (where `$host` is the script's own variable). A value
the trigger cannot supply is treated as absent — dropped from a recipient list,
stripped from a title — never sent as a literal.

**In the visual builder** every step type has its settings in the properties
panel — a Query Logs step its search, look-back and row count; a Create Ticket
step its title, text and priority; Enrichment its indicator; Wait its seconds.
**Add Step** creates a Query Logs step (one that only reads) and opens it, so a
containment action is always something the author chose.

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
it hits, saying which. The prompt stays bounded — the goal and the last four
exchanges — and what drops out of view is not forgotten: the run keeps a
one-line record of every earlier step under its goal. The same call is not run
twice: a repeated read is answered from that record while nothing in the run
has changed the world since, and an action that already succeeded is never
dispatched a second time. The protocol is plain JSON, so it needs no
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
`agent_run` on AI Task Assignments: every agent turn goes there. If a turn times
out or comes back empty — a local model still loading — it is tried once more on
the same model. If the box is down, the turn escalates to the next model
**assigned to `agent_run`**, in priority order, and no further: to keep runs
alive through an outage, assign a second model. A model name can be registered
only once, so a standby box must serve its copy under a name of its own
(`ollama cp llama3.1 llama3.1-standby`). Because the protocol is plain JSON, any instruct
model that holds a schema across many turns works; the harness's task policy for
`agent_run` prefers a `gpu_medium` tier and treats `cpu_small` as below the
floor, because a run is many tool-protocol turns over a growing context and a
small CPU model rarely stays in protocol. A model that drifts is nudged once and
the run then fails with the reason, never with a guess. One slip is read rather
refused: a final answer that says everything and stops a closing bracket or two
short (the smallest model did this in four scheduled live runs out of five) is
taken as the finish it is — only brackets the text itself leaves open are
supplied, never content, and a tool call is never repaired this way. And a model that
asks for the same call twice in a row is told its result is already there and to
finish, instead of spending the rest of the run's steps on it; if it still will
not, the run ends as failed with what it answered — never with a summary it did
not write.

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

**A stored credential is only sent where it was entered for.** Editing a
connector's destination — a Jira or ServiceNow instance URL, a Splunk HEC URL,
a webhook URL, an AI model's endpoint, an EDR or firewall base URL, an Azure
storage account, an OIDC issuer, a cloud-API log source's endpoint, an OTLP
export drain's endpoint — needs its secret (or the drain's headers) typed again
in the same save; with the secret left masked the save is
refused (400, naming the field), so nobody can repoint a key they cannot see.
Every destination field gets the same address check as a webhook URL.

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

The same holds when there is simply nothing to measure. With no event received
and no alert raised in 30 days the summary is **Not rated** — it used to score 0
and grade A on a server installed that morning. And it no longer shows a **breach
probability** or an **estimated breach cost**: the first was one of four fixed
percentages chosen by the risk score (never under 5%), the second that percentage
times an industry average, so an empty install reported "5%, $146K". In their
place are the alerts and events actually counted. "Top business risks" and the
recommendations list only what the period's alerts call for — two risks and three
recommendations used to appear on every tenant with unsourced percentages — and
the weekly chart plots alerts per day, not a per-day score that was never computed.

The SOC command center's breach figure is treated the same way. It is a weighted
index of ten indicators, shown as one **Breach Risk Index** out of 100 and labelled
as an index, not a probability. The weights follow one rule — an indicator counts for
more the closer it is to an attacker getting what they came for, and the more
directly it was observed: attack chains 16 %, critical offenses 15 %, C2, data
staging and lateral movement 12 % each, IOC match rate 9 %, defense evasion and
escalation rate 7 % each, dwell time 6 %, AI confidence 4 %. They are a judgment,
not a fit: nothing in them was learned from breach outcomes
(`tests/breach-weights-follow-the-evidence.test.ts`). With none of the ten present it is **0** — it used
to read "Breach Risk 24h: 10%" on an empty install, because the curve it is drawn
from started at 4.7% — and the three "1 hour / 4 hours / 24 hours" gauges are gone:
two of them were fixed multiples of the third.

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

### Certificates — HTTPS, an internal CA, and signed Windows installers

**System → Certificates** (superadmins) holds every certificate the deployment
needs, on one screen, and can make all of them itself so it works before you
buy anything:

- **Internal CA.** One click creates a certificate authority on the server. Download
  its certificate and push it once to your endpoints — Group Policy (Trusted Root
  Certification Authorities), Intune (Trusted certificate profile), or
  `Import-Certificate -FilePath .\exsiem-internal-ca.crt -CertStoreLocation Cert:\LocalMachine\Root`
  on one machine. Everything it issues is then trusted there.
- **HTTPS certificate** — four ways in: **issue one from the internal CA** for
  the names the server is reached by; **get one from Let's Encrypt**, trusted by
  every browser and agent and renewed automatically; **have your own CA sign it**
  (the server generates the key and a signing request, the key never leaves it,
  and you paste back only the certificate); or **paste a certificate and key**.
  Each is validated (key matches, names, expiry) and installed into nginx, which
  reloads.
- **Windows installer signing** — **issue a code-signing certificate from the
  internal CA**, or **upload your own** (`.pfx`/`.p12`, legacy Windows exports
  included). From then on the server Authenticode-signs every Windows installer it
  hands out with `osslsigncode`: each agent's MSI and `.exe`, the generic MSI for
  Group Policy and Intune, and the `.exe` agents upgrade themselves with. The
  per-agent MSI had no way to be signed before — baking its URL and key into it
  breaks any signature it carried.

Why it matters, and the limits, plainly:

- **Changing the HTTPS root cuts off installed agents.** An agent trusts the root
  of the chain it was installed against, and has no way to learn a new one. Moving
  from the installer's self-signed certificate to any other root means reinstalling
  those agents, so the screen asks before it does that. Once on the internal CA,
  renewals from it change nothing on the endpoints.
- **A private CA is trusted only where you deployed it.** On those machines
  Windows names your publisher instead of "Unknown publisher"; SmartScreen
  reputation is a separate thing a private CA does not earn.
- **Let's Encrypt needs public DNS and port 80.** It checks each name by fetching
  `http://<name>/.well-known/acme-challenge/…`, which the server answers itself
  (nginx's existing redirect to HTTPS is followed), so the names must resolve to
  this server and port 80 be reachable from the internet. No IP addresses,
  wildcards or internal-only names — use the internal CA for those. It renews a
  third of the way before expiry, but only installs a renewal itself after
  `sudo bash install.sh --enable-cert-ui` has been run once; until then the screen
  says a renewal is waiting and nothing is ordered. The Docker TLS overlay already
  gets Let's Encrypt certificates from Caddy (`EXSIEM_TLS_MODE=<email>`), so this
  option is for `install.sh` servers.
- **Expiry is watched.** System Health warns before any of the three lapses:
  the HTTPS certificate 14 days out, the code-signing certificate 30, and the
  internal CA 90 (replacing it means redeploying trust). An expired one is
  critical, and every warning names System → Certificates as the place to renew.
- **Signing fails closed.** With a certificate configured and `osslsigncode`
  missing or broken, a download is refused with the reason, never served unsigned.
  `install.sh` installs `osslsigncode` when the host's repositories offer it
  (Ubuntu universe, EPEL on the RHEL family) and never stops an install over it.
  The Docker images build it from source (Alpine Linux packages none), pinned to a
  checksum-verified release, so they always have it. On a host without it, signing
  is unavailable and the screen says why.
- **Timestamps are optional.** Without `EXSIEM_CODE_SIGNING_TIMESTAMP_URL`,
  signatures stop validating when the signing certificate expires; with it, signing
  needs that server reachable ([reference](docs/CONFIGURATION.md#certificates-and-installer-signing)).
- **The keys stay on the server, encrypted** with `FIELD_ENCRYPTION_KEY`, and no
  route returns one. Whoever controls the server could sign software your endpoints
  trust — as they already could through the agent update channel.

The service runs as a non-root user, so installing an HTTPS certificate either
applies directly (when permitted) or returns **one copy-paste command** to finish as
root. Run the installer with **`--enable-cert-ui`** to drop a tightly-scoped sudoers
helper (one fixed, root-owned command — no wildcards) so **Install** is one click.
The installer creates `/etc/exsiem/tls` as `0755` with the certificate `0644` and the
private key `0600` (root only): the service, which does not run as root, has to read
the public certificate to show its expiry on System Health. Re-running `install.sh`
or `sudo exsiem-update` corrects a directory left at `0750` by an earlier install.
The certificate paths are `/etc/exsiem/tls/server.{crt,key}`, overridable via
`SSL_CERT_PATH` / `SSL_KEY_PATH`.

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

ExSIEM exposes a REST API covering every function available in the UI. All responses are JSON; the API is rate-limited and fully audited.

| Document | Use it for |
|---|---|
| [docs/API_QUICK_REFERENCE.md](docs/API_QUICK_REFERENCE.md) | Endpoint tables by domain — authentication, API keys, ingestion, alerts, SOAR, agents, and the rest |
| [docs/API.md](docs/API.md) | Conventions, authentication and worked request/response examples |
| [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md) | Generated index of every endpoint the server registers |
| [docs/openapi-spec.yaml](docs/openapi-spec.yaml) | OpenAPI 3.0 spec, generated from the live route table |

All four ship with the product and are served (authenticated) at **`/docs`**; the in-app **API Documentation** page links to them.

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
| Configuration backup to Git (what is written, what never is, setup, limits) | [docs/CONFIG_BACKUP_GIT.md](docs/CONFIG_BACKUP_GIT.md) |
| Row-level security — opt-in PostgreSQL enforcement under tenant isolation (`EXSIEM_ROW_SECURITY=enforce`), what it covers and what is not yet verified | [docs/ROW_SECURITY.md](docs/ROW_SECURITY.md) |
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
| Cryptography & post-quantum readiness — where TLS already uses the hybrid ML-KEM key exchange (traffic recorded today cannot be decrypted later), where it cannot yet (OpenSSL 3.0 hosts such as Ubuntu 24.04), and the signature migration plan | [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md) |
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
OLLAMA_BASE_URL=http://localhost:11434   # where Ollama is; probed before the built-in
                                         # guesses. A containerised ExSIEM reaching an
                                         # Ollama on the host needs the host's address.

# AI harness (all optional)
EXSIEM_PREFER_LOCAL_AI=true              # prefer auto-discovered local models in the default fallback; the automatic task assignment follows the same rule, so it never moves a task from a local model to a hosted one
EXSIEM_AI_DOMAIN_LOCK=true               # prepend the cybersecurity-only domain lock to every call through the AI plane (aiModelProvider; the stream classifier has its own fixed prompt)
AI_OUTBOUND_SCRUB=remote                 # passwords, keys, tokens, card numbers and SSNs in log evidence are replaced before a prompt goes to a model outside your network (remote|all|off); IPs, hosts and users are NOT removed — use a local model if those may not leave
AI_OUTPUT_FILTER=on                      # the same replacements on every model's ANSWER, local models included, before it reaches a summary, case note or the AI Analyst (on|off)
AI_MODEL_PULL_IDLE_TIMEOUT_SEC=600       # a model download from the console that receives nothing from Ollama for this long is stopped and can be started again, instead of holding the tenant's one download slot for as long as the connection stays open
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

**Help and the beta community** live on the website: troubleshooting, upgrade steps and
where to report what at [exsiem.com/support](https://exsiem.com/support) (the same
address the in-app help links use), and the beta community — install guide, tutorials,
videos and the bi-weekly call — at [exsiem.com/community](https://exsiem.com/community),
with a GitHub sign-in.

**Air-gapped deployments:** Use `--offline` during install — phone-home is permanently disabled. The Support page shows an offline notice. No outbound requests are ever made.

---

## Changelog

Every release, with its full notes, is in **[CHANGELOG.md](CHANGELOG.md)**. The release banners that have left this page, and the hand-kept changelog this section carried up to v2.23.0, are in **[docs/RELEASE_HISTORY.md](docs/RELEASE_HISTORY.md)**.

---

## License

**ExSIEM** is published by **Stump Industries, LLC**.
`Copyright (C) 2019-2026 Stump Industries, LLC`

ExSIEM is **free and open source** under the **GNU Affero General Public License,
version 3 only** (`AGPL-3.0-only`, [LICENSE](LICENSE)). You may run, study,
modify, and redistribute the whole product under the AGPLv3, with no
"enterprise-only" code and no feature gating. The one obligation beyond the
GPL's is the network clause: if you **modify** ExSIEM and let others use it over
a network, you must offer them your version's source. Running it unmodified, or
only inside your own organization, triggers nothing. The eBPF kernel program
stays GPLv2, as the kernel requires. [LICENSING.md](LICENSING.md) explains all
of it in plain words.

Development is funded through **optional** paid offerings — managed hosting
(**ExSIEM Cloud**) and the **ExSIEM ULA** ([ULA.md](ULA.md)), the commercial
alternative for operators who want to run or offer ExSIEM — modified, as a
network service, or embedded — without the AGPLv3's obligations, with support
and a limited warranty. Both are offered alongside the software and never change
or restrict the AGPLv3 license of the code: multi-tenant and MSSP use remain free
to every AGPLv3 user, and no key is ever required.

On first use the app shows a short **Free Software Notice** (AGPLv3 + no-warranty
disclaimer, plus a pointer to the optional ULA — accepting it does not enter you
into that agreement). Contributions are accepted under the AGPLv3, with a grant
that lets Stump Industries also offer them under the ULA — see
[CONTRIBUTING.md](CONTRIBUTING.md). Questions: beta@exsiem.com ·
<https://exsiem.com>.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports and PRs welcome at https://github.com/ExSIEM/ExSIEM/issues.

---

<sub>ExSIEM — a Stump Industries, LLC product. Copyright (C) 2019-2026 Stump Industries, LLC. Free software under the GNU AGPL v3.</sub>
