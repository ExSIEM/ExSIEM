# ExSIEM Complete Enablement Guide

Every subsystem in ExSIEM, in one place: what it does, how to turn it on, and how
to prove it's working. Each section gives the enablement steps and points at the
deep document that owns the full detail — this guide never duplicates a reference
table, so it can't drift from one.

**Conventions used below**
- *UI paths* are sidebar entries as an admin sees them (some require
  `admin`/`superadmin`; content authoring requires `content_developer`+).
- *Env vars* go in `.env` (from-source/systemd) or the container environment
  (Docker). The complete variable reference with defaults lives in
  [docs/CONFIGURATION.md](CONFIGURATION.md); `.env.example` is annotated and
  copy-ready.
- After changing `.env`, restart the app (`systemctl restart exsiem` or
  `docker compose restart app`).

---

## 1. Install and first run

Three install paths, all documented step-by-step in
[GETTING_STARTED.md](../GETTING_STARTED.md) and [DEPLOYMENT.md](../DEPLOYMENT.md):

1. **Docker** (recommended): `docker compose up -d` — Postgres and the app, wired.
2. **Direct install** (Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS): `sudo ./install.sh --tls-self-signed` — sets up Postgres,
   Node, systemd service, nginx.
3. **Development**: `npm install && npm run dev`.

**The settings you must decide before the product is useful** (the `[first-run]`
sections of `.env.example` — a CI gate keeps these documented):

| Variable | Why it matters |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string. |
| `SESSION_SECRET` | Cookie signing — `openssl rand -base64 64`. Low-entropy values are refused at boot. |
| `FIELD_ENCRYPTION_KEY` | Encrypts stored credentials and signs the tamper-evident audit chain — `openssl rand -base64 32`. Losing it orphans stored secrets; back it up with the DB. |
| `BACKUP_DIR` | Where scheduled backups land on from-source installs. |
| `PUBLIC_BASE_URL` | The address browsers/phones reach you at — drives the mobile-app QR code and outbound links. |
| `TRUST_PROXY_HOPS` | How many reverse proxies front the app (`1` for the documented nginx install, `0` if exposed directly). Security-critical: it decides how client IPs are derived for rate limiting and the first-admin gate. |

**First run:** open the app, accept the AGPLv3 free-software notice, and register
the first admin — registration must come from the local network (the
`TRUST_PROXY_HOPS`-derived client IP enforces this). Then optionally load demo
data: **Settings → Demo data**, or `POST /api/demo/seed` (GETTING_STARTED Step 2)
to see every dashboard populated.

**Verify:** `curl http://localhost:5000/api/health` returns healthy; the
dashboard renders; `/api/version` matches the VERSION file.

---

## 2. Authentication, users, and access control

- **Roles** (viewer → analyst → content_developer → admin → superadmin):
  **Users** and **Roles** pages. First registered user is superadmin. Full model:
  [docs/USER_MANAGEMENT_GUIDE.md](USER_MANAGEMENT_GUIDE.md).
- **MFA/TOTP:** per-user at **Two-Factor Auth** (`/mfa-setup`); admins see
  enrollment status on the Users page.
- **SSO (OIDC) and LDAP:** **Single sign-on** page (`/sso-config`), plus
  `OIDC_DOMAINS` env to enable OIDC for your domains. Details:
  [docs/AUTHENTICATION_GUIDE.md](AUTHENTICATION_GUIDE.md).
- **API keys:** **API Keys** page — scoped keys (e.g. `manage:rules`,
  ingest-only) for automation; keys are shown once and stored encrypted.
- **IP access rules:** **IP Access Rules** page — allow/deny lists in front of
  the UI/API.
- **Session policy:** configured on the security settings surface (idle/absolute
  timeouts); enforced server-side.
- **System lockdown posture:**
  [docs/SYSTEM_SECURITY_LOCKDOWN_GUIDE.md](SYSTEM_SECURITY_LOCKDOWN_GUIDE.md)
  covers hardening the host and the app's own attack surface.

**Verify:** create a second (analyst) user in a private window — content and
platform pages must be hidden/refused; **Security Audit Logs** shows both logins.

---

## 3. Getting logs in (ingestion)

All paths land in the same normalized store and are covered in depth by
[docs/LOG_INGESTION_GUIDE.md](LOG_INGESTION_GUIDE.md) and
[docs/SUPPORTED_LOG_SOURCES.md](SUPPORTED_LOG_SOURCES.md).

### 3a. Syslog (the fastest start)
Enabled by default on UDP/TCP **5514** (`SYSLOG_PORT` to change; <1024 needs
root). Point any device at it:
`logger -n <exsiem-host> -P 5514 -d "test message"`.
- **Auto-discovery** (`EXSIEM_SYSLOG_AUTODISCOVER`, default on): the first event
  from an unknown sender registers a Log Sources row automatically, capped per
  tenant (`EXSIEM_SYSLOG_AUTODISCOVER_MAX`).
- **Strict mode**: `SYSLOG_REQUIRE_SOURCE_MATCH=1` drops traffic from senders
  you haven't registered.
- **Unknown-source healing** (`EXSIEM_SOURCE_REATTRIBUTION`, default on): a slow
  background sweeper re-attributes stored logs whose source is literally
  `unknown`.

### 3b. Endpoint agents (XDR)
**Agents** page → *Add Agent* generates the installer command with an enrollment
token. Fleet surfaces: **Agent Groups**, **Agent Identity**, **Fleet Query**,
**Fleet Health**, and the superadmin **Fleet** dashboard. Optional hardening:
certificate pinning / mTLS (`TRUSTED_PROXY_CERT_HEADER` and the pinning vars in
`.env.example`). Capabilities and specs: [docs/AGENT_SPECS.md](AGENT_SPECS.md),
[docs/AGENT_IDENTITY_SERVICE.md](AGENT_IDENTITY_SERVICE.md). Agent-side
detections are managed at **Agent Detection Rules**.

### 3c. Cloud and SaaS pollers
**Log Sources** → *Add Source* → cloud API types (AWS CloudTrail, Azure, GCP,
Microsoft 365, and the other polling connectors): supply credentials (stored
encrypted via `FIELD_ENCRYPTION_KEY`), test the connection, enable. Endpoint
URLs are SSRF-guarded (see CONFIGURATION.md → *Outbound Integration Targets*).

### 3d. OTLP / OpenTelemetry
OTLP/HTTP (`/v1/logs`, `/v1/metrics`, `/v1/traces`) is always on. The gRPC
listener is opt-in: `ENABLE_OTLP_GRPC=true` (port `OTLP_GRPC_PORT`, default
4317).

### 3e. Direct API and file upload
`POST /api/logs/ingest` with an ingest-scoped API key; CSV/log file upload from
**Log Management**. Legacy forwarder formats: CONFIGURATION.md → *Legacy
Forwarder Ingest*.

### 3f. High-throughput lanes (optional)
- **Staging-table ingest**: `SYSLOG_STAGING_TABLE=true` — batch COPY into an
  index-free, write-ahead-logged staging table with a background drain. Absorbs
  bursts (COPY accepted 45–54k rows/s against 11–12k direct on one 2-core host);
  a database crash loses nothing accepted. Read CONFIGURATION.md →
  *High-Throughput Ingest* for what it does and does not buy.
- **Kafka + Go processor firehose** (500K+ EPS with ClickHouse): `go-processor/`
  consumes `KAFKA_BROKERS`, writes ClickHouse directly; punt topic sends
  unclaimed lines to the Node full-fidelity chain. See CONFIGURATION.md → *Go
  Processor* and [docs/PETABYTE-SCALE.md](PETABYTE-SCALE.md).

**Verify:** send one syslog line, then **Log Search** → `logs last 15m` shows it;
**Log Sources** shows the sender with event counts moving.

---

## 4. Parsing, pipeline rules, and data fields

- **Parsers** run automatically — every major vendor/format normalizes into the
  unified schema (see README → Log Parser Coverage). Custom parsers: **Log
  Sources** → custom parser editor (regex/JSON/KV; validated and safety-checked
  before save).
- **Log Pipeline** (`/log-pipeline-rules`): transform/enrich/drop rules applied
  at ingest.
- **Suppression Rules**: drop or de-duplicate noise before it stores or alerts.
- **Log Gate**: pre-storage filtering rules (API-manageable; see docs/API.md).
- **Data Fields** (`/data-fields`): the built-in ECS-aligned field catalog with
  Splunk CIM cross-mappings. *Seed / Update Standard Fields* is additive and
  idempotent (upgrades pick up newly shipped fields); *Discover From Logs*
  samples your recent events and registers any normalized-payload paths the
  catalog doesn't cover as tenant-local discovered fields (typed, provenance-
  tagged, capped; a path that is only another spelling of an ExNorm field is
  reported, not registered). Every dotted field — and anything else via `np.<path>` /
  `rp.<path>` — is queryable in ExQL.
- **ExNorm** (the *ExNorm Model* tab on the same page): the normalized data
  model — every field's canonical ECS name, short name and every spelling that
  means it. Any of those spellings works in ExQL, in rule conditions and
  `groupBy`, and is read at ingest; the tab's resolver box takes a spelling
  (`ip_src`, `SourceAddress`, `EventID`) and shows exactly what a query runs it
  against. Reference: [docs/EXNORM.md](EXNORM.md).

**Verify:** ingest a vendor log line and check its parsed fields in the log
detail drawer; run a Data Fields discovery pass and watch new fields appear.

---

## 5. Storage: tiers, ClickHouse, retention, backups

- **PostgreSQL** is the primary store. Tuning and pool sizing:
  CONFIGURATION.md → *Database*, [docs/POSTGRES_PERFORMANCE.md](POSTGRES_PERFORMANCE.md),
  [docs/POSTGRES_RESILIENCE.md](POSTGRES_RESILIENCE.md). Optional read replica:
  `DATABASE_REPLICA_URL` (lag-tolerant reads fall back to primary automatically).
- **ClickHouse** (optional, for 500K+ EPS raw retention): set `CLICKHOUSE_URL`;
  schema and operations in [docs/CLICKHOUSE.md](CLICKHOUSE.md). The ExQL planner
  fans out to it for ranges past `CH_FANOUT_DAYS`; `EXQL_CH_PRIMARY=on` is the
  petabyte posture where Postgres shrinks to a hot buffer.
- **Storage tiers** (**Storage Settings**, per tenant): hot (Postgres) → warm →
  cold (Parquet in object storage) → frozen. Configure the backend (local
  path, S3, GCS, Azure Blob, MinIO) with encrypted credentials, test the
  connection, then set tier ages on the **Retention** page. Cold-tier
  encryption-at-rest for compliance: the `.env.example` *Cold-tier encryption*
  section. IOPS-based disk designation: *Storage disk tiers* section.
- **Retention** (`/retention-settings`): per-tenant ages for each tier and
  deletion.
- **Backups**: `BACKUP_DIR` (first-run var) enables scheduled dumps on
  from-source installs; **Backup** dashboard shows history and restore points.
  HA and recovery drills: [docs/HA_AND_RECOVERY.md](HA_AND_RECOVERY.md).

**Verify:** **Storage Settings** connection test passes; after the tier age
elapses (or a manual tiering run), cold objects appear in the bucket and old
logs still return in a long-range ExQL query (the planner reads the cold tier
transparently).

---

## 6. Search: ExQL, Log Search, Live Logs

- **Log Search** (`/log-search`): filters + ExQL. **ExQL Explorer** (`/exql`)
  for the full pipe language (`logs last 24h | where source.geo.country_name =
  "US" | stats count by sourceIp | top 10 sourceIp`). The language and examples:
  GETTING_STARTED → *Using ExQL* and the in-app help.
- **Saved Searches**, **Live Logs** (streaming tail), **Federated Search**
  (cross-instance), and **Global Search** (Ctrl-K) are on by default.
- Natural-language search ("show me failed logins from Russia") works with no
  AI model via the deterministic intent parser, and gets stronger with one
  configured (§10).

**Verify:** the queries above return your ingested events; unknown fields warn
truthfully ("fails closed") instead of silently matching nothing.

---

## 7. Detection: rules, offenses, cases

- **Out-of-box rules** are seeded on first run and enabled by default except a
  small set that needs environment tuning first (README states the exact
  shipped/enabled counts — they're CI-verified). Manage at **Correlation
  Rules** / **Detection Rules**; each rule shows its MITRE mapping, trigger
  history, and an enable toggle. Authoring guide:
  [docs/DETECTION_RULES_GUIDE.md](DETECTION_RULES_GUIDE.md).
- **Sigma Rules** (`/sigma-rules`): import community Sigma; converted into the
  correlation engine.
- **Threat-Scan Rules** (`/threat-rules`): file/hash/YARA-style scanning rules
  executed by agents.
- **Offense storm breaker**: circuit-breaker on runaway rule firing —
  CONFIGURATION.md → *Offense Storm Breaker*.
- **Offenses** (`/offenses`): correlated incidents with severity, assignment,
  and triage workflow; **SIEM Alerts** is the raw alert stream; **Case
  Management** (`/cases`) adds SLA-tracked investigation cases (SLA targets at
  **SLA Config**). **Artifacts** stores investigation evidence files.
- **MITRE Coverage** (`/mitre-coverage`) shows tactic/technique coverage of
  your enabled rules.

**Verify:** seed demo data or replay an attack line (e.g. repeated failed
logins from one IP) and watch *Brute Force Login Detection* raise an offense;
conclude it through the case workflow.

---

## 8. SOAR: playbooks and response

- **SOAR Playbooks** (`/soar-playbooks`): out-of-box playbooks (ransomware,
  brute force, exfiltration, …) plus a visual builder with starter templates.
  Trigger on offense/alert conditions or run manually; the scheduler runs
  time-based playbooks (leader-only, cadence-floored).
- **Integrations**: outbound actions (Slack/Jira/webhooks/firewall blocks…) are
  configured per-integration under **Settings** (`/integrations`) and the SOAR
  integrations env section; all outbound targets pass the SSRF policy
  (CONFIGURATION.md → *Outbound Integration Targets*).
- **Active response**: agent-executed actions (isolate host, kill process,
  block IP) appear on the agent pages when the agent reports the capability.

**Verify:** run a playbook manually against a test offense — execution history
records each step's outcome; a webhook step hits your test receiver.

### Two-way ticketing (Jira / ServiceNow)

A ticket raised for a case stays linked to it: the service desk's status
changes flow into the case, and resolving the case flows back to the ticket
(reference: CONFIGURATION.md → *Two-way ticketing*; payloads: API.md → *Ticket
status webhooks*).

1. **Integration.** Settings → Integrations → add **Jira** (`baseUrl`, `email`,
   `apiToken`, `projectKey`) or **ServiceNow** (`instanceUrl`, `username`,
   `password`). In the optional fields set **`webhookToken`** to a random secret
   of at least 16 characters (`openssl rand -hex 24`), and run **Test** — only
   an active integration raises tickets.
2. **Raise a ticket for a case.** On the case page, **Ticket → Create in
   Jira / ServiceNow** (or `POST /api/cases/:id/ticket`, or a SOAR
   `create_ticket` step with `ticketSystem: "jira" | "servicenow"` on a run that
   has a case). The key, URL and last status appear in the panel.
3. **Jira → case (webhook).** Jira → Settings → System → **WebHooks** → Create:
   URL `https://<exsiem>/api/integrations/tickets/webhook/jira?token=<webhookToken>`,
   events **Issue: updated** (and *created* if you want the first status
   recorded), optionally a JQL filter on your project. Jira Cloud webhooks
   cannot set headers, hence the query-string token.
4. **ServiceNow → case (Business Rule).** System Definition → **Business
   Rules** → New: table `Incident`, *after* **Update** (and *Insert*),
   condition *State changes*, **Advanced** script:

   ```javascript
   (function executeRule(current, previous) {
     var r = new sn_ws.RESTMessageV2();
     r.setEndpoint('https://<exsiem>/api/integrations/tickets/webhook/servicenow');
     r.setHttpMethod('POST');
     r.setRequestHeader('Content-Type', 'application/json');
     r.setRequestHeader('X-Webhook-Token', '<webhookToken>');
     r.setRequestBody(JSON.stringify({
       sys_id: current.getUniqueValue(), number: current.number.toString(),
       state: current.state.toString(), state_label: current.state.getDisplayValue(),
       updated_by: current.sys_updated_by.toString()
     }));
     r.execute();
   })(current, previous);
   ```

   Keep the token in a System Property rather than the script if your instance
   policy requires it.
5. **No inbound path?** If the ticket system cannot reach ExSIEM, set the
   integration's **`pollTickets`** to `true`; the leader re-reads open cases'
   tickets every `TICKET_SYNC_INTERVAL_MINUTES` (default 15) and applies the
   same status map.
6. **Case → ticket.** Nothing to configure: resolving or closing the case posts
   the resolution to the Jira issue as a comment and resolves/closes the
   ServiceNow incident (`closeCode` on the integration sets the resolution
   code; default `Solution provided`).

**Verify:** move the ticket in Jira/ServiceNow — the case's status and timeline
follow within seconds (webhook) or one poll interval; resolve the case — the
comment / incident state appears on the ticket. A wrong token answers `401`; a
ticket that is not linked answers `202` and changes nothing.

---

## 9. AI: harness, models, analyst

Everything AI degrades gracefully: with no model configured, triage, reports,
and NL search fall back to deterministic engines and *say so* — nothing is
fabricated.

- **Providers**: set any of `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
  `GOOGLE_API_KEY` — or run local models with Ollama (`OLLAMA_BASE_URL`) / vLLM
  (`VLLM_BASE_URL`). Model setup guide: [docs/AI_MODEL_GUIDE.md](AI_MODEL_GUIDE.md).
- **AI Harness** (`/ai-harness`): hardware-tier classification, small-first
  routing, self-healing front door, and the analyst feedback loop (README → AI
  Harness section).
- **AI Models** (`/ai-models`) registers/tests models; **AI Tasks**
  (`/ai-task-assignments`) pins which model serves each task type (triage,
  report writing, rule suggestions, …) with per-task testing and monthly token
  budgets.
- **AI Analyst** (`/ai-analyst`): conversational investigation over your real
  data. **AI triage** scores ingested logs (sampling rates per severity:
  CONFIGURATION.md → *AI Sampling Rates*).
- **Optional AI microservice** (`deploy/ai-service`) offloads inference to a
  separate box: CONFIGURATION.md → *Optional AI Microservice*.

**Verify:** **AI Models** → *Test* returns a completion; **AI Analyst** answers
"what happened in the last hour" from your logs and labels whether a model or
the deterministic engine produced it.

---

## 10. UEBA and behavioral analytics

**UEBA** (`/ueba`) builds statistical baselines per user/host (self-baseline
*and* peer-group cohort analysis) and raises anomalies with risk scores —
on by default once logs flow; no model required. **Entity Profiling**
(`/entity-profiling`) is the per-entity drill-down; **Attack Chains**,
**Attack Path**, **Network Flow**, and **Network Baseline** visualize lateral
movement and traffic deviation.

**Verify:** after a few days of real logs (or demo data), UEBA shows profiles
with risk levels; `logs | where riskLevel="high"` style ExQL works against
anomalies.

---

## 11. Threat intelligence

- **Threat Intel** (`/threat-intel`): the feed catalogue of free public feeds —
  enable/disable per feed; a few ship enabled (the README states the exact
  CI-verified counts). Guide:
  [docs/THREAT_INTELLIGENCE_GUIDE.md](THREAT_INTELLIGENCE_GUIDE.md).
- **IOC Management** (`/ioc-management`): your own indicators (IP/domain/hash/
  URL) with confidence and expiry; ingested events are matched in-stream and
  enriched (**IOC Enrichment** shows context and recent-activity heuristics).
- **Dark Web Monitor**, **Supply Chain**, **Community Intel**,
  **Vulnerabilities**, **Zero Trust**, **Breach Calculator**, **Compliance**:
  each page is self-contained — add your watch terms/assets and the engines run
  on your data.

**Verify:** add an IOC for an IP, send a syslog line containing it, and watch
the match appear on the event and in IOC Enrichment.

---

## 12. Threat hunting and adversary emulation

- **Threat Hunting** (`/threat-hunting`): hypothesis-driven hunts — create a
  hunt, run IOC/regex/keyword sweeps over stored logs, attach evidence,
  conclude, and escalate a true positive straight into an offense. **Hunt
  Workbench** (`/hunt-workbench`) is the interactive pivot surface.
- **Purple Team** (`/purple-team`): Atomic Red Team scenario runner
  (`art-runner/`, `docker-compose.art-test.yml`) replays technique telemetry to
  prove your rules fire — every shipped scenario is verified non-inert in CI.
- **Deception** (`/deception`): decoy endpoints that alert on touch.

**Verify:** run the hunt lifecycle end-to-end (create → query → evidence →
conclude → escalate) and find the resulting offense on `/offenses`; run one
purple-team scenario and watch its rule fire.

---

## 13. Dashboards and reporting

- **Dashboard Hub** (`/custom-dashboards`): custom dashboards you build by hand
  or have your configured AI model design from a prompt (deterministic
  generator — and labeled — without one). The built-in views (Dashboard, SOC
  Command Center, Security, Executive, ROI, Operations, SOC Metrics,
  Observability…) are listed beneath it in the DASHBOARD HUB sidebar section.
  Guide:
  [docs/DASHBOARD_VISUALIZATION_GUIDE.md](DASHBOARD_VISUALIZATION_GUIDE.md).
- **Scheduled Reports** (`/scheduled-reports`): recurring PDF/HTML reports to
  email once notifications (§15) are configured.
- **Rollups** for fast long-range dashboards: `.env.example` → *Dashboard
  rollups* and *HyperLogLog distinct-count rollups*.

---

## 14. Multi-tenancy and MSSP

**Tenants** (`/tenants`, superadmin): create tenants, assign users, switch
scope from the topbar tenant switcher. Every store and query is
tenant-isolated server-side. Per-tenant API rate limits: `.env.example` →
*Per-tenant API rate limiting*. Billing/usage: **Billing** (`/billing`).
Business model and onboarding flows:
[docs/MSSP_BUSINESS_GUIDE.md](MSSP_BUSINESS_GUIDE.md).

**Verify:** create a second tenant and a user in it — their searches see only
their tenant's logs (the security-regression suite pins this, but check once
yourself).

---

## 15. Notifications and outbound delivery

Set any of `SENDGRID_API_KEY` (email), `SLACK_WEBHOOK_URL`,
`DISCORD_WEBHOOK_URL`, `TELEGRAM_BOT_TOKEN`; then choose what fires where on
the **Notifications** page (`/notifications`). Alert forwarding to an OTel
collector: `ENABLE_OTLP_EXPORT=true` + `OTLP_EXPORT_ENDPOINT`. All outbound
URLs pass the SSRF allowlist policy.

**Verify:** the Notifications page's test button delivers to your channel.

---

## 16. Mobile app

Set `PUBLIC_BASE_URL` (first-run var — without it the QR code points the phone
at itself), then **Mobile App** (`/mobile-app`) shows the install QR;
`/mobile` is the phone dashboard, `/mobile-install` the guided setup.

---

## 17. Platform operations

- **Cluster / multi-node**: `CLUSTER_WORKERS`/`WEB_CONCURRENCY` per node,
  `DB_CLUSTER_NODE_COUNT` so nodes share the Postgres ceiling safely, and the
  *Distributed Cluster* env section; **Cluster Management**
  (`/cluster-management`) shows node health. Scale-out reference:
  [docs/PETABYTE-SCALE.md](PETABYTE-SCALE.md), `scripts/dev/multi_node_test.sh`.
- **Update Center** (`/update-center`): in-place upgrades with changelog diff.
- **System Health** (`/system-health`) and **Observability**
  (`/observability`): live pipeline, queue, and worker metrics.
  Diagnostics playbook: [docs/DIAGNOSTICS.md](DIAGNOSTICS.md); support bundles:
  `./logs_collect` (env section *Support bundles*).
- **Security Audit Logs** (`/security-audit-logs`): tamper-evident (hash-chained
  and signed with `FIELD_ENCRYPTION_KEY`); verification endpoints prove chain
  integrity.
- **Branding** (`/branding`) and theming: README → *Theming & Accent Color* —
  the palette is variable-driven from one file. Tenant branding is co-branding:
  the tenant's logo, name, colours and custom CSS apply inside the signed-in
  console, and the "Powered by ExSIEM" mark at the foot of the sidebar always
  stays — custom CSS that hides or covers it is removed at runtime (admins see
  why), and CSS that names it is refused when saved.
- **Licensing**: there is none to configure — no feature gating, no keys
  required ([LICENSING.md](../LICENSING.md)). **Support Access** (`/license`)
  manages the optional, revocable support-access grant.
- **TLS / reverse proxy**: CONFIGURATION.md → *Reverse Proxy and TLS*;
  [DEPLOYMENT.md](../DEPLOYMENT.md) has the nginx config the installer lays
  down.

---

## 18. One-hour smoke checklist

After enabling what you need, this sequence proves the core loop end-to-end:

1. `curl /api/health` healthy; dashboard renders.
2. Syslog test line → visible in **Log Search** within seconds.
3. **Log Sources** shows the sender; parsed fields present in the detail view.
4. Replayed brute-force lines → offense on **Security Offenses**.
5. Offense → case → conclude; **Case Management** SLA clock ran.
6. Playbook manual run → execution history green.
7. IOC added → matching event enriched.
8. Hunt created → query returns the event → escalate → offense exists.
9. AI model test passes (or deterministic fallbacks are labeling themselves).
10. Backup ran (**Backup** dashboard); **Security Audit Logs** chain verifies.

Anything that fails: [docs/DIAGNOSTICS.md](DIAGNOSTICS.md), then
`./logs_collect` for a support bundle.
