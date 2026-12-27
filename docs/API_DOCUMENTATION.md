# ExSIEM API Reference

> Version 2.1406.0 · 1298 endpoints · generated from the live route table.

> Two kinds of endpoint are deliberately absent, because a walk of the router stack cannot see them. The `/api/detection-coverage/*` routes are reached through a closure that forwards to their router (server/routes.ts mounts them that way on purpose, so the router's blanket `isAuthenticated` does not gate all of `/api`), and nothing can enumerate a router held inside a closure. `/api/login`, `/api/callback` and `/api/logout` exist only when OIDC SSO is configured, so they are absent from a default install's table. Said here rather than left for a reader to discover.

Auth: session cookie (`POST /api/auth/login`) or `X-API-Key` header. All endpoints are JSON, rate-limited, audited, and tenant-isolated unless noted.

> **Search answers carry a reliability receipt, and a client must read it.** `POST /api/logs/ai-search` can answer a query that matched **nothing** directly with rows from the evidence store instead, so that an analyst is not told "no results" while matching events exist. When it does, the response says so and the rows are NOT direct matches for the filter that was asked:

> | Field | Meaning |
> |---|---|
> | `reliability` | `"direct"` — the executed query's own results. `"fallback"` — the rows were substituted. |
> | `hotStoreFallback` | `true` when the rows came from the relational hot store rather than the search tier. |
> | `fallbackReason` | `"query-rewrite"` (a strict predicate matched zero; keyword evidence is shown) or `"indexing-lag"`. |
> | `aggregateFallbackEvidence` | For an AGGREGATE query the executed result is kept intact and the evidence-store control is attached **here**, separately — never folded into the aggregate. |
> | `exqlQuery`, `queryOrigin`, `warnings` | The query actually executed, how it was derived (`ai`/`heuristic`), and anything ignored. |
> | `completeness` | The multi-tier receipt: `partial` (a tier failed or was not read, or rows could not be evaluated — not the whole answer), `totalIsLowerBound` (read the count as "at least N"), `degraded` (the tiers that did not answer, and why), `tiers`, `reason`. A sweep carries one per tenant and a rolled-up one, which is also partial when tenants were not searched (time budget — named in `notSearched`; each such `tenantCounts[i].status` is `"not-searched"` and its count means no result, not zero). `null` for a source with no tiers. |

> A consumer that needs strict predicate semantics must treat `reliability !== "direct"` as **zero direct matches** and present the rows as evidence, the way the Log Search UI does (it renders "the executed query matched 0 events directly" and labels the count "Evidence-Store Matches"). Reporting a fallback row as a field-filter hit is a client bug, not a server one.

## Contents
- [_debug](#_debug) (1)
- [admin](#admin) (5)
- [agent-detection-rules](#agent-detection-rules) (4)
- [agent-enrollment-tokens](#agent-enrollment-tokens) (3)
- [agent-groups](#agent-groups) (4)
- [agent-query-packs](#agent-query-packs) (6)
- [agent-version](#agent-version) (1)
- [agents](#agents) (48)
- [ai](#ai) (30)
- [ai-agent](#ai-agent) (8)
- [ai-analyses](#ai-analyses) (2)
- [ai-analyst](#ai-analyst) (2)
- [ai-cache-stats](#ai-cache-stats) (1)
- [ai-model-status](#ai-model-status) (1)
- [ai-models](#ai-models) (6)
- [ais](#ais) (13)
- [alerts](#alerts) (6)
- [api-keys](#api-keys) (7)
- [artifacts](#artifacts) (1)
- [assets](#assets) (4)
- [assurance](#assurance) (5)
- [attack-chains](#attack-chains) (5)
- [attack-paths](#attack-paths) (6)
- [audit-events](#audit-events) (1)
- [auth](#auth) (38)
- [azure-collectors](#azure-collectors) (6)
- [backup](#backup) (1)
- [backups](#backups) (8)
- [billing](#billing) (5)
- [bindplane](#bindplane) (1)
- [blade](#blade) (1)
- [branding](#branding) (2)
- [breach-assessments](#breach-assessments) (6)
- [breach-likelihood](#breach-likelihood) (3)
- [calculated-roi-metrics](#calculated-roi-metrics) (1)
- [cases](#cases) (26)
- [causality](#causality) (2)
- [certificates](#certificates) (12)
- [chart](#chart) (1)
- [clickhouse](#clickhouse) (3)
- [cloudtrail-collectors](#cloudtrail-collectors) (8)
- [cluster](#cluster) (10)
- [community](#community) (10)
- [compliance](#compliance) (6)
- [config-backup](#config-backup) (7)
- [containment](#containment) (1)
- [content-packs](#content-packs) (8)
- [correlation-rules](#correlation-rules) (4)
- [cost-metrics](#cost-metrics) (2)
- [credential-breaches](#credential-breaches) (4)
- [credential-monitoring](#credential-monitoring) (6)
- [custom-dashboards](#custom-dashboards) (13)
- [custom-parsers](#custom-parsers) (11)
- [dark-web](#dark-web) (1)
- [dark-web-mentions](#dark-web-mentions) (4)
- [dashboard](#dashboard) (3)
- [dashboard-data](#dashboard-data) (3)
- [dashboard-stats](#dashboard-stats) (1)
- [dashboard-widgets](#dashboard-widgets) (3)
- [dashboards](#dashboards) (2)
- [data-export](#data-export) (15)
- [data-fields](#data-fields) (1)
- [deception](#deception) (16)
- [demo](#demo) (3)
- [deployment-shape](#deployment-shape) (2)
- [detection-content](#detection-content) (7)
- [detection-rules](#detection-rules) (7)
- [detection-validation](#detection-validation) (2)
- [edr-collectors](#edr-collectors) (9)
- [enrich](#enrich) (2)
- [enterprise](#enterprise) (16)
- [entities](#entities) (1)
- [entity-profiles](#entity-profiles) (5)
- [entity-profiling](#entity-profiling) (3)
- [entity-profiling-configs](#entity-profiling-configs) (4)
- [estate](#estate) (1)
- [executive](#executive) (2)
- [exnorm](#exnorm) (2)
- [exports](#exports) (1)
- [exql](#exql) (5)
- [federated](#federated) (7)
- [file-watch-sources](#file-watch-sources) (6)
- [file-watch-stats](#file-watch-stats) (1)
- [files](#files) (2)
- [firewall-connectors](#firewall-connectors) (7)
- [fleet](#fleet) (9)
- [fluentbit](#fluentbit) (1)
- [gate-rules](#gate-rules) (5)
- [gate-verdicts](#gate-verdicts) (1)
- [geoip](#geoip) (5)
- [health](#health) (2)
- [hec](#hec) (6)
- [hunts](#hunts) (7)
- [insights](#insights) (1)
- [integration](#integration) (1)
- [integrations](#integrations) (10)
- [investigate](#investigate) (5)
- [ioc](#ioc) (3)
- [ioc-entries](#ioc-entries) (1)
- [iocs](#iocs) (10)
- [ip-access-rules](#ip-access-rules) (5)
- [ldap](#ldap) (5)
- [license](#license) (3)
- [liveness](#liveness) (1)
- [log-pipeline-rules](#log-pipeline-rules) (4)
- [log-search](#log-search) (1)
- [log-simulator](#log-simulator) (3)
- [log-sources](#log-sources) (4)
- [logs](#logs) (26)
- [maintenance-alerts](#maintenance-alerts) (6)
- [mcp](#mcp) (3)
- [me](#me) (3)
- [meta](#meta) (2)
- [metrics](#metrics) (4)
- [misp-configs](#misp-configs) (11)
- [mitre-coverage](#mitre-coverage) (4)
- [mobile](#mobile) (12)
- [netflow](#netflow) (6)
- [network](#network) (5)
- [network-assets](#network-assets) (7)
- [network-hierarchy](#network-hierarchy) (1)
- [network-segments](#network-segments) (6)
- [note-attachments](#note-attachments) (3)
- [notebooks](#notebooks) (8)
- [notification-channels](#notification-channels) (6)
- [notifications](#notifications) (1)
- [objects](#objects) (1)
- [offense-artifacts](#offense-artifacts) (5)
- [offense-notes](#offense-notes) (5)
- [offenses](#offenses) (31)
- [onboarding](#onboarding) (3)
- [ori](#ori) (8)
- [otlp](#otlp) (3)
- [parsers](#parsers) (1)
- [performance](#performance) (6)
- [playbooks](#playbooks) (7)
- [purple-team](#purple-team) (6)
- [push](#push) (4)
- [readiness](#readiness) (1)
- [reference-sets](#reference-sets) (8)
- [report-templates](#report-templates) (5)
- [reports](#reports) (7)
- [reputation](#reputation) (2)
- [response](#response) (5)
- [retention-policies](#retention-policies) (8)
- [roles](#roles) (5)
- [saved-searches](#saved-searches) (11)
- [scheduled-reports](#scheduled-reports) (6)
- [scim](#scim) (5)
- [security](#security) (17)
- [security-brief](#security-brief) (1)
- [security-logs](#security-logs) (1)
- [setup](#setup) (3)
- [siem](#siem) (131)
- [soar](#soar) (39)
- [soc](#soc) (23)
- [soc-command-center](#soc-command-center) (1)
- [soc-metrics](#soc-metrics) (7)
- [source-health](#source-health) (1)
- [sso-configs](#sso-configs) (9)
- [stats](#stats) (3)
- [storage](#storage) (18)
- [storage-info](#storage-info) (1)
- [stream](#stream) (2)
- [supply-chain](#supply-chain) (10)
- [support](#support) (2)
- [system](#system) (18)
- [system-security](#system-security) (5)
- [system-settings](#system-settings) (1)
- [system-status](#system-status) (1)
- [tenant-hierarchy](#tenant-hierarchy) (8)
- [tenants](#tenants) (11)
- [themes](#themes) (5)
- [threat-actors](#threat-actors) (3)
- [threat-hunts](#threat-hunts) (14)
- [threat-intel](#threat-intel) (7)
- [threat-rules](#threat-rules) (4)
- [threat-value-estimates](#threat-value-estimates) (2)
- [timescaledb](#timescaledb) (1)
- [ueba](#ueba) (21)
- [user](#user) (1)
- [users](#users) (15)
- [v1](#v1) (25)
- [vulnerabilities](#vulnerabilities) (6)
- [webhooks](#webhooks) (6)
- [zero-trust](#zero-trust) (5)

## _debug

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/_debug/parse-log` | Create parse log |

## admin

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/admin/audit/seal` | Seal seal |
| `GET` | `/api/admin/audit/verify` | Get verify verify |
| `GET` | `/api/admin/forwarder-auth-inventory` | Per-tenant forwarder authentication mode and legacy-window inventory (superadmin) |
| `GET` | `/api/admin/mfa-policy` | List mfa policys |
| `POST` | `/api/admin/mfa-policy` | Create mfa policy |

## agent-detection-rules

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/agent-detection-rules` | List agent detection rules |
| `POST` | `/api/agent-detection-rules` | Create agent detection rule |
| `DELETE` | `/api/agent-detection-rules/:id` | Delete agent detection rule by id |
| `PATCH` | `/api/agent-detection-rules/:id` | Update agent detection rule |

## agent-enrollment-tokens

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/agent-enrollment-tokens` | List agent enrollment tokens |
| `POST` | `/api/agent-enrollment-tokens` | Create agent enrollment token |
| `DELETE` | `/api/agent-enrollment-tokens/:id` | Delete agent enrollment token by id |

## agent-groups

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/agent-groups` | List agent groups |
| `POST` | `/api/agent-groups` | Create agent group |
| `DELETE` | `/api/agent-groups/:id` | Delete agent group by id |
| `PATCH` | `/api/agent-groups/:id` | Update agent group |

## agent-query-packs

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/agent-query-packs` | The tenant's agent query packs, newest first (admin) |
| `POST` | `/api/agent-query-packs` | Create an agent query pack — name, queryType, params, targetSpec, intervalSecs — a live query run on that schedule whose result differences become events (admin) |
| `DELETE` | `/api/agent-query-packs/:id` | Remove a query pack and its snapshots (admin) |
| `PATCH` | `/api/agent-query-packs/:id` | Change any field of a query pack; a disabled pack keeps its snapshots (admin) |
| `POST` | `/api/agent-query-packs/:id/run` | Fan a query pack out to its targets now (a manual run also moves the schedule); answers the batch id and how many agents it targeted (admin) |
| `GET` | `/api/agent-query-packs/:id/runs` | The query batches this pack produced, newest first (`limit`, default 50, max 500) (admin) |

## agent-version

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/agent-version` | List agent versions |

## agents

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/agents` | List agents |
| `POST` | `/api/agents` | Create agent |
| `DELETE` | `/api/agents/:id` | Delete agent by id |
| `GET` | `/api/agents/:id` | Get agent by id |
| `GET` | `/api/agents/:id/actions` | Get action action |
| `POST` | `/api/agents/:id/actions` | Action action |
| `GET` | `/api/agents/:id/artifacts` | Get artifact artifact |
| `PATCH` | `/api/agents/:id/config` | Update config |
| `POST` | `/api/agents/:id/enroll-cert` | Enroll cert enroll cert |
| `POST` | `/api/agents/:id/group` | Group group |
| `GET` | `/api/agents/:id/installer` | Get installer installer |
| `GET` | `/api/agents/:id/queries` | Get querie querie |
| `POST` | `/api/agents/:id/queries` | Querie querie |
| `POST` | `/api/agents/:id/revoke` | Revoke revoke |
| `POST` | `/api/agents/:id/unpin-cert` | Unpin cert unpin cert |
| `POST` | `/api/agents/actions/:actionId/result` | Result result |
| `GET` | `/api/agents/actions/pending` | Get pending pending |
| `GET` | `/api/agents/addons` | List addons |
| `POST` | `/api/agents/artifacts` | Create artifact |
| `GET` | `/api/agents/artifacts/:artifactId/download` | Get download download |
| `GET` | `/api/agents/attack-coverage` | List attack coverages |
| `GET` | `/api/agents/config` | List configs |
| `GET` | `/api/agents/detection-rules` | List detection rules |
| `POST` | `/api/agents/enroll` | Create enroll |
| `POST` | `/api/agents/enroll-cert` | Create enroll cert |
| `POST` | `/api/agents/fleet-installer` | Create fleet installer |
| `POST` | `/api/agents/heartbeat` | Create heartbeat |
| `GET` | `/api/agents/installer-capabilities` | List installer capabilities |
| `POST` | `/api/agents/inventory` | Create inventory |
| `GET` | `/api/agents/log-pipeline` | List log pipelines |
| `POST` | `/api/agents/logs` | Create log |
| `GET` | `/api/agents/manifest-key` | List manifest keys |
| `POST` | `/api/agents/queries/:queryId/result` | Result result |
| `GET` | `/api/agents/queries/batches` | Get batche batche |
| `GET` | `/api/agents/queries/batches/:id` | Get batche by id |
| `POST` | `/api/agents/queries/broadcast` | Broadcast broadcast |
| `GET` | `/api/agents/queries/pending` | Get pending pending |
| `GET` | `/api/agents/recent-logs` | List recent logs |
| `POST` | `/api/agents/register` | Create register |
| `GET` | `/api/agents/rollouts` | List rollouts |
| `POST` | `/api/agents/rollouts` | Create rollout |
| `GET` | `/api/agents/rollouts/:id` | Get rollout by id |
| `POST` | `/api/agents/rollouts/:id/halt` | Halt halt |
| `GET` | `/api/agents/signing-key` | Get the server's agent signing public key ({publicKey, keyId, algorithm: "ed25519"}); agent-authenticated |
| `GET` | `/api/agents/summary` | List summarys |
| `GET` | `/api/agents/threat-rules` | List threat rules |
| `GET` | `/api/agents/version` | List versions |
| `GET` | `/api/agents/vulnerability-status` | List vulnerability status |

## ai

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ai/access-matrix` | List access matrixs |
| `GET` | `/api/ai/discover-local` | List discover locals |
| `POST` | `/api/ai/drafts/agent_detection_rule` | Draft a agent detection rule from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer) |
| `POST` | `/api/ai/drafts/detection_rule` | Draft a detection rule from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer) |
| `POST` | `/api/ai/drafts/pipeline_rule` | Draft a log pipeline rule (a drop or sample rule with nothing to match comes back as an issue) from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer) |
| `POST` | `/api/ai/drafts/saved_search` | Draft a saved search, written by the plain-English search translator from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (analyst) |
| `POST` | `/api/ai/drafts/scheduled_report` | Draft a scheduled report (recipients are only addresses in the description) from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (analyst) |
| `POST` | `/api/ai/drafts/sigma_rule` | Draft a Sigma rule as YAML, checked by the importer's parser from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer) |
| `POST` | `/api/ai/drafts/suppression_rule` | Draft a suppression rule (always warns that it hides alerts) from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer) |
| `POST` | `/api/ai/drafts/threat_rule` | Draft a file-scan (YARA-subset) rule from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer) |
| `GET` | `/api/ai/harness/config` | Get config config |
| `POST` | `/api/ai/harness/feedback` | Feedback feedback |
| `GET` | `/api/ai/harness/feedback/by-subject` | This tenant's analyst ratings of the given agent runs or AI playbook steps (`type` of agent_run | ai_triage | ai_investigate, `id` comma-separated: a runId, or <executionId>:<stepIndex>), newest first |
| `GET` | `/api/ai/harness/feedback/stats` | Get stat stat |
| `GET` | `/api/ai/harness/hardware` | Get hardware hardware |
| `GET` | `/api/ai/harness/inferences` | Get inference inference |
| `GET` | `/api/ai/harness/metrics` | AI harness 24h metrics (inferences, escalations, self-heal recoveries) |
| `GET` | `/api/ai/harness/recommendations` | Get recommendation recommendation |
| `PATCH` | `/api/ai/harness/recommendations/:id` | Update recommendation |
| `POST` | `/api/ai/harness/recommendations/:id/apply` | Apply apply |
| `POST` | `/api/ai/harness/route` | Route route |
| `GET` | `/api/ai/model-recommendations` | List model recommendations |
| `POST` | `/api/ai/models/install` | Pull a catalogued model (`tag`) into the local Ollama; answers 202 with the job to poll on GET /api/ai/models/install/:id (superadmin) |
| `GET` | `/api/ai/models/install/:id` | Progress of one model install. `done` means downloaded and registered for the tenant; `downloaded` means on the AI service but not registered (`registrationError` says why) |
| `POST` | `/api/ai/models/install/:id/register` | Register again a model whose install ended `downloaded`, without downloading it again (superadmin) |
| `GET` | `/api/ai/network-hierarchy` | List network hierarchys |
| `GET` | `/api/ai/offense-notes` | List offense notes |
| `POST` | `/api/ai/ollama-discover` | Create ollama discover |
| `POST` | `/api/ai/probe-endpoint` | Create probe endpoint |
| `GET` | `/api/ai/stats` | List stats |

## ai-agent

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ai-agent/decisions` | List decisions |
| `GET` | `/api/ai-agent/instances` | List instances |
| `GET` | `/api/ai-agent/policy` | List policys |
| `PUT` | `/api/ai-agent/policy` | Update policy |
| `GET` | `/api/ai-agent/revocations` | List revocations |
| `POST` | `/api/ai-agent/revocations` | Create revocation |
| `DELETE` | `/api/ai-agent/revocations/:id` | Delete revocation by id |
| `POST` | `/api/ai-agent/runs` | Create run |

## ai-analyses

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ai-analyses` | List ai analyses |
| `POST` | `/api/ai-analyses` | Create ai analyse |

## ai-analyst

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ai-analyst/actions` | List actions |
| `POST` | `/api/ai-analyst/investigate` | Create investigate |

## ai-cache-stats

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ai-cache-stats` | List ai cache stats |

## ai-model-status

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ai-model-status` | List ai model status |

## ai-models

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ai-models` | List ai models |
| `POST` | `/api/ai-models` | Create ai model |
| `DELETE` | `/api/ai-models/:id` | Delete ai model by id |
| `GET` | `/api/ai-models/:id` | Get ai model by id |
| `PATCH` | `/api/ai-models/:id` | Update ai model |
| `POST` | `/api/ai-models/:id/test` | Test test |

## ais

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/ais/attest` | Create attest |
| `GET` | `/api/ais/identities` | List identities |
| `POST` | `/api/ais/override` | Create override |
| `GET` | `/api/ais/principal-revocations` | List principal revocations |
| `GET` | `/api/ais/pubkey` | List pubkeys |
| `POST` | `/api/ais/register` | Create register |
| `POST` | `/api/ais/restore-principal` | Create restore principal |
| `POST` | `/api/ais/revoke` | Create revoke |
| `POST` | `/api/ais/revoke-principal` | Create revoke principal |
| `POST` | `/api/ais/revoke-type` | Create revoke type |
| `GET` | `/api/ais/status/:instanceId` | Get statu by instanceId |
| `POST` | `/api/ais/verify` | Create verify |
| `POST` | `/api/ais/verify-peer` | Create verify peer |

## alerts

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/alerts/:id/enrich` | Enrich enrich |
| `POST` | `/api/alerts/:id/feedback` | Feedback feedback |
| `POST` | `/api/alerts/:id/investigate` | Investigate investigate |
| `POST` | `/api/alerts/bulk/acknowledge` | Acknowledge acknowledge |
| `POST` | `/api/alerts/bulk/close` | Close close |
| `POST` | `/api/alerts/bulk/escalate` | Escalate escalate |

## api-keys

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/api-keys` | List api keys |
| `POST` | `/api/api-keys` | Create api key |
| `DELETE` | `/api/api-keys/:id` | Delete api key by id |
| `GET` | `/api/api-keys/:id` | Get api key by id |
| `PATCH` | `/api/api-keys/:id` | Update api key |
| `POST` | `/api/api-keys/:id/rotate` | Rotate rotate |
| `GET` | `/api/api-keys/scopes` | List scopes |

## artifacts

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/artifacts/cross-case/:value` | Get cross case by value |

## assets

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/assets/:id/risk-score` | Get risk score risk score |
| `POST` | `/api/assets/:id/vuln-scan` | Vuln scan vuln scan |
| `POST` | `/api/assets/bulk-import` | Create bulk import |
| `GET` | `/api/assets/risk-summary` | List risk summarys |

## assurance

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/assurance/alert-seals` | The tenant's chain of alert seals verified end to end: seals checked, where it breaks, alerts not yet signed and alerts with no creation record; admin |
| `GET` | `/api/assurance/alert-seals/:alertId` | Whether the record of what an alert said at creation is intact and signed (sealed, pending, not_sealed, tampered), and which evidence fields have changed since |
| `GET` | `/api/assurance/ledger` | The ingest ledger: per source over ?hours= (1–744), lines received, filtered and why, stored, waiting on disk and lost, with a verdict per source; `refused` lists by sender what syslog turned away before the gate, with the reason; node-wide counters for the rest |
| `GET` | `/api/assurance/source-clocks` | Sources whose event times disagree with arrival: ahead, a timezone, steadily behind, or merely late — with the correction that would line each up; ?wrong=1 for faults only |
| `POST` | `/api/assurance/source-clocks/correction` | Apply the correction a source's current reading gives to its event times from now on ({ source, apply: true }), or stop ({ apply: false }); the amount is the measured one, the time the source gave is kept with each event; admin |

## attack-chains

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/attack-chains` | List attack chains |
| `GET` | `/api/attack-chains/:id` | Get attack chain by id |
| `PATCH` | `/api/attack-chains/:id/status` | Update statu |
| `GET` | `/api/attack-chains/active` | List actives |
| `POST` | `/api/attack-chains/analyze` | Create analyze |

## attack-paths

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/attack-paths` | List attack paths |
| `POST` | `/api/attack-paths` | Create attack path |
| `DELETE` | `/api/attack-paths/:id` | Delete attack path by id |
| `GET` | `/api/attack-paths/:id` | Get attack path by id |
| `PATCH` | `/api/attack-paths/:id` | Update attack path |
| `GET` | `/api/attack-paths/stats` | List stats |

## audit-events

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/audit-events` | List audit events |

## auth

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/auth/accept-eula` | Record EULA acceptance for the current user |
| `POST` | `/api/auth/change-password` | Create change password |
| `POST` | `/api/auth/eula/accept` | Accept accept |
| `POST` | `/api/auth/login` | Log in with email + password; returns a session cookie |
| `POST` | `/api/auth/logout` | Create logout |
| `GET` | `/api/auth/me` | List mes |
| `POST` | `/api/auth/mfa-backup-codes` | Create mfa backup code |
| `GET` | `/api/auth/mfa-config` | List mfa configs |
| `POST` | `/api/auth/mfa-disable` | Create mfa disable |
| `POST` | `/api/auth/mfa-enable` | Create mfa enable |
| `POST` | `/api/auth/mfa-enterprise-setup` | Create mfa enterprise setup |
| `POST` | `/api/auth/mfa-generate` | Create mfa generate |
| `POST` | `/api/auth/mfa-login-verify` | Create mfa login verify |
| `GET` | `/api/auth/mfa-status` | List mfa status |
| `POST` | `/api/auth/mfa-step-up` | Prove the second factor for the current session (tenant MFA step-up) |
| `GET` | `/api/auth/mfa/status` | Get statu statu |
| `GET` | `/api/auth/passkeys` | List passkeys |
| `DELETE` | `/api/auth/passkeys/:id` | Delete passkey by id |
| `POST` | `/api/auth/passkeys/login/options` | Option option |
| `POST` | `/api/auth/passkeys/login/verify` | Verify verify |
| `POST` | `/api/auth/passkeys/register/options` | Option option |
| `POST` | `/api/auth/passkeys/register/verify` | Verify verify |
| `GET` | `/api/auth/passkeys/support` | Get support support |
| `POST` | `/api/auth/register` | Create the first admin account (bootstrap) |
| `GET` | `/api/auth/saml` | List samls |
| `POST` | `/api/auth/saml/callback` | Callback callback |
| `GET` | `/api/auth/saml/config` | Get config config |
| `POST` | `/api/auth/saml/config` | Config config |
| `GET` | `/api/auth/saml/metadata` | Get metadata metadata |
| `GET` | `/api/auth/saml/status` | Get statu statu |
| `GET` | `/api/auth/setup-status` | List setup status |
| `GET` | `/api/auth/sso/:configId/callback` | Get callback callback |
| `POST` | `/api/auth/sso/:configId/callback` | Callback callback |
| `GET` | `/api/auth/sso/:configId/metadata` | Get metadata metadata |
| `POST` | `/api/auth/sso/discover` | Discover discover |
| `GET` | `/api/auth/sso/providers` | Get provider provider |
| `GET` | `/api/auth/sso/start` | Get start start |
| `GET` | `/api/auth/user` | Get the current authenticated user |

## azure-collectors

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/azure-collectors` | List azure collectors |
| `POST` | `/api/azure-collectors` | Create azure collector |
| `DELETE` | `/api/azure-collectors/:id` | Delete azure collector by id |
| `GET` | `/api/azure-collectors/:id` | Get azure collector by id |
| `PATCH` | `/api/azure-collectors/:id` | Update azure collector |
| `POST` | `/api/azure-collectors/:id/test` | Test test |

## backup

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/backup/status` | List status |

## backups

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/backups` | List backups |
| `POST` | `/api/backups` | Create backup |
| `GET` | `/api/backups/:id/download` | Get download download |
| `DELETE` | `/api/backups/secure/:id` | Delete secure by id |
| `POST` | `/api/backups/secure/:id/restore` | Restore restore |
| `POST` | `/api/backups/secure/create` | Create create |
| `GET` | `/api/backups/secure/history` | Get history history |
| `POST` | `/api/backups/secure/verify` | Verify verify |

## billing

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/billing/info` | List infos |
| `GET` | `/api/billing/invoices` | List invoices |
| `GET` | `/api/billing/tenant-count` | List tenant counts |
| `GET` | `/api/billing/tenant-usage` | List tenant usages |
| `GET` | `/api/billing/usage` | List usages |

## bindplane

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/bindplane/logs/:agentId` | Create log |

## blade

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/blade/detectors` | List detectors |

## branding

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/branding` | List brandings |
| `POST` | `/api/branding` | Create branding |

## breach-assessments

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/breach-assessments` | List breach assessments |
| `POST` | `/api/breach-assessments` | Create breach assessment |
| `GET` | `/api/breach-assessments/:id` | Get breach assessment by id |
| `PATCH` | `/api/breach-assessments/:id` | Update breach assessment |
| `POST` | `/api/breach-assessments/:id/recalculate` | Recalculate recalculate |
| `POST` | `/api/breach-assessments/auto-detect/:offenseId` | Create auto detect |

## breach-likelihood

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/breach-likelihood` | List breach likelihoods |
| `POST` | `/api/breach-likelihood/compute` | Create compute |
| `GET` | `/api/breach-likelihood/history` | List historys |

## calculated-roi-metrics

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/calculated-roi-metrics` | List calculated roi metrics |

## cases

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/cases` | List cases |
| `POST` | `/api/cases` | Create case |
| `DELETE` | `/api/cases/:id` | Delete case by id |
| `GET` | `/api/cases/:id` | One case with its timeline (`activities`, the newest 200 of every kind), its Comments thread (`comments`, oldest first), evidence and linked tickets |
| `PATCH` | `/api/cases/:id` | Update case |
| `GET` | `/api/cases/:id/activities` | The case's whole timeline, newest first (max 500), comments included |
| `POST` | `/api/cases/:id/activities` | Add a comment to the case ({ content }); activityType defaults to "comment", and "note" — the old name for the same thing — is stored as "comment" |
| `POST` | `/api/cases/:id/ai-summary` | Ai summary ai summary |
| `POST` | `/api/cases/:id/assign` | Assign assign |
| `GET` | `/api/cases/:id/attachments` | Get attachment attachment |
| `POST` | `/api/cases/:id/attachments` | Attachment attachment |
| `GET` | `/api/cases/:id/attachments/:attachmentId/download` | Get download download |
| `GET` | `/api/cases/:id/evidence` | Get evidence evidence |
| `POST` | `/api/cases/:id/evidence` | Evidence evidence |
| `DELETE` | `/api/cases/:id/evidence/:evidenceId` | Delete evidence by evidenceId |
| `GET` | `/api/cases/:id/info-requests` | Get info request info request |
| `POST` | `/api/cases/:id/info-requests` | Info request info request |
| `POST` | `/api/cases/:id/info-requests/:requestId/answer` | Answer answer |
| `POST` | `/api/cases/:id/link-offense` | Link offense link offense |
| `POST` | `/api/cases/:id/restore` | Restore restore |
| `GET` | `/api/cases/:id/soar` | Get soar soar |
| `POST` | `/api/cases/:id/ticket` | Ticket ticket |
| `POST` | `/api/cases/:id/tuning-proposals` | Propose suppression rules built from this case's own event, each measured against real history first (read-only; creating stays on POST /api/siem/suppression-rules) |
| `GET` | `/api/cases/deleted` | List deleteds |
| `GET` | `/api/cases/stats/summary` | Get summary summary |
| `POST` | `/api/cases/take-next` | Claim the highest-scoring unassigned open case (FOR UPDATE SKIP LOCKED) and return it already assigned |

## causality

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/causality/analyze` | Create analyze |
| `POST` | `/api/causality/offense/:offenseId` | Create offense |

## certificates

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/certificates` | List certificates |
| `DELETE` | `/api/certificates/code-signing` | Delete code signing |
| `POST` | `/api/certificates/code-signing/issue` | Issue issue |
| `POST` | `/api/certificates/code-signing/upload` | Upload upload |
| `DELETE` | `/api/certificates/https/acme` | Delete acme |
| `POST` | `/api/certificates/https/acme` | Acme acme |
| `DELETE` | `/api/certificates/https/csr` | Delete csr |
| `POST` | `/api/certificates/https/csr` | Csr csr |
| `POST` | `/api/certificates/https/install` | Install install |
| `POST` | `/api/certificates/https/issue` | Issue issue |
| `POST` | `/api/certificates/internal-ca` | Create internal ca |
| `GET` | `/api/certificates/internal-ca.crt` | List internal ca.crts |

## chart

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/chart/cost-reduction` | List cost reductions |

## clickhouse

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/clickhouse/move-cold` | Create move cold |
| `GET` | `/api/clickhouse/status` | List status |
| `GET` | `/api/clickhouse/storage-tiers` | List storage tiers |

## cloudtrail-collectors

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/cloudtrail-collectors` | List cloudtrail collectors |
| `POST` | `/api/cloudtrail-collectors` | Create cloudtrail collector |
| `DELETE` | `/api/cloudtrail-collectors/:id` | Delete cloudtrail collector by id |
| `GET` | `/api/cloudtrail-collectors/:id` | Get cloudtrail collector by id |
| `PUT` | `/api/cloudtrail-collectors/:id` | Update cloudtrail collector |
| `POST` | `/api/cloudtrail-collectors/:id/poll` | Poll poll |
| `POST` | `/api/cloudtrail-collectors/:id/test` | Test test |
| `POST` | `/api/cloudtrail-collectors/test` | Create test |

## cluster

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/cluster/ai-pool` | List ai pools |
| `GET` | `/api/cluster/alerts` | List alerts |
| `POST` | `/api/cluster/enrollment-tokens` | Create enrollment token |
| `POST` | `/api/cluster/logs/forward` | Forward forward |
| `GET` | `/api/cluster/node-stats` | List node stats |
| `GET` | `/api/cluster/nodes` | List nodes |
| `DELETE` | `/api/cluster/nodes/:id` | Delete node by id |
| `POST` | `/api/cluster/nodes/heartbeat` | Heartbeat heartbeat |
| `POST` | `/api/cluster/nodes/register` | Register register |
| `GET` | `/api/cluster/status` | List status |

## community

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/community/config` | List configs |
| `GET` | `/api/community/contributions` | List contributions |
| `GET` | `/api/community/enrichment/:iocValue` | Get enrichment by iocValue |
| `GET` | `/api/community/feed` | List feeds |
| `POST` | `/api/community/opt-in` | Create opt in |
| `POST` | `/api/community/opt-out` | Create opt out |
| `POST` | `/api/community/share` | Create share |
| `GET` | `/api/community/stats` | List stats |
| `POST` | `/api/community/sync` | Create sync |
| `GET` | `/api/community/trending` | List trendings |

## compliance

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/compliance/assessments` | List assessments |
| `GET` | `/api/compliance/frameworks` | List frameworks |
| `POST` | `/api/compliance/frameworks` | Create framework |
| `GET` | `/api/compliance/frameworks/:id` | Get framework by id |
| `GET` | `/api/compliance/reports` | List reports |
| `POST` | `/api/compliance/reports/generate` | Generate generate |

## config-backup

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/config-backup/git` | Delete git |
| `GET` | `/api/config-backup/git` | List gits |
| `PUT` | `/api/config-backup/git` | Update git |
| `GET` | `/api/config-backup/git/preview` | Get preview preview |
| `POST` | `/api/config-backup/git/run` | Run run |
| `GET` | `/api/config-backup/git/runs` | Get run run |
| `POST` | `/api/config-backup/git/test` | Test test |

## containment

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/containment/impact` | What the last ?days= (1–90) of logs show depending on an account (?kind=user&target=) or a host (?kind=host&host=&ip=) before it is contained; read-only |

## content-packs

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/content-packs/export` | Create export |
| `POST` | `/api/content-packs/import` | Create import |
| `POST` | `/api/content-packs/preview` | Create preview |
| `GET` | `/api/content-packs/signing-key` | List signing keys |
| `GET` | `/api/content-packs/targets` | List targets |
| `GET` | `/api/content-packs/trusted-signers` | List trusted signers |
| `POST` | `/api/content-packs/trusted-signers` | Create trusted signer |
| `DELETE` | `/api/content-packs/trusted-signers/:keyId` | Delete trusted signer by keyId |

## correlation-rules

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/correlation-rules/:id/backtest` | Backtest backtest |
| `GET` | `/api/correlation-rules/:id/retro` | What the rule would have done over the past two weeks, replayed automatically when it was created, enabled or changed: firings, first and last, for whom; status waiting or none when there is no result |
| `GET` | `/api/correlation-rules/:id/stats` | Get stat stat |
| `GET` | `/api/correlation-rules/:id/why-not` | Why this rule did or did not fire on the stored event ?eventId=: the first gate that refused it (enabled, existed, each condition with the event's value, group, threshold and by how many it missed, cooldown) or the alert it raised |

## cost-metrics

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/cost-metrics` | List cost metrics |
| `POST` | `/api/cost-metrics` | Create cost metric |

## credential-breaches

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/credential-breaches` | List credential breaches |
| `POST` | `/api/credential-breaches` | Create credential breache |
| `GET` | `/api/credential-breaches/:id` | Get credential breache by id |
| `PATCH` | `/api/credential-breaches/:id` | Update credential breache |

## credential-monitoring

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/credential-monitoring/domains` | List domains |
| `POST` | `/api/credential-monitoring/domains` | Create domain |
| `DELETE` | `/api/credential-monitoring/domains/:id` | Delete domain by id |
| `GET` | `/api/credential-monitoring/domains/:id` | Get domain by id |
| `PATCH` | `/api/credential-monitoring/domains/:id` | Update domain |
| `POST` | `/api/credential-monitoring/domains/:id/scan` | Scan scan |

## custom-dashboards

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/custom-dashboards` | List custom dashboards |
| `POST` | `/api/custom-dashboards` | Create custom dashboard |
| `POST` | `/api/custom-dashboards/:dashboardId/share` | Share share |
| `GET` | `/api/custom-dashboards/:dashboardId/shares` | Get share share |
| `GET` | `/api/custom-dashboards/:dashboardId/widgets` | Get widget widget |
| `POST` | `/api/custom-dashboards/:dashboardId/widgets` | Widget widget |
| `DELETE` | `/api/custom-dashboards/:id` | Delete custom dashboard by id |
| `GET` | `/api/custom-dashboards/:id` | Get custom dashboard by id |
| `PATCH` | `/api/custom-dashboards/:id` | Update custom dashboard |
| `PUT` | `/api/custom-dashboards/:id` | Update custom dashboard |
| `POST` | `/api/custom-dashboards/:id/ai-regenerate` | Ai regenerate ai regenerate |
| `POST` | `/api/custom-dashboards/ai-generate` | Create ai generate |
| `POST` | `/api/custom-dashboards/ai-preview` | Create ai preview |

## custom-parsers

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/custom-parsers` | List custom parsers |
| `POST` | `/api/custom-parsers` | Create custom parser |
| `DELETE` | `/api/custom-parsers/:id` | Delete custom parser by id |
| `GET` | `/api/custom-parsers/:id` | Get custom parser by id |
| `PATCH` | `/api/custom-parsers/:id` | Update custom parser |
| `DELETE` | `/api/custom-parsers/:id/opt-out` | Undo a child tenant's opt-out of an inherited custom parser (content_developer+); answers changed:false when there was none. Audited |
| `POST` | `/api/custom-parsers/:id/opt-out` | A child tenant switches an inherited custom parser off for ITSELF (content_developer+): 403 child_may_not_disable until the owner allows it, 404 while the links keep it hidden, 400 on the tenant's own parser. The parser set is rebuilt at once on this worker, within a minute elsewhere. Audited |
| `GET` | `/api/custom-parsers/:id/opt-outs` | For the parser's OWNER: which child tenants opted out of it, by name, when, by whom and why. For a child that may see it: its own opt-out only |
| `POST` | `/api/custom-parsers/ai-generate` | Create ai generate |
| `GET` | `/api/custom-parsers/stats` | List stats |
| `POST` | `/api/custom-parsers/test` | Create test |

## dark-web

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dark-web/summary` | List summarys |

## dark-web-mentions

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dark-web-mentions` | List dark web mentions |
| `POST` | `/api/dark-web-mentions` | Create dark web mention |
| `GET` | `/api/dark-web-mentions/:id` | Get dark web mention by id |
| `PATCH` | `/api/dark-web-mentions/:id` | Update dark web mention |

## dashboard

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dashboard/live-stats` | List live stats |
| `GET` | `/api/dashboard/metrics` | List metrics |
| `GET` | `/api/dashboard/stats` | List stats |

## dashboard-data

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dashboard-data/ai-insights` | List ai insights |
| `GET` | `/api/dashboard-data/security-logs` | List security logs |
| `GET` | `/api/dashboard-data/system-metrics` | List system metrics |

## dashboard-stats

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dashboard-stats` | List dashboard stats |

## dashboard-widgets

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/dashboard-widgets/:id` | Delete dashboard widget by id |
| `GET` | `/api/dashboard-widgets/:id` | Get dashboard widget by id |
| `PUT` | `/api/dashboard-widgets/:id` | Update dashboard widget |

## dashboards

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dashboards/distinct` | List distincts |
| `GET` | `/api/dashboards/top` | List tops |

## data-export

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/data-export/hec/config` | Delete config |
| `GET` | `/api/data-export/hec/config` | Get config config |
| `POST` | `/api/data-export/hec/config` | Config config |
| `POST` | `/api/data-export/hec/test` | Test test |
| `GET` | `/api/data-export/otlp` | List otlps |
| `POST` | `/api/data-export/otlp` | Create otlp |
| `DELETE` | `/api/data-export/otlp/:id` | Delete otlp by id |
| `PUT` | `/api/data-export/otlp/:id` | Update otlp |
| `POST` | `/api/data-export/otlp/:id/test` | Test test |
| `GET` | `/api/data-export/webhooks` | List webhooks |
| `POST` | `/api/data-export/webhooks` | Create webhook |
| `DELETE` | `/api/data-export/webhooks/:id` | Delete webhook by id |
| `GET` | `/api/data-export/webhooks/:id` | Get webhook by id |
| `PUT` | `/api/data-export/webhooks/:id` | Update webhook |
| `POST` | `/api/data-export/webhooks/:id/test` | Test test |

## data-fields

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/data-fields` | List data fields |

## deception

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/deception/agent-decoys` | Decoy credentials for the files an agent reads: each one's format, where it was planted, use count and the lines to plant (admin) |
| `POST` | `/api/deception/agent-decoys` | Create a decoy credential — a generated secret in the shape of a .env, MCP config, AWS profile, shell history, .npmrc or .git-credentials entry; its value appearing in any log raises a deception alert (admin) |
| `GET` | `/api/deception/attacker-intel` | List attacker intels |
| `GET` | `/api/deception/attacker-intel/summary` | Get summary summary |
| `GET` | `/api/deception/events` | List events |
| `GET` | `/api/deception/honey-tokens` | List honey tokens |
| `POST` | `/api/deception/honey-tokens` | Create honey token |
| `GET` | `/api/deception/honeypots` | List honeypots |
| `POST` | `/api/deception/honeypots` | Create honeypot |
| `DELETE` | `/api/deception/honeypots/:id` | Delete honeypot by id |
| `GET` | `/api/deception/honeypots/:id` | Get honeypot by id |
| `PATCH` | `/api/deception/honeypots/:id` | Update honeypot |
| `GET` | `/api/deception/stats` | List stats |
| `POST` | `/api/deception/test/:id` | Create test |
| `GET` | `/api/deception/tripwires` | Agent tripwires: each one's address, where it was planted, hit count, last hit and the snippets to plant (admin) |
| `POST` | `/api/deception/tripwires` | Create an agent tripwire — an unguessable address plus the text that tells an automated reader to fetch it; a request for it raises a deception alert (admin) |

## demo

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/demo/purge` | Create purge |
| `POST` | `/api/demo/seed` | Create seed |
| `GET` | `/api/demo/status` | List status |

## deployment-shape

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/deployment-shape` | List deployment shapes |
| `PUT` | `/api/deployment-shape` | Update deployment shape |

## detection-content

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/detection-content/catalog` | List catalogs |
| `PUT` | `/api/detection-content/catalog/:catalogId` | Update catalog |
| `GET` | `/api/detection-content/sources` | List sources |
| `POST` | `/api/detection-content/sources` | Create source |
| `DELETE` | `/api/detection-content/sources/:id` | Delete source by id |
| `PATCH` | `/api/detection-content/sources/:id` | Update source |
| `POST` | `/api/detection-content/sources/:id/poll` | Poll poll |

## detection-rules

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/detection-rules` | List detection rules |
| `POST` | `/api/detection-rules` | Create detection rule |
| `DELETE` | `/api/detection-rules/:id` | Delete detection rule by id |
| `GET` | `/api/detection-rules/:id` | Get detection rule by id |
| `PATCH` | `/api/detection-rules/:id` | Update detection rule |
| `POST` | `/api/detection-rules/:id/backtest` | Backtest backtest |
| `POST` | `/api/detection-rules/seed-cloud` | Create seed cloud |

## detection-validation

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/detection-validation/history` | List historys |
| `POST` | `/api/detection-validation/run` | Create run |

## edr-collectors

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/edr-collectors` | List edr collectors |
| `POST` | `/api/edr-collectors` | Create edr collector |
| `DELETE` | `/api/edr-collectors/:id` | Delete edr collector by id |
| `GET` | `/api/edr-collectors/:id` | Get edr collector by id |
| `PUT` | `/api/edr-collectors/:id` | Update edr collector |
| `POST` | `/api/edr-collectors/:id/poll` | Poll poll |
| `GET` | `/api/edr-collectors/:id/stats` | Get stat stat |
| `POST` | `/api/edr-collectors/:id/test` | Test test |
| `POST` | `/api/edr-collectors/test` | Create test |

## enrich

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/enrich/:type/:value` | Get :type by value |
| `GET` | `/api/enrich/ip/:ip` | Get ip by ip |

## enterprise

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/enterprise/ai-resource` | List ai resources |
| `GET` | `/api/enterprise/ai-resource/alerts` | Get alert alert |
| `POST` | `/api/enterprise/ai-resource/mode` | Mode mode |
| `GET` | `/api/enterprise/ai/budget` | Get budget budget |
| `POST` | `/api/enterprise/ai/budget` | Budget budget |
| `GET` | `/api/enterprise/ai/budgets` | Get budget budget |
| `GET` | `/api/enterprise/ai/health` | Get health health |
| `GET` | `/api/enterprise/ai/stats` | Get stat stat |
| `POST` | `/api/enterprise/cache/clear` | Clear clear |
| `GET` | `/api/enterprise/cache/stats` | Get stat stat |
| `GET` | `/api/enterprise/database/status` | Get statu statu |
| `GET` | `/api/enterprise/observability` | List observabilitys |
| `GET` | `/api/enterprise/queue/dead-letter` | Get dead letter dead letter |
| `POST` | `/api/enterprise/queue/dead-letter/retry` | Retry retry |
| `POST` | `/api/enterprise/queue/enqueue` | Enqueue enqueue |
| `GET` | `/api/enterprise/queue/stats` | Get stat stat |

## entities

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/entities/:type/:value/dossier` | Get dossier dossier |

## entity-profiles

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/entity-profiles` | List entity profiles |
| `DELETE` | `/api/entity-profiles/:id` | Delete entity profile by id |
| `GET` | `/api/entity-profiles/:id` | Get entity profile by id |
| `PATCH` | `/api/entity-profiles/:id` | Update entity profile |
| `GET` | `/api/entity-profiles/:id/sightings` | Get sighting sighting |

## entity-profiling

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/entity-profiling/aggregate` | List aggregates |
| `POST` | `/api/entity-profiling/aggregate` | Create aggregate |
| `GET` | `/api/entity-profiling/stats` | List stats |

## entity-profiling-configs

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/entity-profiling-configs` | List entity profiling configs |
| `POST` | `/api/entity-profiling-configs` | Create entity profiling config |
| `DELETE` | `/api/entity-profiling-configs/:id` | Delete entity profiling config by id |
| `PATCH` | `/api/entity-profiling-configs/:id` | Update entity profiling config |

## estate

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/estate/ai-agents` | AI agents, model servers and tool servers seen in the last ?hours= (1–168) of logs: host, user, evidence, model APIs reached, tool servers, first and last seen |

## executive

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/executive/report` | List reports |
| `GET` | `/api/executive/risk-summary` | List risk summarys |

## exnorm

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/exnorm` | List exnorms |
| `GET` | `/api/exnorm/resolve` | List resolves |

## exports

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/exports/:tableName` | Get export by tableName |

## exql

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/exql/execute` | Execute an ExQL query |
| `DELETE` | `/api/exql/learned` | Delete learned |
| `GET` | `/api/exql/learned` | List learneds |
| `DELETE` | `/api/exql/learned/:id` | Delete learned by id |
| `GET` | `/api/exql/syntax` | Full ExQL syntax reference and examples |

## federated

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/federated/instances` | List instances |
| `POST` | `/api/federated/instances` | Create instance |
| `DELETE` | `/api/federated/instances/:id` | Delete instance by id |
| `PATCH` | `/api/federated/instances/:id` | Update instance |
| `POST` | `/api/federated/instances/:id/ping` | Ping ping |
| `POST` | `/api/federated/search` | Create search |
| `GET` | `/api/federated/search/history` | Get history history |

## file-watch-sources

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/file-watch-sources` | List file watch sources |
| `POST` | `/api/file-watch-sources` | Create file watch source |
| `DELETE` | `/api/file-watch-sources/:id` | Delete file watch source by id |
| `GET` | `/api/file-watch-sources/:id` | Get file watch source by id |
| `PATCH` | `/api/file-watch-sources/:id` | Update file watch source |
| `POST` | `/api/file-watch-sources/validate` | Create validate |

## file-watch-stats

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/file-watch-stats` | List file watch stats |

## files

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/files` | List files |
| `POST` | `/api/files/upload` | Create upload |

## firewall-connectors

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/firewall-connectors` | List firewall connectors |
| `POST` | `/api/firewall-connectors` | Create firewall connector |
| `DELETE` | `/api/firewall-connectors/:id` | Delete firewall connector by id |
| `GET` | `/api/firewall-connectors/:id` | Get firewall connector by id |
| `PATCH` | `/api/firewall-connectors/:id` | Update firewall connector |
| `POST` | `/api/firewall-connectors/block` | Create block |
| `POST` | `/api/firewall-connectors/test` | Create test |

## fleet

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/fleet/alerts` | List alerts |
| `GET` | `/api/fleet/eps-trend` | List eps trends |
| `GET` | `/api/fleet/health` | List healths |
| `GET` | `/api/fleet/health-policy` | List health policys |
| `PUT` | `/api/fleet/health-policy` | Update health policy |
| `GET` | `/api/fleet/nodes/:nodeId/history` | Get history history |
| `POST` | `/api/fleet/nodes/:nodeId/ping` | Ping ping |
| `GET` | `/api/fleet/overview` | List overviews |
| `GET` | `/api/fleet/storage` | List storages |

## fluentbit

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/fluentbit/logs/:agentId` | Create log |

## gate-rules

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/gate-rules` | List gate rules |
| `POST` | `/api/gate-rules` | Create gate rule |
| `DELETE` | `/api/gate-rules/:id` | Delete gate rule by id |
| `GET` | `/api/gate-rules/:id` | Get gate rule by id |
| `PUT` | `/api/gate-rules/:id` | Update gate rule |

## gate-verdicts

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/gate-verdicts` | What the log gate did, by source: stored, kept because a detection rule matches, dropped by reason, with the last dropped lines of each (admin; the caller's own tenant only) |

## geoip

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/geoip/maxmind` | List maxminds |
| `PUT` | `/api/geoip/maxmind` | Save the deployment's MaxMind account, licence key, edition and enabled flag (superadmin) |
| `GET` | `/api/geoip/maxmind/lookup/:ip` | Get lookup by ip |
| `POST` | `/api/geoip/maxmind/sync` | Download or replace the deployment's GeoIP database — from MaxMind, or `fromFile` for an offline load (superadmin) |
| `POST` | `/api/geoip/maxmind/test` | Test the saved MaxMind licence (superadmin) |

## health

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/health` | Liveness/readiness probe (no auth) |
| `GET` | `/api/health/detailed` | List detaileds |

## hec

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/hec/services/collector` | Collector collector |
| `POST` | `/api/hec/services/collector/event` | Event event |
| `GET` | `/api/hec/services/collector/health` | Get health health |
| `POST` | `/api/hec/services/collector/health` | Health health |
| `GET` | `/api/hec/services/collector/health/1.0` | Get 1.0 1.0 |
| `POST` | `/api/hec/services/collector/raw` | Raw raw |

## hunts

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/hunts` | List hunts |
| `POST` | `/api/hunts` | Create hunt |
| `DELETE` | `/api/hunts/:id` | Delete hunt by id |
| `GET` | `/api/hunts/:id` | Get hunt by id |
| `PUT` | `/api/hunts/:id` | Update hunt |
| `GET` | `/api/hunts/:id/results` | Get result result |
| `POST` | `/api/hunts/:id/run` | Run run |

## insights

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/insights` | List insights |

## integration

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/integration/full-seed` | Create full seed |

## integrations

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/integrations` | List integrations |
| `POST` | `/api/integrations` | Create integration |
| `DELETE` | `/api/integrations/:id` | Delete integration by id |
| `GET` | `/api/integrations/:id` | Get integration by id |
| `PATCH` | `/api/integrations/:id` | Update integration |
| `POST` | `/api/integrations/:id/test` | Test test |
| `POST` | `/api/integrations/:id/toggle` | Toggle toggle |
| `POST` | `/api/integrations/broadcast` | Create broadcast |
| `GET` | `/api/integrations/providers/available` | Get available available |
| `POST` | `/api/integrations/tickets/webhook/:provider` | Create webhook |

## investigate

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/investigate/alert/:alertId` | Create alert |
| `GET` | `/api/investigate/auto-status` | List auto status |
| `POST` | `/api/investigate/offense/:offenseId` | Create offense |
| `GET` | `/api/investigate/report/:id` | Get report by id |
| `GET` | `/api/investigate/running` | List runnings |

## ioc

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ioc/enrich/:indicator` | Get enrich by indicator |
| `POST` | `/api/ioc/enrich/batch` | Batch batch |
| `GET` | `/api/ioc/enrichment-stats` | List enrichment stats |

## ioc-entries

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ioc-entries` | List ioc entries |

## iocs

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/iocs` | List iocs |
| `POST` | `/api/iocs` | Create ioc |
| `DELETE` | `/api/iocs/:id` | Delete ioc by id |
| `GET` | `/api/iocs/:id` | Get ioc by id |
| `PATCH` | `/api/iocs/:id` | Update ioc |
| `POST` | `/api/iocs/:iocId/enrich-misp` | Enrich misp enrich misp |
| `POST` | `/api/iocs/bulk/import` | Import import |
| `GET` | `/api/iocs/count` | List counts |
| `GET` | `/api/iocs/export` | List exports |
| `POST` | `/api/iocs/quick-import` | Create quick import |

## ip-access-rules

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ip-access-rules` | List ip access rules |
| `POST` | `/api/ip-access-rules` | Create ip access rule |
| `DELETE` | `/api/ip-access-rules/:id` | Delete ip access rule by id |
| `GET` | `/api/ip-access-rules/:id` | Get ip access rule by id |
| `PATCH` | `/api/ip-access-rules/:id` | Update ip access rule |

## ldap

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/ldap/config` | Delete config |
| `GET` | `/api/ldap/config` | List configs |
| `PUT` | `/api/ldap/config` | Update config |
| `POST` | `/api/ldap/sync` | Sync users from the LDAP directory; the env bind password is used only when the bind target also comes from the env (superadmin) |
| `POST` | `/api/ldap/test` | Create test |

## license

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/license/activate` | Delete activate |
| `POST` | `/api/license/activate` | Create activate |
| `GET` | `/api/license/status` | List status |

## liveness

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/liveness` | List liveness |

## log-pipeline-rules

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/log-pipeline-rules` | List log pipeline rules |
| `POST` | `/api/log-pipeline-rules` | Create log pipeline rule |
| `DELETE` | `/api/log-pipeline-rules/:id` | Delete log pipeline rule by id |
| `PATCH` | `/api/log-pipeline-rules/:id` | Update log pipeline rule |

## log-search

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/log-search` | Create log search |

## log-simulator

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/log-simulator` | List log simulators |
| `POST` | `/api/log-simulator/start` | Create start |
| `POST` | `/api/log-simulator/stop` | Create stop |

## log-sources

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/log-sources/health` | List healths |
| `GET` | `/api/log-sources/listeners` | List listeners |
| `GET` | `/api/log-sources/status` | Is each source working: every source this node has seen in the last 24 hours with one verdict (working, not recognised, all dropped, quiet), what it received, stored and dropped, the parser reading it, and the screen that fixes it; since=<ms> keeps sources heard from at or after that time (analyst and up) |
| `POST` | `/api/log-sources/try-line` | Parse one pasted log line exactly as ingest would and report the parser, whether the format is recognised, the fields read and whether a detection rule would look at it; stores and counts nothing (analyst and up) |

## logs

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/logs/ai-search` | Create ai search |
| `GET` | `/api/logs/ai-search-available` | List ai search availables |
| `GET` | `/api/logs/analytics` | List analytics |
| `POST` | `/api/logs/archive` | Create archive |
| `POST` | `/api/logs/cleanup` | Delete the server's own log files past retention, optionally one `logType` (superadmin) |
| `GET` | `/api/logs/disk-usage` | Disk usage of the server's log directory (superadmin) |
| `POST` | `/api/logs/emergency-cleanup` | Emergency cleanup of the server's own log files to free disk (superadmin) |
| `GET` | `/api/logs/evidence/:id` | Get evidence by id |
| `GET` | `/api/logs/export` | List exports |
| `POST` | `/api/logs/exql` | Create exql |
| `GET` | `/api/logs/health` | Health check of the server's own log files (superadmin) |
| `POST` | `/api/logs/identify` | Create identify |
| `POST` | `/api/logs/ingest` | Create ingest |
| `POST` | `/api/logs/ingest/batch` | Batch batch |
| `GET` | `/api/logs/live` | List lives |
| `GET` | `/api/logs/live/stats` | Get stat stat |
| `GET` | `/api/logs/management` | List managements |
| `POST` | `/api/logs/normalize-auto` | Create normalize auto |
| `GET` | `/api/logs/ocsf/export` | Get export export |
| `POST` | `/api/logs/ocsf/import` | Import import |
| `POST` | `/api/logs/reparse` | Create reparse |
| `POST` | `/api/logs/search` | Create search |
| `GET` | `/api/logs/statistics` | The server's own log files: sizes and counts per log type (superadmin) |
| `GET` | `/api/logs/suggest` | List suggests |
| `GET` | `/api/logs/sweep-capacity` | How many tenants one Log Search sweep may name on this deployment (20 per data node: this server, online data nodes, ClickHouse — or SWEEP_MAX_TENANTS), how it was computed, and the sweep's concurrency and time budget |
| `POST` | `/api/logs/verify-integrity` | Verify the integrity of the server's own log files, optionally one `logType` (superadmin) |

## maintenance-alerts

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/maintenance-alerts` | List maintenance alerts |
| `POST` | `/api/maintenance-alerts/:id/ack` | Acknowledge a maintenance alert (superadmin) |
| `GET` | `/api/maintenance-alerts/capacity-fleet` | List capacity fleets |
| `GET` | `/api/maintenance-alerts/config` | List configs |
| `PUT` | `/api/maintenance-alerts/config/:key` | Enable or disable one maintenance check ({ enabled }) and answer every check's state (superadmin) |
| `POST` | `/api/maintenance-alerts/run` | Run the maintenance health checks now — useful for testing their notifications (superadmin) |

## mcp

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/mcp` | Always 405: this MCP server keeps no session to end — every POST stands alone |
| `GET` | `/api/mcp` | Always 405: this MCP server offers no server-initiated stream — speak to it over POST |
| `POST` | `/api/mcp` | ExSIEM as a Model Context Protocol server (Streamable HTTP, JSON-RPC 2.0): initialize, ping, tools/list and tools/call for an external AI client holding an API key — the AI investigator's read-only actions as tools, `exsiem_agent_run` (an agent on the model this tenant assigned to agent_run) and `exsiem_rate_run`; side-effecting actions only with EXSIEM_MCP_SIDE_EFFECTS=on and an admin key, each verified and recorded |

## me

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/me/notifications` | The caller's own inbox, newest first — cases and offenses assigned to them, answers to information requests they raised, their cases at SLA risk or breached — with `limit` (1–100, default 20), `unread=true` for unread only, and the unread count |
| `POST` | `/api/me/notifications/:id/read` | Mark one of the caller's notifications read (idempotent) and answer the row with the new unread count; another user's id is a 404 |
| `POST` | `/api/me/notifications/read-all` | Mark every unread notification of the caller's read; answers how many changed |

## meta

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/meta/api-docs` | Version identity of the published API artifacts vs the running build |
| `GET` | `/api/meta/routes` | List every API route the server serves (admin) |

## metrics

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/metrics` | List metrics |
| `GET` | `/api/metrics/eps` | List eps |
| `GET` | `/api/metrics/prometheus` | List prometheus |
| `GET` | `/api/metrics/sources` | List sources |

## misp-configs

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/misp-configs` | List misp configs |
| `POST` | `/api/misp-configs` | Create misp config |
| `DELETE` | `/api/misp-configs/:id` | Delete misp config by id |
| `GET` | `/api/misp-configs/:id` | Get misp config by id |
| `PATCH` | `/api/misp-configs/:id` | Update misp config |
| `POST` | `/api/misp-configs/:id/browse-events` | Browse event browse event |
| `GET` | `/api/misp-configs/:id/events/:eventId` | Get event by eventId |
| `POST` | `/api/misp-configs/:id/import-attributes` | Import attribute import attribute |
| `POST` | `/api/misp-configs/:id/search-attributes` | Search attribute search attribute |
| `POST` | `/api/misp-configs/:id/sync` | Sync sync |
| `POST` | `/api/misp-configs/:id/test` | Test test |

## mitre-coverage

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/mitre-coverage` | List mitre coverages |
| `GET` | `/api/mitre-coverage/export` | List exports |
| `GET` | `/api/mitre-coverage/gaps` | List gaps |
| `GET` | `/api/mitre-coverage/navigator-layer` | List navigator layers |

## mobile

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/mobile/alerts` | List alerts |
| `PATCH` | `/api/mobile/alerts/:id/acknowledge` | Update acknowledge |
| `GET` | `/api/mobile/dashboard` | List dashboards |
| `POST` | `/api/mobile/device-register` | Create device register |
| `GET` | `/api/mobile/install-config` | Public base URL and origin guidance for mobile install |
| `GET` | `/api/mobile/offenses` | List offenses |
| `GET` | `/api/mobile/offenses/:id` | Get offense by id |
| `PATCH` | `/api/mobile/offenses/:id/status` | Update statu |
| `GET` | `/api/mobile/playbooks` | List playbooks |
| `POST` | `/api/mobile/playbooks/:id/execute` | Execute execute |
| `GET` | `/api/mobile/quick-stats` | List quick stats |
| `GET` | `/api/mobile/ueba-anomalies` | List ueba anomalies |

## netflow

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/netflow/collectors` | List collectors |
| `DELETE` | `/api/netflow/flows` | Delete flow |
| `GET` | `/api/netflow/flows` | List flows |
| `GET` | `/api/netflow/stats` | List stats |
| `GET` | `/api/netflow/timeline` | List timelines |
| `GET` | `/api/netflow/top-conversations` | List top conversations |

## network

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/network/assets` | List assets |
| `POST` | `/api/network/assets` | Create asset |
| `GET` | `/api/network/baseline/:ip` | Get baseline by ip |
| `GET` | `/api/network/ip-activity-summary` | List ip activity summarys |
| `GET` | `/api/network/top-ips` | List top ips |

## network-assets

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/network-assets` | List network assets |
| `POST` | `/api/network-assets` | Create network asset |
| `DELETE` | `/api/network-assets/:id` | Delete network asset by id |
| `GET` | `/api/network-assets/:id` | Get network asset by id |
| `PATCH` | `/api/network-assets/:id` | Update network asset |
| `POST` | `/api/network-assets/discover` | Create discover |
| `POST` | `/api/network-assets/import-csv` | Create import csv |

## network-hierarchy

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/network-hierarchy/summary` | List summarys |

## network-segments

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/network-segments` | List network segments |
| `POST` | `/api/network-segments` | Create network segment |
| `DELETE` | `/api/network-segments/:id` | Delete network segment by id |
| `GET` | `/api/network-segments/:id` | Get network segment by id |
| `PATCH` | `/api/network-segments/:id` | Update network segment |
| `POST` | `/api/network-segments/import-csv` | Create import csv |

## note-attachments

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/note-attachments/:id` | Delete note attachment by id |
| `GET` | `/api/note-attachments/:id` | Get note attachment by id |
| `GET` | `/api/note-attachments/:id/download` | Get download download |

## notebooks

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/notebooks` | List notebooks |
| `POST` | `/api/notebooks` | Create notebook |
| `DELETE` | `/api/notebooks/:id` | Delete notebook by id |
| `GET` | `/api/notebooks/:id` | Get notebook by id |
| `PUT` | `/api/notebooks/:id` | Update notebook |
| `POST` | `/api/notebooks/:id/cells` | Cell cell |
| `POST` | `/api/notebooks/:id/cells/:cellId/run` | Run run |
| `GET` | `/api/notebooks/:id/export.md` | Get export.md export.md |

## notification-channels

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/notification-channels` | List notification channels |
| `POST` | `/api/notification-channels` | Create notification channel |
| `DELETE` | `/api/notification-channels/:id` | Delete notification channel by id |
| `GET` | `/api/notification-channels/:id` | Get notification channel by id |
| `PATCH` | `/api/notification-channels/:id` | Update notification channel |
| `POST` | `/api/notification-channels/:id/test` | Test test |

## notifications

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/notifications` | List notifications |

## objects

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/objects/upload` | Create upload |

## offense-artifacts

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/offense-artifacts` | List offense artifacts |
| `POST` | `/api/offense-artifacts` | Create offense artifact |
| `DELETE` | `/api/offense-artifacts/:id` | Delete offense artifact by id |
| `GET` | `/api/offense-artifacts/:id` | Get offense artifact by id |
| `PATCH` | `/api/offense-artifacts/:id` | Update offense artifact |

## offense-notes

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/offense-notes/:id` | Delete offense note by id |
| `GET` | `/api/offense-notes/:id` | Get offense note by id |
| `PATCH` | `/api/offense-notes/:id` | Update offense note |
| `GET` | `/api/offense-notes/:noteId/attachments` | Get attachment attachment |
| `POST` | `/api/offense-notes/:noteId/attachments` | Attachment attachment |

## offenses

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/offenses` | List offenses |
| `POST` | `/api/offenses` | Create offense |
| `DELETE` | `/api/offenses/:id` | Delete offense by id |
| `GET` | `/api/offenses/:id` | Get offense by id |
| `PATCH` | `/api/offenses/:id` | Update offense |
| `GET` | `/api/offenses/:id/attribution` | Get attribution attribution |
| `GET` | `/api/offenses/:id/export` | Get export export |
| `POST` | `/api/offenses/:id/export-forensic` | Export forensic export forensic |
| `POST` | `/api/offenses/:id/investigate` | Investigate investigate |
| `POST` | `/api/offenses/:id/logs` | Link log rows to an existing offense (tenant-checked: every id must be a log in the caller's tenant, or the request is refused with the ids named); returns how many were newly linked |
| `GET` | `/api/offenses/:id/narrative` | Get narrative narrative |
| `POST` | `/api/offenses/:id/narrative` | Narrative narrative |
| `GET` | `/api/offenses/:id/replay` | Did this happen to anyone else? The offense's unusual actions and public addresses, looked for in the other tenants of the caller's aggregated scope over ?days= (1–90); read-only |
| `POST` | `/api/offenses/:id/restore` | Restore restore |
| `DELETE` | `/api/offenses/:id/tags` | Delete tag |
| `GET` | `/api/offenses/:id/tags` | Get tag tag |
| `POST` | `/api/offenses/:id/tags` | Tag tag |
| `GET` | `/api/offenses/:offenseId/activities` | Get activitie activitie |
| `POST` | `/api/offenses/:offenseId/ai-summary` | Ai summary ai summary |
| `GET` | `/api/offenses/:offenseId/artifacts` | Get artifact artifact |
| `GET` | `/api/offenses/:offenseId/attachments` | Get attachment attachment |
| `GET` | `/api/offenses/:offenseId/kill-chain` | Get kill chain kill chain |
| `GET` | `/api/offenses/:offenseId/logs` | Get log log |
| `GET` | `/api/offenses/:offenseId/notes` | The offense's comments (stored as offense notes), newest first, each with its author's name |
| `POST` | `/api/offenses/:offenseId/notes` | Add a comment to the offense (stored as an offense note): content, optional title, noteType, priority, tags |
| `GET` | `/api/offenses/:offenseId/timeline` | Get timeline timeline |
| `POST` | `/api/offenses/bulk/acknowledge` | Acknowledge acknowledge |
| `POST` | `/api/offenses/bulk/close` | Close close |
| `POST` | `/api/offenses/bulk/update` | Update update |
| `GET` | `/api/offenses/counts` | List counts |
| `GET` | `/api/offenses/deleted` | List deleteds |

## onboarding

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/onboarding/complete-step` | Create complete step |
| `POST` | `/api/onboarding/invite` | Create invite |
| `GET` | `/api/onboarding/progress` | List progress |

## ori

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/ori/configure` | Create configure |
| `GET` | `/api/ori/cost-summary` | List cost summarys |
| `POST` | `/api/ori/deploy` | Create deploy |
| `GET` | `/api/ori/instance-types` | List instance types |
| `DELETE` | `/api/ori/instances/:instanceId` | Delete instance by instanceId |
| `GET` | `/api/ori/instances/:instanceId` | Get instance by instanceId |
| `POST` | `/api/ori/instances/:instanceId/pause` | Pause pause |
| `POST` | `/api/ori/instances/:instanceId/resume` | Resume resume |

## otlp

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/otlp/v1/logs` | Log log |
| `POST` | `/api/otlp/v1/metrics` | Metric metric |
| `POST` | `/api/otlp/v1/traces` | Trace trace |

## parsers

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/parsers` | List parsers |

## performance

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/performance/alerts` | List alerts |
| `GET` | `/api/performance/analytics` | List analytics |
| `GET` | `/api/performance/api` | List apis |
| `GET` | `/api/performance/dashboard` | List dashboards |
| `GET` | `/api/performance/regressions` | List regressions |
| `GET` | `/api/performance/system` | List systems |

## playbooks

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/playbooks` | List playbooks |
| `POST` | `/api/playbooks` | Create playbook |
| `DELETE` | `/api/playbooks/:id` | Delete playbook by id |
| `GET` | `/api/playbooks/:id` | Get playbook by id |
| `PATCH` | `/api/playbooks/:id` | Update playbook |
| `POST` | `/api/playbooks/:id/execute` | Execute execute |
| `GET` | `/api/playbooks/:id/executions` | Get execution execution |

## purple-team

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/purple-team/coverage` | List coverages |
| `POST` | `/api/purple-team/run` | Create run |
| `GET` | `/api/purple-team/runs` | List runs |
| `GET` | `/api/purple-team/runs/:id` | Get run by id |
| `GET` | `/api/purple-team/scenarios` | List scenarios |
| `GET` | `/api/purple-team/scenarios/:id` | Get scenario by id |

## push

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/push/status` | List status |
| `POST` | `/api/push/subscribe` | Create subscribe |
| `DELETE` | `/api/push/unsubscribe` | Delete unsubscribe |
| `GET` | `/api/push/vapid-public-key` | List vapid public keys |

## readiness

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/readiness` | List readiness |

## reference-sets

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/reference-sets` | List reference sets |
| `POST` | `/api/reference-sets` | Create reference set |
| `DELETE` | `/api/reference-sets/:id` | Delete reference set by id |
| `PATCH` | `/api/reference-sets/:id` | Update reference set |
| `DELETE` | `/api/reference-sets/:id/entries` | Delete entrie |
| `GET` | `/api/reference-sets/:id/entries` | Get entrie entrie |
| `POST` | `/api/reference-sets/:id/entries` | Entrie entrie |
| `GET` | `/api/reference-sets/:id/usage` | Get usage usage |

## report-templates

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/report-templates` | List report templates |
| `POST` | `/api/report-templates` | Create report template |
| `DELETE` | `/api/report-templates/:id` | Delete report template by id |
| `GET` | `/api/report-templates/:id` | Get report template by id |
| `PATCH` | `/api/report-templates/:id` | Update report template |

## reports

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/reports` | List reports |
| `GET` | `/api/reports/:id` | Get report by id |
| `GET` | `/api/reports/:id/download:ext(.csv|.json|.pdf)?` | Get download:ext(.csv|.json|.pdf)? download:ext(.csv|.json|.pdf)? |
| `GET` | `/api/reports/download/:filename` | Get download by filename |
| `POST` | `/api/reports/executive` | Create executive |
| `POST` | `/api/reports/generate` | Create generate |
| `GET` | `/api/reports/history` | List historys |

## reputation

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/reputation/ip/:ip` | Get ip by ip |
| `POST` | `/api/reputation/ips` | Create ip |

## response

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/response/block-ip` | Create block ip |
| `POST` | `/api/response/isolate-host` | Create isolate host |
| `POST` | `/api/response/unblock-ip` | Create unblock ip |
| `POST` | `/api/response/unwatch-user` | Create unwatch user |
| `POST` | `/api/response/watch-user` | Create watch user |

## retention-policies

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/retention-policies` | List retention policies |
| `POST` | `/api/retention-policies` | Create retention policie |
| `DELETE` | `/api/retention-policies/:id` | Delete retention policie by id |
| `GET` | `/api/retention-policies/:id` | Get retention policie by id |
| `PATCH` | `/api/retention-policies/:id` | Update retention policie |
| `GET` | `/api/retention-policies/default` | List defaults |
| `GET` | `/api/retention-policies/effective` | List effectives |
| `GET` | `/api/retention-policies/tenant/:tenantId` | Get tenant by tenantId |

## roles

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/roles` | List roles |
| `POST` | `/api/roles` | Create role |
| `DELETE` | `/api/roles/:id` | Delete role by id |
| `GET` | `/api/roles/:id` | Get role by id |
| `PATCH` | `/api/roles/:id` | Update role |

## saved-searches

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/saved-searches` | List saved searches |
| `POST` | `/api/saved-searches` | Create saved searche |
| `DELETE` | `/api/saved-searches/:id` | Delete saved searche by id |
| `GET` | `/api/saved-searches/:id` | Get saved searche by id |
| `PATCH` | `/api/saved-searches/:id` | Update saved searche |
| `GET` | `/api/saved-searches/:id/cached` | Get cached cached |
| `GET` | `/api/saved-searches/:id/history` | Get history history |
| `DELETE` | `/api/saved-searches/:id/opt-out` | Undo a child tenant's opt-out of an inherited saved search (analyst+); answers changed:false when there was none. Audited |
| `POST` | `/api/saved-searches/:id/opt-out` | A child tenant switches an inherited saved search off for ITSELF (analyst+): 403 child_may_not_disable until the owner allows it, 404 while the links keep it hidden, 400 on the tenant's own search. Audited |
| `GET` | `/api/saved-searches/:id/opt-outs` | For the saved search's OWNER: which child tenants opted out of it, by name, when, by whom and why. For a child that may see it: its own opt-out only |
| `POST` | `/api/saved-searches/:id/run` | Run run |

## scheduled-reports

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/scheduled-reports` | List scheduled reports |
| `POST` | `/api/scheduled-reports` | Create scheduled report |
| `DELETE` | `/api/scheduled-reports/:id` | Delete scheduled report by id |
| `GET` | `/api/scheduled-reports/:id` | Get scheduled report by id |
| `PUT` | `/api/scheduled-reports/:id` | Update scheduled report |
| `POST` | `/api/scheduled-reports/:id/run-now` | Run now run now |

## scim

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/scim/status` | List status |
| `PUT` | `/api/scim/status` | Update statu |
| `GET` | `/api/scim/tokens` | List tokens |
| `POST` | `/api/scim/tokens` | Create token |
| `DELETE` | `/api/scim/tokens/:id` | Delete token by id |

## security

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/security/audit-events` | List audit events |
| `GET` | `/api/security/audit-events/count` | Get count count |
| `GET` | `/api/security/audit-events/facets` | Get facet facet |
| `GET` | `/api/security/audit-events/summary` | Get summary summary |
| `GET` | `/api/security/dashboard-summary` | List dashboard summarys |
| `GET` | `/api/security/lockouts` | List lockouts |
| `POST` | `/api/security/lockouts/:userId/unlock` | Unlock unlock |
| `GET` | `/api/security/login-events` | List login events |
| `GET` | `/api/security/login-events/count` | Get count count |
| `GET` | `/api/security/login-events/my-history` | Get my history my history |
| `GET` | `/api/security/session-policy` | List session policys |
| `PUT` | `/api/security/session-policy` | Update session policy |
| `POST` | `/api/security/sessions/:sessionId/revoke` | Revoke revoke |
| `GET` | `/api/security/sessions/active` | Get active active |
| `POST` | `/api/security/sessions/revoke-all` | Revoke all revoke all |
| `GET` | `/api/security/sessions/tenant` | Get tenant tenant |
| `GET` | `/api/security/sessions/tenant/count` | Get count count |

## security-brief

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/security-brief` | List security briefs |

## security-logs

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/security-logs` | List security logs |

## setup

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/setup/readiness` | List readiness |
| `POST` | `/api/setup/readiness/recheck` | Recheck recheck |
| `GET` | `/api/setup/status` | List status |

## siem

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/siem/ai-log-search` | Create ai log search |
| `GET` | `/api/siem/ai-models` | List ai models |
| `POST` | `/api/siem/ai-models/:id/test` | Test test |
| `GET` | `/api/siem/ai-security/coverage` | Get coverage coverage |
| `GET` | `/api/siem/ai-task-assignments` | List ai task assignments |
| `POST` | `/api/siem/ai-task-assignments` | Create ai task assignment |
| `DELETE` | `/api/siem/ai-task-assignments/:id` | Delete ai task assignment by id |
| `GET` | `/api/siem/ai-task-assignments/:id` | Get ai task assignment by id |
| `PATCH` | `/api/siem/ai-task-assignments/:id` | Update ai task assignment |
| `POST` | `/api/siem/ai-task-assignments/:taskType/test` | Test test |
| `GET` | `/api/siem/ai-task-types` | List ai task types |
| `GET` | `/api/siem/ai-token-budget` | List ai token budgets |
| `PUT` | `/api/siem/ai-token-budget` | Update ai token budget |
| `GET` | `/api/siem/alerts` | The tenant's alerts, paginated and filtered by severity, status, search and ruleId; each row names the correlation rule that produced it (ruleName, ruleId, ruleDeleted when the rule is gone but restorable) |
| `POST` | `/api/siem/alerts` | Create alert |
| `GET` | `/api/siem/alerts/:id` | Get alert by id |
| `PATCH` | `/api/siem/alerts/:id` | Update alert |
| `POST` | `/api/siem/alerts/:id/acknowledge` | Acknowledge acknowledge |
| `POST` | `/api/siem/alerts/:id/escalate` | Escalate escalate |
| `POST` | `/api/siem/alerts/:id/feedback` | Feedback feedback |
| `GET` | `/api/siem/alerts/:id/notes` | The alert's comments (noteType "comment") and its history (the acknowledge, escalation and resolution rows), newest first |
| `POST` | `/api/siem/alerts/:id/notes` | Add a comment to the alert ({ content }); stored with noteType "comment" |
| `POST` | `/api/siem/alerts/:id/resolve` | Resolve resolve |
| `GET` | `/api/siem/alerts/clustered` | Get clustered clustered |
| `GET` | `/api/siem/alerts/sla/breaches` | Get breache breache |
| `GET` | `/api/siem/alerts/sla/metrics` | Get metric metric |
| `GET` | `/api/siem/alerts/stats/summary` | Get summary summary |
| `GET` | `/api/siem/compliance-frameworks` | List compliance frameworks |
| `GET` | `/api/siem/compliance-frameworks/:framework/controls` | Get control control |
| `GET` | `/api/siem/compliance-reports` | List compliance reports |
| `POST` | `/api/siem/compliance-reports` | Create compliance report |
| `PATCH` | `/api/siem/compliance-reports/:id` | Update compliance report |
| `POST` | `/api/siem/compliance-reports/:id/generate` | Generate generate |
| `GET` | `/api/siem/compliance-reports/:id/runs` | Get run run |
| `POST` | `/api/siem/compliance-reports/from-template` | From template from template |
| `GET` | `/api/siem/compliance/coverage-matrix` | Get coverage matrix coverage matrix |
| `POST` | `/api/siem/compliance/report` | Report report |
| `GET` | `/api/siem/correlation-rules` | The tenant's correlation rules, paginated, with each rule's efficacy (fired, open alerts, false/true positives, precision, last fired) joined in; sort=fired|lastFired|precision|falsePositives|name|created, order, severity, enabled, mitre (a base technique matches its sub-techniques), search over name, description and technique ids |
| `POST` | `/api/siem/correlation-rules` | Create correlation rule |
| `DELETE` | `/api/siem/correlation-rules/:id` | Delete correlation rule by id |
| `GET` | `/api/siem/correlation-rules/:id` | Get correlation rule by id |
| `PATCH` | `/api/siem/correlation-rules/:id` | Update correlation rule |
| `POST` | `/api/siem/correlation-rules/:id/backtest` | Backtest a saved rule over the last N days with the production evaluator — matches, simulated firings, the span actually covered and whether the replay was truncated |
| `DELETE` | `/api/siem/correlation-rules/:id/opt-out` | Undo a child tenant's opt-out of an inherited rule (content_developer+); answers changed:false when there was none. Audited |
| `POST` | `/api/siem/correlation-rules/:id/opt-out` | A child tenant switches an inherited rule off for ITSELF (content_developer+): allowed only when the owner set childMayDisable on that rule and the links let this tenant see it; honoured by the engine at its next refresh. Optional { reason }. Audited |
| `GET` | `/api/siem/correlation-rules/:id/opt-outs` | For the rule's OWNER: which child tenants opted out of it, by name, when, by whom and why (recorded opt-outs are listed even while childMayDisable is off). For a child that may see the rule: its own opt-out only |
| `GET` | `/api/siem/correlation-rules/:id/sigma` | Get sigma sigma |
| `GET` | `/api/siem/correlation-rules/:id/stats` | Get stat stat |
| `POST` | `/api/siem/correlation-rules/:id/suppress` | Suppres suppres |
| `POST` | `/api/siem/correlation-rules/:id/test` | Test test |
| `GET` | `/api/siem/correlation-rules/:id/versions` | Get version version |
| `GET` | `/api/siem/correlation-rules/:id/versions/:version` | Get version by version |
| `POST` | `/api/siem/correlation-rules/:id/versions/:version/restore` | Restore restore |
| `POST` | `/api/siem/correlation-rules/ai-generate` | Ai generate ai generate |
| `POST` | `/api/siem/correlation-rules/backtest` | Backtest an UNSAVED rule body over the last N days with the production evaluator — matches, simulated firings (window, group, distinct), the span actually covered and whether the replay was truncated |
| `GET` | `/api/siem/correlation-rules/efficacy` | Every rule that has fired with its analyst verdicts — false positives, true positives, untriaged and precision — counted from the alert rows and the offenses they were stitched into, noisiest first |
| `GET` | `/api/siem/correlation-rules/noisy` | Get noisy noisy |
| `POST` | `/api/siem/correlation-rules/sigma-export` | Sigma export sigma export |
| `GET` | `/api/siem/correlation-rules/stats` | Get stat stat |
| `POST` | `/api/siem/correlation-rules/test` | Dry-run a rule body against pasted raw lines (parsed and normalised as at ingest) or event objects, with the engine's own compiled closure — per-line verdict, per-condition verdicts and what the parser saw |
| `GET` | `/api/siem/dashboard/summary` | Get summary summary |
| `GET` | `/api/siem/data-fields` | List data fields |
| `POST` | `/api/siem/data-fields` | Create data field |
| `DELETE` | `/api/siem/data-fields/:id` | Delete data field by id |
| `GET` | `/api/siem/data-fields/:id` | Get data field by id |
| `PATCH` | `/api/siem/data-fields/:id` | Update data field |
| `GET` | `/api/siem/data-fields/categories/summary` | Get summary summary |
| `POST` | `/api/siem/data-fields/discover` | Discover discover |
| `POST` | `/api/siem/data-fields/seed` | Seed seed |
| `GET` | `/api/siem/data-fields/stats` | Get stat stat |
| `POST` | `/api/siem/detection-rules/test-match` | Test match test match |
| `POST` | `/api/siem/detections/apply` | Apply apply |
| `POST` | `/api/siem/detections/plan` | Plan plan |
| `GET` | `/api/siem/integration-providers` | List integration providers |
| `GET` | `/api/siem/integrations` | List integrations |
| `POST` | `/api/siem/integrations` | Create integration |
| `DELETE` | `/api/siem/integrations/:id` | Delete integration by id |
| `PATCH` | `/api/siem/integrations/:id` | Update integration |
| `POST` | `/api/siem/integrations/:id/test` | Test test |
| `POST` | `/api/siem/integrations/from-provider` | From provider from provider |
| `GET` | `/api/siem/integrations/stats` | Get stat stat |
| `GET` | `/api/siem/log-sources` | List log ingestion sources |
| `POST` | `/api/siem/log-sources` | Create log source |
| `DELETE` | `/api/siem/log-sources/:id` | Delete log source by id |
| `GET` | `/api/siem/log-sources/:id` | Get log source by id |
| `PATCH` | `/api/siem/log-sources/:id` | Update log source |
| `POST` | `/api/siem/log-sources/:id/ingest` | Ingest ingest |
| `POST` | `/api/siem/log-sources/:id/poll-now` | Poll now poll now |
| `POST` | `/api/siem/log-sources/:id/rotate-token` | Rotate token rotate token |
| `POST` | `/api/siem/log-sources/:id/test` | Test test |
| `POST` | `/api/siem/log-sources/:id/webhook` | Webhook webhook |
| `POST` | `/api/siem/log-sources/reattribute-unknown` | Reattribute unknown reattribute unknown |
| `GET` | `/api/siem/log-sources/stats` | Get stat stat |
| `GET` | `/api/siem/log-sources/unknown-count` | Get unknown count unknown count |
| `POST` | `/api/siem/log-sources/validate-endpoint` | Validate endpoint validate endpoint |
| `GET` | `/api/siem/logs` | Search/filter security logs (superadmin: all tenants; ?tenantId to scope) |
| `POST` | `/api/siem/logs/ingest` | Ingest a single structured log event |
| `POST` | `/api/siem/logs/search` | Search search |
| `GET` | `/api/siem/metrics/alert-trends` | Get alert trend alert trend |
| `GET` | `/api/siem/metrics/performance` | Get performance performance |
| `GET` | `/api/siem/metrics/realtime` | Get realtime realtime |
| `GET` | `/api/siem/mitre-techniques` | List mitre techniques |
| `GET` | `/api/siem/mitre-techniques/:id` | Get mitre technique by id |
| `GET` | `/api/siem/mitre/coverage` | Get coverage coverage |
| `GET` | `/api/siem/mitre/tactics` | Get tactic tactic |
| `GET` | `/api/siem/mitre/techniques` | Get technique technique |
| `GET` | `/api/siem/mitre/techniques/:techniqueId` | Get technique by techniqueId |
| `GET` | `/api/siem/mitre/techniques/:techniqueId/alerts` | Get alert alert |
| `GET` | `/api/siem/mitre/techniques/:techniqueId/rules` | Get rule rule |
| `POST` | `/api/siem/offenses/:id/tuning-proposals` | Propose suppression rules built from this offense's primary event, each measured against real history first (read-only) |
| `POST` | `/api/siem/sigma/import` | Import import |
| `POST` | `/api/siem/sigma/preview` | Preview preview |
| `GET` | `/api/siem/sigma/rules` | Get rule rule |
| `DELETE` | `/api/siem/sigma/rules/:id` | Delete rule by id |
| `GET` | `/api/siem/sla-configs` | List sla configs |
| `POST` | `/api/siem/sla-configs` | Create sla config |
| `DELETE` | `/api/siem/sla-configs/:id` | Delete sla config by id |
| `GET` | `/api/siem/sla-configs/:id` | Get sla config by id |
| `PATCH` | `/api/siem/sla-configs/:id` | Update sla config |
| `GET` | `/api/siem/sla-metrics` | List sla metrics |
| `GET` | `/api/siem/storage-backends` | List storage backends |
| `GET` | `/api/siem/suppression-rules` | List suppression rules |
| `POST` | `/api/siem/suppression-rules` | Create suppression rule |
| `DELETE` | `/api/siem/suppression-rules/:id` | Delete suppression rule by id |
| `GET` | `/api/siem/suppression-rules/:id` | Get suppression rule by id |
| `PATCH` | `/api/siem/suppression-rules/:id` | Change a suppression rule's expiry (an ISO instant, or null for never), active flag, name, description or reason without recreating it; expiry must be in the future and at most a year out |
| `DELETE` | `/api/siem/suppression-rules/:id/opt-out` | Undo a child tenant's opt-out of an inherited suppression rule (content_developer+); answers changed:false when there was none. Audited |
| `POST` | `/api/siem/suppression-rules/:id/opt-out` | A child tenant switches an inherited suppression rule off for ITSELF (content_developer+): 403 child_may_not_disable until the owner allows it, 404 while the links keep the rule hidden, 400 on the tenant's own rule. Dropped from the tenant's effective suppression set at once on this worker, within a minute elsewhere. Audited |
| `GET` | `/api/siem/suppression-rules/:id/opt-outs` | For the suppression rule's OWNER: which child tenants opted out of it, by name, when, by whom and why. For a child that may see the rule: its own opt-out only |
| `POST` | `/api/siem/suppression-rules/suggest` | Suggest suggest |
| `GET` | `/api/siem/system-health` | List system healths |

## soar

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/soar/action-playbooks` | List action playbooks |
| `GET` | `/api/soar/actions` | List actions |
| `POST` | `/api/soar/check-triggers` | Create check trigger |
| `POST` | `/api/soar/containments/:id/undo` | Undo a containment now: reverses an isolate or block through the agent, EDR or firewall that applied it and reports whether it took effect; manual:true records that a disabled account was re-enabled elsewhere (analyst and up) |
| `POST` | `/api/soar/execute` | Create execute |
| `GET` | `/api/soar/executions` | List executions |
| `GET` | `/api/soar/executions/:id` | Get execution by id |
| `PATCH` | `/api/soar/executions/:id` | Update execution |
| `GET` | `/api/soar/executions/:id/detail` | One run step by step: each step's outcome, duration, error and returned output, its configuration with secrets masked, what started the run, who requested and approved it (analyst and up) |
| `POST` | `/api/soar/executions/:id/retry` | Retry a failed run from the step that failed (or body.fromStepId): a new run of the same playbook on the same trigger in which earlier steps that already succeeded are not run again; needs approval again when the playbook does (playbooks:execute) |
| `POST` | `/api/soar/executions/:id/summarize` | Summarize summarize |
| `POST` | `/api/soar/held-actions/:id/decide` | Approve or reject a containment held because its target is protected; approving runs that one action once, and the person who asked for it cannot approve it (analyst and up) |
| `GET` | `/api/soar/metrics` | List metrics |
| `GET` | `/api/soar/playbooks` | List playbooks |
| `POST` | `/api/soar/playbooks` | Create playbook |
| `DELETE` | `/api/soar/playbooks/:id` | Delete playbook by id |
| `GET` | `/api/soar/playbooks/:id` | Get playbook by id |
| `PATCH` | `/api/soar/playbooks/:id` | Update playbook |
| `POST` | `/api/soar/playbooks/:id/ai-refine` | Ai refine ai refine |
| `POST` | `/api/soar/playbooks/:id/execute` | Execute execute |
| `GET` | `/api/soar/playbooks/:id/export` | Get export export |
| `DELETE` | `/api/soar/playbooks/:id/opt-out` | Undo a child tenant's opt-out of an inherited playbook (content_developer+); answers changed:false when there was none. Audited |
| `POST` | `/api/soar/playbooks/:id/opt-out` | A child tenant switches an inherited playbook off for ITSELF (content_developer+): 403 child_may_not_disable until the owner allows it, 404 while the links keep it hidden, 400 on the tenant's own playbook. The playbook stops firing in that tenant from the next alert or offense. Audited |
| `GET` | `/api/soar/playbooks/:id/opt-outs` | For the playbook's OWNER: which child tenants opted out of it, by name, when, by whom and why. For a child that may see it: its own opt-out only |
| `POST` | `/api/soar/playbooks/:id/revert` | Revert revert |
| `GET` | `/api/soar/playbooks/:id/steps` | Get step step |
| `POST` | `/api/soar/playbooks/:id/steps` | Step step |
| `DELETE` | `/api/soar/playbooks/:id/steps/:stepId` | Delete step by stepId |
| `PATCH` | `/api/soar/playbooks/:id/steps/:stepId` | Update step |
| `POST` | `/api/soar/playbooks/:id/test` | Test test |
| `GET` | `/api/soar/playbooks/:id/versions` | Get version version |
| `POST` | `/api/soar/playbooks/ai-generate` | Ai generate ai generate |
| `POST` | `/api/soar/playbooks/import` | Import import |
| `GET` | `/api/soar/playbooks/stats` | The workspace's playbook totals counted in SQL over every playbook it owns — total, enabled, disabled, templates, never run, executions and success rate across the estate (a propagated playbook's runs in child tenants count on its row) — plus `inherited` (enabled playbooks inherited from above and in force here, counted into total and enabled) and `propagated` (own playbooks applied to child tenants) |
| `GET` | `/api/soar/protected-assets` | The tenant's protected assets: hosts, addresses or networks, and accounts that a containment may not touch without a second person's approval (analyst and up) |
| `POST` | `/api/soar/protected-assets` | Add a protected asset: kind (host, ip or user), value, and a note saying why it is protected (admin) |
| `DELETE` | `/api/soar/protected-assets/:id` | Remove a protected asset, after which automation may act on it unattended (admin) |
| `GET` | `/api/soar/response-center` | The Response screen: runs waiting for approval (what started each, the steps it will run, which act on production, when it lapses, whether the caller may approve), runs in flight, the last 24 hours by outcome, alerts no playbook answered, and how each action went (analyst and up) |
| `GET` | `/api/soar/templates` | List templates |

## soc

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/soc/backups/secure/:id` | Delete secure by id |
| `POST` | `/api/soc/backups/secure/:id/restore` | Restore restore |
| `POST` | `/api/soc/backups/secure/create` | Create create |
| `GET` | `/api/soc/backups/secure/history` | Get history history |
| `POST` | `/api/soc/backups/secure/verify` | Verify verify |
| `GET` | `/api/soc/enrich/:type/:value` | Get :type by value |
| `GET` | `/api/soc/entities/:type/:value/dossier` | Get dossier dossier |
| `POST` | `/api/soc/iocs/bulk/import` | Import import |
| `GET` | `/api/soc/iocs/export` | Get export export |
| `POST` | `/api/soc/iocs/quick-import` | Quick import quick import |
| `GET` | `/api/soc/log-sources/health` | Get health health |
| `POST` | `/api/soc/logs/ingest/batch` | Batch batch |
| `GET` | `/api/soc/offenses/:id/export` | Get export export |
| `POST` | `/api/soc/offenses/bulk/update` | Update update |
| `GET` | `/api/soc/overview` | List overviews |
| `POST` | `/api/soc/response/block-ip` | Block ip block ip |
| `POST` | `/api/soc/response/isolate-host` | Isolate host isolate host |
| `POST` | `/api/soc/response/unblock-ip` | Unblock ip unblock ip |
| `POST` | `/api/soc/response/unwatch-user` | Unwatch user unwatch user |
| `POST` | `/api/soc/response/watch-user` | Watch user watch user |
| `GET` | `/api/soc/stats/engines` | Get engine engine |
| `GET` | `/api/soc/stats/ingestion` | Get ingestion ingestion |
| `GET` | `/api/soc/stats/pipeline` | Get pipeline pipeline |

## soc-command-center

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/soc-command-center/overview` | The SOC Command Center's aggregates counted in SQL over every offense created in the last `days` days (1–30, default 7): severity timeline by day, categories, detecting sources, mean time to detect — plus the whole active queue (open or investigating) by assignee |

## soc-metrics

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/soc-metrics/achievements` | List achievements |
| `GET` | `/api/soc-metrics/achievements/earned` | Get earned earned |
| `GET` | `/api/soc-metrics/analyst/:userId` | Get analyst by userId |
| `GET` | `/api/soc-metrics/leaderboard` | List leaderboards |
| `GET` | `/api/soc-metrics/me` | List mes |
| `POST` | `/api/soc-metrics/record` | Create record |
| `GET` | `/api/soc-metrics/team-summary` | List team summarys |

## source-health

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/source-health` | List source healths |

## sso-configs

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/sso-configs` | List sso configs |
| `POST` | `/api/sso-configs` | Create sso config |
| `DELETE` | `/api/sso-configs/:id` | Delete sso config by id |
| `GET` | `/api/sso-configs/:id` | Get sso config by id |
| `PATCH` | `/api/sso-configs/:id` | Update sso config |
| `PUT` | `/api/sso-configs/:id` | Update sso config |
| `POST` | `/api/sso-configs/:id/test` | Test test |
| `POST` | `/api/sso-configs/test` | Create test |
| `POST` | `/api/sso-configs/validate` | Create validate |

## stats

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/stats/engines` | List engines |
| `GET` | `/api/stats/ingestion` | List ingestions |
| `GET` | `/api/stats/pipeline` | List pipelines |

## storage

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/storage/buckets` | List buckets |
| `POST` | `/api/storage/buckets` | Create bucket |
| `DELETE` | `/api/storage/buckets/:id` | Delete bucket by id |
| `GET` | `/api/storage/buckets/:id` | Get bucket by id |
| `PATCH` | `/api/storage/buckets/:id` | Update bucket |
| `POST` | `/api/storage/buckets/:id/test` | Test test |
| `POST` | `/api/storage/buckets/test` | Test test |
| `GET` | `/api/storage/config` | List configs |
| `POST` | `/api/storage/config` | Create config |
| `GET` | `/api/storage/disk-tiers` | List disk tiers |
| `POST` | `/api/storage/disk-tiers/designate` | Designate designate |
| `POST` | `/api/storage/disk-tiers/measure` | Measure measure |
| `GET` | `/api/storage/stats` | List stats |
| `POST` | `/api/storage/test` | Create test |
| `POST` | `/api/storage/tier-cycle` | Create tier cycle |
| `GET` | `/api/storage/tier-stats` | List tier stats |
| `GET` | `/api/storage/tiers` | List tiers |
| `GET` | `/api/storage/usage` | List usages |

## storage-info

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/storage-info` | List storage infos |

## stream

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/stream/ingest-metrics` | List ingest metrics |
| `GET` | `/api/stream/threat-map` | List threat maps |

## supply-chain

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/supply-chain/allowlist` | List allowlists |
| `POST` | `/api/supply-chain/allowlist` | Create allowlist |
| `DELETE` | `/api/supply-chain/allowlist/:id` | Delete allowlist by id |
| `GET` | `/api/supply-chain/risks` | List risks |
| `GET` | `/api/supply-chain/risks/:id` | Get risk by id |
| `PATCH` | `/api/supply-chain/risks/:id` | Update risk |
| `POST` | `/api/supply-chain/scan` | Create scan |
| `GET` | `/api/supply-chain/scan-history` | List scan historys |
| `GET` | `/api/supply-chain/stats` | List stats |
| `GET` | `/api/supply-chain/vendors` | List vendors |

## support

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/support/register` | Create register |
| `GET` | `/api/support/status` | List status |

## system

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/system/cluster-status` | List cluster status |
| `POST` | `/api/system/cluster-update` | Create cluster update |
| `GET` | `/api/system/gate-stats` | List gate stats |
| `GET` | `/api/system/hardware` | List hardwares |
| `GET` | `/api/system/parser-health` | List parser healths |
| `GET` | `/api/system/performance` | List performances |
| `GET` | `/api/system/public-address` | List public address |
| `GET` | `/api/system/reachability` | List reachabilitys |
| `GET` | `/api/system/settings` | List settings |
| `GET` | `/api/system/status` | List status |
| `GET` | `/api/system/tls-certificate` | List tls certificates |
| `POST` | `/api/system/tls-certificate/install` | Install install |
| `POST` | `/api/system/tls-certificate/validate` | Validate validate |
| `POST` | `/api/system/update` | Create update |
| `GET` | `/api/system/update-status` | List update status |
| `GET` | `/api/system/update/history` | Get history history |
| `GET` | `/api/system/update/stream` | Get stream stream |
| `GET` | `/api/system/version` | List versions |

## system-security

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/system-security` | List system securitys |
| `GET` | `/api/system-security/:id` | Get system security by id |
| `PATCH` | `/api/system-security/:id` | Update system security |
| `POST` | `/api/system-security/lockdown` | Create lockdown |
| `POST` | `/api/system-security/unlock` | Create unlock |

## system-settings

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/system-settings` | List system settings |

## system-status

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/system-status` | List system status |

## tenant-hierarchy

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/tenant-hierarchy` | The caller's tenant estate, flat in tree order with counts: every tenant for a superadmin; for an administrator, their home tenant and everything below it — never its parent or a sibling. Each node carries its link's switches, the caller's access (manage/triage) and whether they may edit it |
| `PATCH` | `/api/tenant-hierarchy/:tenantId/link` | Change a child's link switches — parentAccess (manage or triage), policyPropagationEnabled (whether the rules, suppression rules, saved searches, playbooks and parsers a tenant above marks as applying to child tenants are in force for this one), parentVisibleToChild (whether this tenant may list what it inherits, read-only), detectionAggregationEnabled (whether this tenant's offenses, alerts, cases, counts and Log Search results appear in the parent's aggregated view, X-Tenant-Scope: aggregated) — as a superadmin or an administrator who manages that tenant. Audited with before and after |
| `DELETE` | `/api/tenant-hierarchy/:tenantId/parent` | Make a tenant top-level again (superadmin); answers changed:false when it already was. Audited |
| `PUT` | `/api/tenant-hierarchy/:tenantId/parent` | Put a tenant under a parent tenant (superadmin): refuses a tenant under itself and any cycle; switches not given start from the defaults on a new parent. Audited with before and after |
| `GET` | `/api/tenant-hierarchy/aggregation-scope` | What the aggregated tenant view (X-Tenant-Scope: aggregated) reads for this user: their home tenant plus every tenant below it whose link path has detection aggregation on at every hop, by name, with the access the links give there. A tenant below a link with aggregation off is not listed. Read without the header; session only |
| `GET` | `/api/tenant-hierarchy/propagation` | This workspace's place in policy propagation (phases 2 and 2b): how many tenants below it its propagated content reaches, whether what it inherits is visible to it, and per kind — detection rules, suppression rules, saved searches, playbooks, parsers — how many it propagates, inherits and opted out of. Session only |
| `GET` | `/api/tenant-hierarchy/switchable` | What the tenant switcher offers this user: their home tenant and every tenant below it in the hierarchy, each with its path and the access the links give (manage or triage) |
| `GET` | `/api/tenant-hierarchy/tree` | The same estate as GET /api/tenant-hierarchy, nested parent → children |

## tenants

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/tenants` | List tenants |
| `POST` | `/api/tenants` | Create tenant |
| `GET` | `/api/tenants/:id` | Get tenant by id |
| `PATCH` | `/api/tenants/:id` | Update tenant |
| `DELETE` | `/api/tenants/:id/forwarder-legacy-window` | Close a legacy window early |
| `POST` | `/api/tenants/:id/forwarder-legacy-window` | Grant a dated legacy window (identifier-only forwarder ingest, max 90 days) |
| `POST` | `/api/tenants/:id/forwarder-secret` | Forwarder secret forwarder secret |
| `POST` | `/api/tenants/:id/rotate-agent-id` | Rotate agent id rotate agent id |
| `GET` | `/api/tenants/current` | List currents |
| `GET` | `/api/tenants/health` | List healths |
| `GET` | `/api/tenants/health/summary` | Get summary summary |

## themes

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/themes` | List themes |
| `POST` | `/api/themes` | Create theme |
| `DELETE` | `/api/themes/:id` | Delete theme by id |
| `GET` | `/api/themes/:id` | Get theme by id |
| `PATCH` | `/api/themes/:id` | Update theme |

## threat-actors

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-actors` | List threat actors |
| `GET` | `/api/threat-actors/:id` | Get threat actor by id |
| `POST` | `/api/threat-actors/attribute` | Create attribute |

## threat-hunts

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-hunts` | List threat hunts |
| `POST` | `/api/threat-hunts` | Create threat hunt |
| `DELETE` | `/api/threat-hunts/:id` | Delete threat hunt by id |
| `GET` | `/api/threat-hunts/:id` | Get threat hunt by id |
| `PATCH` | `/api/threat-hunts/:id` | Update threat hunt |
| `POST` | `/api/threat-hunts/:id/analyze` | Analyze analyze |
| `POST` | `/api/threat-hunts/:id/conclude` | Conclude conclude |
| `POST` | `/api/threat-hunts/:id/escalate` | Escalate escalate |
| `POST` | `/api/threat-hunts/:id/evidence` | Evidence evidence |
| `DELETE` | `/api/threat-hunts/:id/evidence/:evidenceId` | Delete evidence by evidenceId |
| `PATCH` | `/api/threat-hunts/:id/evidence/:evidenceId` | Update evidence |
| `GET` | `/api/threat-hunts/:id/queries` | Get querie querie |
| `POST` | `/api/threat-hunts/:id/queries` | Querie querie |
| `GET` | `/api/threat-hunts/stats` | List stats |

## threat-intel

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-intel/catalogue` | List catalogues |
| `POST` | `/api/threat-intel/catalogue/:key/enable` | Enable enable |
| `GET` | `/api/threat-intel/feeds` | List feeds |
| `POST` | `/api/threat-intel/feeds` | Create feed |
| `DELETE` | `/api/threat-intel/feeds/:id` | Delete feed by id |
| `GET` | `/api/threat-intel/feeds/stats` | Get stat stat |
| `POST` | `/api/threat-intel/poll` | Create poll |

## threat-rules

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-rules` | List threat rules |
| `POST` | `/api/threat-rules` | Create threat rule |
| `DELETE` | `/api/threat-rules/:id` | Delete threat rule by id |
| `PATCH` | `/api/threat-rules/:id` | Update threat rule |

## threat-value-estimates

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-value-estimates` | List threat value estimates |
| `POST` | `/api/threat-value-estimates` | Create threat value estimate |

## timescaledb

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/timescaledb/status` | List status |

## ueba

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/ueba/analyze` | Create analyze |
| `GET` | `/api/ueba/anomalies` | List anomalies |
| `POST` | `/api/ueba/anomalies` | Create anomalie |
| `GET` | `/api/ueba/anomalies/:id` | Get anomalie by id |
| `PATCH` | `/api/ueba/anomalies/:id` | Update anomalie |
| `POST` | `/api/ueba/anomalies/:id/feedback` | Feedback feedback |
| `POST` | `/api/ueba/anomalies/:id/triage` | Triage triage |
| `GET` | `/api/ueba/detector-tuning` | List detector tunings |
| `GET` | `/api/ueba/entity-timeline/:entityId` | Get entity timeline by entityId |
| `GET` | `/api/ueba/peer-comparison/:userId` | Get peer comparison by userId |
| `GET` | `/api/ueba/profiles` | List profiles |
| `GET` | `/api/ueba/risk-rules` | List risk rules |
| `POST` | `/api/ueba/risk-rules` | Create risk rule |
| `DELETE` | `/api/ueba/risk-rules/:id` | Delete risk rule by id |
| `GET` | `/api/ueba/risk-rules/:id` | Get risk rule by id |
| `PATCH` | `/api/ueba/risk-rules/:id` | Update risk rule |
| `GET` | `/api/ueba/stats` | List stats |
| `GET` | `/api/ueba/user-profiles` | List user profiles |
| `POST` | `/api/ueba/user-profiles` | Create user profile |
| `GET` | `/api/ueba/user-profiles/:id` | Get user profile by id |
| `PATCH` | `/api/ueba/user-profiles/:id` | Update user profile |

## user

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/user` | List users |

## users

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/users` | List users |
| `POST` | `/api/users` | Create user |
| `DELETE` | `/api/users/:id` | Delete user by id |
| `GET` | `/api/users/:id` | Get user by id |
| `PATCH` | `/api/users/:id` | Update user |
| `GET` | `/api/users/:id/model-access` | Get model acces model acces |
| `PUT` | `/api/users/:id/model-access` | Update model acces |
| `POST` | `/api/users/:id/reset-password` | Reset password reset password |
| `GET` | `/api/users/:id/task-access` | Get task acces task acces |
| `PUT` | `/api/users/:id/task-access` | Update task acces |
| `GET` | `/api/users/:id/tenant-grants` | Get tenant grant tenant grant |
| `PUT` | `/api/users/:id/tenant-grants` | Update tenant grant |
| `GET` | `/api/users/assignable` | List assignables |
| `GET` | `/api/users/me/tenant-grants` | Get tenant grant tenant grant |
| `GET` | `/api/users/stats` | List stats |

## v1

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/v1/backups/secure/:id` | Delete secure by id |
| `POST` | `/api/v1/backups/secure/:id/restore` | Restore restore |
| `POST` | `/api/v1/backups/secure/create` | Create create |
| `GET` | `/api/v1/backups/secure/history` | Get history history |
| `POST` | `/api/v1/backups/secure/verify` | Verify verify |
| `GET` | `/api/v1/enrich/:type/:value` | Get :type by value |
| `GET` | `/api/v1/entities/:type/:value/dossier` | Get dossier dossier |
| `POST` | `/api/v1/iocs/bulk/import` | Import import |
| `GET` | `/api/v1/iocs/export` | Get export export |
| `POST` | `/api/v1/iocs/quick-import` | Quick import quick import |
| `GET` | `/api/v1/log-sources/health` | Get health health |
| `POST` | `/api/v1/logs` | Create log |
| `POST` | `/api/v1/logs/ingest/batch` | Batch batch |
| `POST` | `/api/v1/metrics` | Create metric |
| `GET` | `/api/v1/offenses/:id/export` | Get export export |
| `POST` | `/api/v1/offenses/bulk/update` | Update update |
| `POST` | `/api/v1/response/block-ip` | Block ip block ip |
| `POST` | `/api/v1/response/isolate-host` | Isolate host isolate host |
| `POST` | `/api/v1/response/unblock-ip` | Unblock ip unblock ip |
| `POST` | `/api/v1/response/unwatch-user` | Unwatch user unwatch user |
| `POST` | `/api/v1/response/watch-user` | Watch user watch user |
| `GET` | `/api/v1/stats/engines` | Get engine engine |
| `GET` | `/api/v1/stats/ingestion` | Get ingestion ingestion |
| `GET` | `/api/v1/stats/pipeline` | Get pipeline pipeline |
| `POST` | `/api/v1/traces` | Create trace |

## vulnerabilities

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/vulnerabilities` | List vulnerabilities |
| `GET` | `/api/vulnerabilities/mirror` | What the manager's local vulnerability data holds: the OSV ecosystems in force, each archive's advisories, entries, age, mode and last error, whether a sync is running, a readiness verdict (is the starter set downloaded and current), for each kind of host the fleet runs whether its scans are answered locally or online and why, and the state of the NVD store behind Windows and macOS software findings |
| `POST` | `/api/vulnerabilities/mirror/sync` | Start a mirror sync now (admin): downloads or refreshes the archives for the ecosystems in force; answers 202 at once and 409 while one is running — progress and the outcome are on GET /api/vulnerabilities/mirror |
| `GET` | `/api/vulnerabilities/overview` | List overviews |
| `GET` | `/api/vulnerabilities/report` | List reports |
| `POST` | `/api/vulnerabilities/report` | Create report |

## webhooks

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/webhooks` | List webhooks |
| `POST` | `/api/webhooks` | Create webhook |
| `DELETE` | `/api/webhooks/:id` | Delete webhook by id |
| `GET` | `/api/webhooks/:id` | Get webhook by id |
| `PATCH` | `/api/webhooks/:id` | Update webhook |
| `GET` | `/api/webhooks/:id/logs` | Get log log |

## zero-trust

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/zero-trust/assess` | Create asses |
| `GET` | `/api/zero-trust/assessment` | List assessments |
| `GET` | `/api/zero-trust/gaps` | List gaps |
| `GET` | `/api/zero-trust/history` | List historys |
| `GET` | `/api/zero-trust/roadmap` | List roadmaps |
