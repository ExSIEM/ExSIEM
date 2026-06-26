# ExSIEM API Reference

> Version 2.3.1 · 872 endpoints · generated from the live route table.

Auth: session cookie (`POST /api/auth/login`) or `X-API-Key` header. All endpoints are JSON, rate-limited, audited, and tenant-isolated unless noted.

## Contents
- [_debug](#_debug) (1)
- [admin](#admin) (2)
- [agents](#agents) (6)
- [ai](#ai) (17)
- [ai-analyses](#ai-analyses) (2)
- [ai-analyst](#ai-analyst) (2)
- [ai-cache-stats](#ai-cache-stats) (1)
- [ai-model-status](#ai-model-status) (1)
- [ai-models](#ai-models) (4)
- [alerts](#alerts) (6)
- [api-keys](#api-keys) (3)
- [artifacts](#artifacts) (1)
- [assets](#assets) (3)
- [attack-chains](#attack-chains) (5)
- [attack-paths](#attack-paths) (5)
- [audit-events](#audit-events) (1)
- [auth](#auth) (22)
- [backup](#backup) (1)
- [backups](#backups) (7)
- [billing](#billing) (4)
- [bindplane](#bindplane) (1)
- [blade](#blade) (1)
- [branding](#branding) (2)
- [breach-assessments](#breach-assessments) (6)
- [breach-likelihood](#breach-likelihood) (3)
- [calculated-roi-metrics](#calculated-roi-metrics) (1)
- [cases](#cases) (13)
- [causality](#causality) (2)
- [chart](#chart) (1)
- [clickhouse](#clickhouse) (1)
- [cluster](#cluster) (7)
- [community](#community) (10)
- [compliance](#compliance) (6)
- [correlation-rules](#correlation-rules) (2)
- [cost-metrics](#cost-metrics) (2)
- [credential-breaches](#credential-breaches) (3)
- [credential-monitoring](#credential-monitoring) (5)
- [custom-dashboards](#custom-dashboards) (13)
- [custom-parsers](#custom-parsers) (7)
- [dark-web-mentions](#dark-web-mentions) (3)
- [dashboard](#dashboard) (2)
- [dashboard-data](#dashboard-data) (3)
- [dashboard-stats,](#dashboard-stats,) (1)
- [dashboard-widgets](#dashboard-widgets) (2)
- [dashboards](#dashboards) (2)
- [data-export](#data-export) (8)
- [data-fields](#data-fields) (1)
- [deception](#deception) (10)
- [demo](#demo) (1)
- [detection-rules](#detection-rules) (7)
- [edr-collectors](#edr-collectors) (9)
- [enrich](#enrich) (2)
- [enterprise](#enterprise) (16)
- [entities](#entities) (1)
- [entity-profiles](#entity-profiles) (5)
- [entity-profiling](#entity-profiling) (3)
- [entity-profiling-configs](#entity-profiling-configs) (4)
- [executive](#executive) (2)
- [exports](#exports) (1)
- [exql](#exql) (5)
- [federated](#federated) (7)
- [files](#files) (2)
- [fleet](#fleet) (6)
- [fluentbit](#fluentbit) (1)
- [gate-rules](#gate-rules) (4)
- [health](#health) (1)
- [hunts](#hunts) (6)
- [insights](#insights) (1)
- [integration](#integration) (1)
- [integrations](#integrations) (9)
- [investigate](#investigate) (4)
- [ioc](#ioc) (3)
- [ioc-entries](#ioc-entries) (1)
- [iocs](#iocs) (9)
- [ip-access-rules](#ip-access-rules) (4)
- [ldap](#ldap) (4)
- [license](#license) (2)
- [liveness](#liveness) (1)
- [log-search](#log-search) (1)
- [log-sources](#log-sources) (1)
- [logs](#logs) (19)
- [maintenance-alerts](#maintenance-alerts) (5)
- [meta](#meta) (1)
- [metrics](#metrics) (3)
- [misp-configs](#misp-configs) (10)
- [mitre-coverage](#mitre-coverage) (3)
- [mobile](#mobile) (11)
- [netflow](#netflow) (6)
- [network](#network) (3)
- [network-assets](#network-assets) (5)
- [network-assets,](#network-assets,) (1)
- [network-segments](#network-segments) (5)
- [note-attachments](#note-attachments) (3)
- [notification-channels](#notification-channels) (5)
- [notifications](#notifications) (1)
- [objects](#objects) (1)
- [offense-artifacts](#offense-artifacts) (4)
- [offense-notes](#offense-notes) (5)
- [offenses](#offenses) (25)
- [onboarding](#onboarding) (2)
- [ori](#ori) (8)
- [parsers](#parsers) (1)
- [performance](#performance) (6)
- [playbooks](#playbooks) (6)
- [purple-team](#purple-team) (6)
- [push](#push) (4)
- [readiness](#readiness) (1)
- [reference-sets](#reference-sets) (2)
- [report-templates](#report-templates) (4)
- [reports](#reports) (7)
- [reputation](#reputation) (2)
- [response](#response) (5)
- [retention-policies](#retention-policies) (7)
- [roles](#roles) (5)
- [saved-searches](#saved-searches) (7)
- [scheduled-reports](#scheduled-reports) (5)
- [security](#security) (13)
- [security-brief](#security-brief) (1)
- [security-logs](#security-logs) (1)
- [siem](#siem) (98)
- [sla-configs](#sla-configs) (1)
- [soar](#soar) (22)
- [soc](#soc) (22)
- [soc-metrics](#soc-metrics) (7)
- [source-health](#source-health) (1)
- [stats](#stats) (3)
- [storage](#storage) (15)
- [storage-info](#storage-info) (1)
- [stream](#stream) (2)
- [supply-chain](#supply-chain) (8)
- [support](#support) (2)
- [system](#system) (12)
- [system-security](#system-security) (4)
- [system-status,](#system-status,) (1)
- [tenants](#tenants) (7)
- [themes](#themes) (4)
- [threat-actors](#threat-actors) (3)
- [threat-hunts](#threat-hunts) (13)
- [threat-intel](#threat-intel) (4)
- [threat-value-estimates](#threat-value-estimates) (2)
- [timescaledb](#timescaledb) (1)
- [ueba](#ueba) (18)
- [user](#user) (1)
- [users](#users) (9)
- [v1](#v1) (56)
- [webhooks](#webhooks) (5)
- [zero-trust](#zero-trust) (5)

## _debug

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/_debug/parse-log` | Create parse log |

## admin

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/admin/mfa-policy` | List mfa policys |
| `POST` | `/api/admin/mfa-policy` | Create mfa policy |

## agents

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/agents` | List agents |
| `POST` | `/api/agents` | Create agent |
| `GET` | `/api/agents/:id` | Get agent by id |
| `POST` | `/api/agents/:id/revoke` | Revoke revoke |
| `POST` | `/api/agents/logs` | Create log |
| `GET` | `/api/agents/recent-logs` | List recent logs |

## ai

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ai/access-matrix` | List access matrixs |
| `GET` | `/api/ai/discover-local` | List discover locals |
| `GET` | `/api/ai/harness/config` | Get config config |
| `POST` | `/api/ai/harness/feedback` | Feedback feedback |
| `GET` | `/api/ai/harness/feedback/stats` | Get stat stat |
| `GET` | `/api/ai/harness/hardware` | Get hardware hardware |
| `GET` | `/api/ai/harness/inferences` | Get inference inference |
| `GET` | `/api/ai/harness/metrics` | AI harness 24h metrics (inferences, escalations, self-heal recoveries) |
| `GET` | `/api/ai/harness/recommendations` | Get recommendation recommendation |
| `PATCH` | `/api/ai/harness/recommendations/:id` | Update recommendation |
| `POST` | `/api/ai/harness/recommendations/:id/apply` | Apply apply |
| `POST` | `/api/ai/harness/route` | Route route |
| `GET` | `/api/ai/network-hierarchy` | List network hierarchys |
| `GET` | `/api/ai/offense-notes` | List offense notes |
| `POST` | `/api/ai/ollama-discover` | Create ollama discover |
| `POST` | `/api/ai/probe-endpoint` | Create probe endpoint |
| `GET` | `/api/ai/stats` | List stats |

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
| `PATCH` | `/api/ai-models/:id` | Update ai model |
| `POST` | `/api/ai-models/:id/test` | Test test |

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

## artifacts

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/artifacts/cross-case/:value` | Get cross case by value |

## assets

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/assets/:id/risk-score` | Get risk score risk score |
| `POST` | `/api/assets/bulk-import` | Create bulk import |
| `GET` | `/api/assets/risk-summary` | List risk summarys |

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
| `GET` | `/api/auth/mfa-status,/api/auth/mfa/status` | Get statu statu |
| `POST` | `/api/auth/register` | Create the first admin account (bootstrap) |
| `GET` | `/api/auth/saml` | List samls |
| `POST` | `/api/auth/saml/callback` | Callback callback |
| `GET` | `/api/auth/saml/config` | Get config config |
| `POST` | `/api/auth/saml/config` | Config config |
| `GET` | `/api/auth/saml/metadata` | Get metadata metadata |
| `GET` | `/api/auth/setup-status,/api/setup/status` | Get statu statu |
| `GET` | `/api/auth/user` | Get the current authenticated user |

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
| `POST` | `/api/backups/secure/create` | Create create |
| `GET` | `/api/backups/secure/history` | Get history history |
| `POST` | `/api/backups/secure/verify` | Verify verify |

## billing

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/billing/info` | List infos |
| `GET` | `/api/billing/invoices` | List invoices |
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
| `GET` | `/api/cases/:id` | Get case by id |
| `PATCH` | `/api/cases/:id` | Update case |
| `GET` | `/api/cases/:id/activities` | Get activitie activitie |
| `POST` | `/api/cases/:id/activities` | Activitie activitie |
| `POST` | `/api/cases/:id/assign` | Assign assign |
| `GET` | `/api/cases/:id/evidence` | Get evidence evidence |
| `POST` | `/api/cases/:id/evidence` | Evidence evidence |
| `DELETE` | `/api/cases/:id/evidence/:evidenceId` | Delete evidence by evidenceId |
| `POST` | `/api/cases/:id/link-offense` | Link offense link offense |
| `GET` | `/api/cases/stats/summary` | Get summary summary |

## causality

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/causality/analyze` | Create analyze |
| `POST` | `/api/causality/offense/:offenseId` | Create offense |

## chart

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/chart/cost-reduction` | List cost reductions |

## clickhouse

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/clickhouse/status` | List status |

## cluster

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/cluster/ai-pool` | List ai pools |
| `POST` | `/api/cluster/logs/forward` | Forward forward |
| `GET` | `/api/cluster/nodes` | List nodes |
| `DELETE` | `/api/cluster/nodes/:id` | Delete node by id |
| `POST` | `/api/cluster/nodes/heartbeat` | Heartbeat heartbeat |
| `POST` | `/api/cluster/nodes/register` | Register register |
| `GET` | `/api/cluster/status,/api/system/cluster-status` | Get cluster statu cluster statu |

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

## correlation-rules

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/correlation-rules/:id/backtest` | Backtest backtest |
| `GET` | `/api/correlation-rules/:id/stats` | Get stat stat |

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
| `PATCH` | `/api/credential-breaches/:id` | Update credential breache |

## credential-monitoring

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/credential-monitoring/domains` | List domains |
| `POST` | `/api/credential-monitoring/domains` | Create domain |
| `DELETE` | `/api/credential-monitoring/domains/:id` | Delete domain by id |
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
| `GET` | `/api/custom-parsers/stats` | List stats |
| `POST` | `/api/custom-parsers/test` | Create test |

## dark-web-mentions

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dark-web-mentions` | List dark web mentions |
| `POST` | `/api/dark-web-mentions` | Create dark web mention |
| `PATCH` | `/api/dark-web-mentions/:id` | Update dark web mention |

## dashboard

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dashboard/live-stats` | List live stats |
| `GET` | `/api/dashboard/metrics` | List metrics |

## dashboard-data

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dashboard-data/ai-insights` | List ai insights |
| `GET` | `/api/dashboard-data/security-logs` | List security logs |
| `GET` | `/api/dashboard-data/system-metrics` | List system metrics |

## dashboard-stats,

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dashboard-stats,/api/dashboard/stats` | Get stat stat |

## dashboard-widgets

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/dashboard-widgets/:id` | Delete dashboard widget by id |
| `PUT` | `/api/dashboard-widgets/:id` | Update dashboard widget |

## dashboards

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dashboards/distinct` | List distincts |
| `GET` | `/api/dashboards/top` | List tops |

## data-export

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/data-export/hec/config` | Get config config |
| `POST` | `/api/data-export/hec/config` | Config config |
| `POST` | `/api/data-export/hec/test` | Test test |
| `GET` | `/api/data-export/webhooks` | List webhooks |
| `POST` | `/api/data-export/webhooks` | Create webhook |
| `DELETE` | `/api/data-export/webhooks/:id` | Delete webhook by id |
| `PUT` | `/api/data-export/webhooks/:id` | Update webhook |
| `POST` | `/api/data-export/webhooks/:id/test` | Test test |

## data-fields

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/data-fields` | List data fields |

## deception

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/deception/attacker-intel` | List attacker intels |
| `GET` | `/api/deception/events` | List events |
| `GET` | `/api/deception/honey-tokens` | List honey tokens |
| `POST` | `/api/deception/honey-tokens` | Create honey token |
| `GET` | `/api/deception/honeypots` | List honeypots |
| `POST` | `/api/deception/honeypots` | Create honeypot |
| `DELETE` | `/api/deception/honeypots/:id` | Delete honeypot by id |
| `PATCH` | `/api/deception/honeypots/:id` | Update honeypot |
| `GET` | `/api/deception/stats` | List stats |
| `POST` | `/api/deception/test/:id` | Create test |

## demo

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/demo/seed` | Create seed |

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

## executive

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/executive/report` | List reports |
| `GET` | `/api/executive/risk-summary` | List risk summarys |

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

## files

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/files` | List files |
| `POST` | `/api/files/upload` | Create upload |

## fleet

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/fleet/alerts` | List alerts |
| `GET` | `/api/fleet/eps-trend` | List eps trends |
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
| `PUT` | `/api/gate-rules/:id` | Update gate rule |

## health

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/health` | Liveness/readiness probe (no auth) |

## hunts

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/hunts` | List hunts |
| `POST` | `/api/hunts` | Create hunt |
| `DELETE` | `/api/hunts/:id` | Delete hunt by id |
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
| `GET` | `/api/integrations/` | List integrations |
| `POST` | `/api/integrations/` | Create integration |
| `DELETE` | `/api/integrations/:id` | Delete integration by id |
| `GET` | `/api/integrations/:id` | Get integration by id |
| `PATCH` | `/api/integrations/:id` | Update integration |
| `POST` | `/api/integrations/:id/test` | Test test |
| `POST` | `/api/integrations/:id/toggle` | Toggle toggle |
| `POST` | `/api/integrations/broadcast` | Create broadcast |
| `GET` | `/api/integrations/providers/available` | Get available available |

## investigate

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/investigate/alert/:alertId` | Create alert |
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
| `GET` | `/api/iocs/export` | List exports |
| `POST` | `/api/iocs/quick-import` | Create quick import |

## ip-access-rules

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ip-access-rules` | List ip access rules |
| `POST` | `/api/ip-access-rules` | Create ip access rule |
| `DELETE` | `/api/ip-access-rules/:id` | Delete ip access rule by id |
| `PATCH` | `/api/ip-access-rules/:id` | Update ip access rule |

## ldap

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ldap/config` | List configs |
| `PUT` | `/api/ldap/config` | Update config |
| `POST` | `/api/ldap/sync` | Create sync |
| `POST` | `/api/ldap/test` | Create test |

## license

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/license/activate` | Create activate |
| `GET` | `/api/license/status` | List status |

## liveness

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/liveness` | List liveness |

## log-search

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/log-search` | Create log search |

## log-sources

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/log-sources/health` | List healths |

## logs

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/logs/ai-search` | Create ai search |
| `GET` | `/api/logs/analytics` | List analytics |
| `POST` | `/api/logs/archive` | Create archive |
| `POST` | `/api/logs/cleanup` | Create cleanup |
| `GET` | `/api/logs/disk-usage` | List disk usages |
| `POST` | `/api/logs/emergency-cleanup` | Create emergency cleanup |
| `GET` | `/api/logs/export` | List exports |
| `POST` | `/api/logs/exql` | Create exql |
| `GET` | `/api/logs/health` | List healths |
| `POST` | `/api/logs/identify` | Create identify |
| `POST` | `/api/logs/ingest` | Create ingest |
| `POST` | `/api/logs/ingest/batch` | Batch batch |
| `GET` | `/api/logs/live` | List lives |
| `GET` | `/api/logs/live/stats` | Get stat stat |
| `GET` | `/api/logs/management` | List managements |
| `POST` | `/api/logs/normalize-auto,/api/siem/logs/ingest` | Ingest ingest |
| `POST` | `/api/logs/search` | Create search |
| `GET` | `/api/logs/statistics` | List statistics |
| `POST` | `/api/logs/verify-integrity` | Create verify integrity |

## maintenance-alerts

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/maintenance-alerts` | List maintenance alerts |
| `POST` | `/api/maintenance-alerts/:id/ack` | Ack ack |
| `GET` | `/api/maintenance-alerts/config` | List configs |
| `PUT` | `/api/maintenance-alerts/config/:key` | Update config |
| `POST` | `/api/maintenance-alerts/run` | Create run |

## meta

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/meta/routes` | List every API route the server serves (admin) |

## metrics

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/metrics` | List metrics |
| `GET` | `/api/metrics/eps` | List eps |
| `GET` | `/api/metrics/sources` | List sources |

## misp-configs

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/misp-configs` | List misp configs |
| `POST` | `/api/misp-configs` | Create misp config |
| `DELETE` | `/api/misp-configs/:id` | Delete misp config by id |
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

## mobile

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/mobile/alerts` | List alerts |
| `PATCH` | `/api/mobile/alerts/:id/acknowledge` | Update acknowledge |
| `GET` | `/api/mobile/dashboard` | List dashboards |
| `POST` | `/api/mobile/device-register` | Create device register |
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
| `GET` | `/api/network/baseline/:ip` | Get baseline by ip |
| `GET` | `/api/network/top-ips` | List top ips |

## network-assets

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/network-assets` | List network assets |
| `DELETE` | `/api/network-assets/:id` | Delete network asset by id |
| `PATCH` | `/api/network-assets/:id` | Update network asset |
| `POST` | `/api/network-assets/discover` | Create discover |
| `POST` | `/api/network-assets/import-csv` | Create import csv |

## network-assets,

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/network-assets,/api/network/assets` | Asset asset |

## network-segments

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/network-segments` | List network segments |
| `POST` | `/api/network-segments` | Create network segment |
| `DELETE` | `/api/network-segments/:id` | Delete network segment by id |
| `PATCH` | `/api/network-segments/:id` | Update network segment |
| `POST` | `/api/network-segments/import-csv` | Create import csv |

## note-attachments

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/note-attachments/:id` | Delete note attachment by id |
| `GET` | `/api/note-attachments/:id` | Get note attachment by id |
| `GET` | `/api/note-attachments/:id/download` | Get download download |

## notification-channels

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/notification-channels` | List notification channels |
| `POST` | `/api/notification-channels` | Create notification channel |
| `DELETE` | `/api/notification-channels/:id` | Delete notification channel by id |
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
| `GET` | `/api/offenses/:id/narrative` | Get narrative narrative |
| `POST` | `/api/offenses/:id/narrative` | Narrative narrative |
| `DELETE` | `/api/offenses/:id/tags` | Delete tag |
| `GET` | `/api/offenses/:id/tags` | Get tag tag |
| `POST` | `/api/offenses/:id/tags` | Tag tag |
| `GET` | `/api/offenses/:offenseId/activities` | Get activitie activitie |
| `POST` | `/api/offenses/:offenseId/ai-summary` | Ai summary ai summary |
| `GET` | `/api/offenses/:offenseId/artifacts` | Get artifact artifact |
| `GET` | `/api/offenses/:offenseId/attachments` | Get attachment attachment |
| `GET` | `/api/offenses/:offenseId/logs` | Get log log |
| `GET` | `/api/offenses/:offenseId/notes` | Get note note |
| `POST` | `/api/offenses/:offenseId/notes` | Note note |
| `GET` | `/api/offenses/:offenseId/timeline` | Get timeline timeline |
| `POST` | `/api/offenses/bulk/acknowledge` | Acknowledge acknowledge |
| `POST` | `/api/offenses/bulk/close` | Close close |
| `POST` | `/api/offenses/bulk/update` | Update update |

## onboarding

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/onboarding/complete-step` | Create complete step |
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

## report-templates

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/report-templates` | List report templates |
| `POST` | `/api/report-templates` | Create report template |
| `DELETE` | `/api/report-templates/:id` | Delete report template by id |
| `PATCH` | `/api/report-templates/:id` | Update report template |

## reports

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/reports` | List reports |
| `GET` | `/api/reports/:id` | Get report by id |
| `GET` | `/api/reports/:id/download:ext(.csv|.json)?` | Get download:ext(.csv|.json)? download:ext(.csv|.json)? |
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
| `PATCH` | `/api/saved-searches/:id` | Update saved searche |
| `GET` | `/api/saved-searches/:id/cached` | Get cached cached |
| `GET` | `/api/saved-searches/:id/history` | Get history history |
| `POST` | `/api/saved-searches/:id/run` | Run run |

## scheduled-reports

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/scheduled-reports` | List scheduled reports |
| `POST` | `/api/scheduled-reports` | Create scheduled report |
| `DELETE` | `/api/scheduled-reports/:id` | Delete scheduled report by id |
| `PUT` | `/api/scheduled-reports/:id` | Update scheduled report |
| `POST` | `/api/scheduled-reports/:id/run-now` | Run now run now |

## security

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/security/audit-events` | List audit events |
| `GET` | `/api/security/audit-events/count` | Get count count |
| `GET` | `/api/security/audit-events/summary` | Get summary summary |
| `GET` | `/api/security/dashboard-summary` | List dashboard summarys |
| `GET` | `/api/security/lockouts` | List lockouts |
| `POST` | `/api/security/lockouts/:userId/unlock` | Unlock unlock |
| `GET` | `/api/security/login-events` | List login events |
| `GET` | `/api/security/login-events/count` | Get count count |
| `GET` | `/api/security/login-events/my-history` | Get my history my history |
| `POST` | `/api/security/sessions/:sessionId/revoke` | Revoke revoke |
| `GET` | `/api/security/sessions/active` | Get active active |
| `POST` | `/api/security/sessions/revoke-all` | Revoke all revoke all |
| `GET` | `/api/security/sessions/tenant` | Get tenant tenant |

## security-brief

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/security-brief` | List security briefs |

## security-logs

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/security-logs` | List security logs |

## siem

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/siem/ai-log-search` | Create ai log search |
| `GET` | `/api/siem/ai-models` | List ai models |
| `POST` | `/api/siem/ai-models/:id/test` | Test test |
| `GET` | `/api/siem/ai-task-assignments` | List ai task assignments |
| `POST` | `/api/siem/ai-task-assignments` | Create ai task assignment |
| `DELETE` | `/api/siem/ai-task-assignments/:id` | Delete ai task assignment by id |
| `PATCH` | `/api/siem/ai-task-assignments/:id` | Update ai task assignment |
| `POST` | `/api/siem/ai-task-assignments/:taskType/test` | Test test |
| `GET` | `/api/siem/ai-task-types` | List ai task types |
| `GET` | `/api/siem/ai-token-budget` | List ai token budgets |
| `PUT` | `/api/siem/ai-token-budget` | Update ai token budget |
| `GET` | `/api/siem/alerts` | List alerts |
| `POST` | `/api/siem/alerts` | Create alert |
| `GET` | `/api/siem/alerts/:id` | Get alert by id |
| `PATCH` | `/api/siem/alerts/:id` | Update alert |
| `POST` | `/api/siem/alerts/:id/acknowledge` | Acknowledge acknowledge |
| `POST` | `/api/siem/alerts/:id/escalate` | Escalate escalate |
| `POST` | `/api/siem/alerts/:id/feedback` | Feedback feedback |
| `GET` | `/api/siem/alerts/:id/notes` | Get note note |
| `POST` | `/api/siem/alerts/:id/notes` | Note note |
| `POST` | `/api/siem/alerts/:id/resolve` | Resolve resolve |
| `GET` | `/api/siem/alerts/clustered` | Get clustered clustered |
| `GET` | `/api/siem/alerts/sla/breaches` | Get breache breache |
| `GET` | `/api/siem/alerts/sla/metrics` | Get metric metric |
| `GET` | `/api/siem/alerts/stats/summary` | Get summary summary |
| `GET` | `/api/siem/compliance-frameworks` | List compliance frameworks |
| `GET` | `/api/siem/compliance-frameworks/:framework/controls` | Get control control |
| `GET` | `/api/siem/compliance-reports` | List compliance reports |
| `POST` | `/api/siem/compliance-reports` | Create compliance report |
| `POST` | `/api/siem/compliance-reports/:id/generate` | Generate generate |
| `GET` | `/api/siem/compliance-reports/:id/runs` | Get run run |
| `POST` | `/api/siem/compliance-reports/from-template` | From template from template |
| `POST` | `/api/siem/compliance/report` | Report report |
| `GET` | `/api/siem/correlation-rules` | List correlation rules |
| `POST` | `/api/siem/correlation-rules` | Create correlation rule |
| `DELETE` | `/api/siem/correlation-rules/:id` | Delete correlation rule by id |
| `PATCH` | `/api/siem/correlation-rules/:id` | Update correlation rule |
| `POST` | `/api/siem/correlation-rules/:id/backtest` | Backtest backtest |
| `GET` | `/api/siem/correlation-rules/:id/stats` | Get stat stat |
| `POST` | `/api/siem/correlation-rules/:id/suppress` | Suppres suppres |
| `POST` | `/api/siem/correlation-rules/:id/test` | Test test |
| `POST` | `/api/siem/correlation-rules/ai-generate` | Ai generate ai generate |
| `GET` | `/api/siem/correlation-rules/noisy` | Get noisy noisy |
| `GET` | `/api/siem/correlation-rules/stats` | Get stat stat |
| `GET` | `/api/siem/dashboard/summary` | Get summary summary |
| `GET` | `/api/siem/data-fields` | List data fields |
| `POST` | `/api/siem/data-fields` | Create data field |
| `DELETE` | `/api/siem/data-fields/:id` | Delete data field by id |
| `GET` | `/api/siem/data-fields/:id` | Get data field by id |
| `PATCH` | `/api/siem/data-fields/:id` | Update data field |
| `GET` | `/api/siem/data-fields/categories/summary` | Get summary summary |
| `POST` | `/api/siem/data-fields/seed` | Seed seed |
| `POST` | `/api/siem/detection-rules/test-match` | Test match test match |
| `GET` | `/api/siem/integration-providers` | List integration providers |
| `GET` | `/api/siem/integrations` | List integrations |
| `POST` | `/api/siem/integrations` | Create integration |
| `DELETE` | `/api/siem/integrations/:id` | Delete integration by id |
| `PATCH` | `/api/siem/integrations/:id` | Update integration |
| `POST` | `/api/siem/integrations/:id/test` | Test test |
| `POST` | `/api/siem/integrations/from-provider` | From provider from provider |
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
| `POST` | `/api/siem/log-sources/validate-endpoint` | Validate endpoint validate endpoint |
| `GET` | `/api/siem/logs` | Search/filter security logs (superadmin: all tenants; ?tenantId to scope) |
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
| `POST` | `/api/siem/sigma/import` | Import import |
| `POST` | `/api/siem/sigma/preview` | Preview preview |
| `GET` | `/api/siem/sigma/rules` | Get rule rule |
| `DELETE` | `/api/siem/sigma/rules/:id` | Delete rule by id |
| `GET` | `/api/siem/sla-configs` | List sla configs |
| `POST` | `/api/siem/sla-configs` | Create sla config |
| `DELETE` | `/api/siem/sla-configs/:id` | Delete sla config by id |
| `GET` | `/api/siem/sla-metrics` | List sla metrics |
| `GET` | `/api/siem/storage-backends` | List storage backends |
| `GET` | `/api/siem/suppression-rules` | List suppression rules |
| `POST` | `/api/siem/suppression-rules` | Create suppression rule |
| `DELETE` | `/api/siem/suppression-rules/:id` | Delete suppression rule by id |
| `POST` | `/api/siem/suppression-rules/suggest` | Suggest suggest |
| `GET` | `/api/siem/system-health` | List system healths |

## sla-configs

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/sla-configs` | List sla configs |

## soar

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/soar/action-playbooks` | List action playbooks |
| `GET` | `/api/soar/actions` | List actions |
| `POST` | `/api/soar/check-triggers` | Create check trigger |
| `POST` | `/api/soar/execute` | Create execute |
| `GET` | `/api/soar/executions` | List executions |
| `GET` | `/api/soar/executions/:id` | Get execution by id |
| `PATCH` | `/api/soar/executions/:id` | Update execution |
| `GET` | `/api/soar/metrics` | List metrics |
| `GET` | `/api/soar/playbooks` | List playbooks |
| `POST` | `/api/soar/playbooks` | Create playbook |
| `DELETE` | `/api/soar/playbooks/:id` | Delete playbook by id |
| `GET` | `/api/soar/playbooks/:id` | Get playbook by id |
| `PATCH` | `/api/soar/playbooks/:id` | Update playbook |
| `POST` | `/api/soar/playbooks/:id/execute` | Execute execute |
| `GET` | `/api/soar/playbooks/:id/export` | Get export export |
| `GET` | `/api/soar/playbooks/:id/steps` | Get step step |
| `POST` | `/api/soar/playbooks/:id/steps` | Step step |
| `DELETE` | `/api/soar/playbooks/:id/steps/:stepId` | Delete step by stepId |
| `PATCH` | `/api/soar/playbooks/:id/steps/:stepId` | Update step |
| `POST` | `/api/soar/playbooks/:id/test` | Test test |
| `POST` | `/api/soar/playbooks/import` | Import import |
| `GET` | `/api/soar/templates` | List templates |

## soc

| Method | Path | Description |
|--------|------|-------------|
| `DELETE` | `/api/soc/backups/secure/:id` | Delete secure by id |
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
| `GET` | `/api/supply-chain/risks,/api/supply-chain/vendors` | Get vendor vendor |
| `PATCH` | `/api/supply-chain/risks/:id` | Update risk |
| `POST` | `/api/supply-chain/scan` | Create scan |
| `GET` | `/api/supply-chain/scan-history` | List scan historys |
| `GET` | `/api/supply-chain/stats` | List stats |

## support

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/support/register` | Create register |
| `GET` | `/api/support/status` | List status |

## system

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/system/cluster-update` | Create cluster update |
| `GET` | `/api/system/gate-stats` | List gate stats |
| `GET` | `/api/system/hardware` | List hardwares |
| `GET` | `/api/system/performance` | List performances |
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
| `PATCH` | `/api/system-security/:id` | Update system security |
| `POST` | `/api/system-security/lockdown` | Create lockdown |
| `POST` | `/api/system-security/unlock` | Create unlock |

## system-status,

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/system-status,/api/system/status` | Get statu statu |

## tenants

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/tenants` | List tenants |
| `POST` | `/api/tenants` | Create tenant |
| `GET` | `/api/tenants/:id` | Get tenant by id |
| `PATCH` | `/api/tenants/:id` | Update tenant |
| `GET` | `/api/tenants/current` | List currents |
| `PATCH` | `/api/tenants/current` | Update current |
| `GET` | `/api/tenants/health` | List healths |

## themes

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/themes` | List themes |
| `POST` | `/api/themes` | Create theme |
| `DELETE` | `/api/themes/:id` | Delete theme by id |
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

## threat-intel

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-intel/feeds` | List feeds |
| `POST` | `/api/threat-intel/feeds` | Create feed |
| `DELETE` | `/api/threat-intel/feeds/:id` | Delete feed by id |
| `POST` | `/api/threat-intel/poll` | Create poll |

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
| `PATCH` | `/api/ueba/anomalies/:id` | Update anomalie |
| `POST` | `/api/ueba/anomalies/:id/feedback` | Feedback feedback |
| `POST` | `/api/ueba/anomalies/:id/triage` | Triage triage |
| `GET` | `/api/ueba/detector-tuning` | List detector tunings |
| `GET` | `/api/ueba/entity-timeline/:entityId` | Get entity timeline by entityId |
| `GET` | `/api/ueba/peer-comparison/:userId` | Get peer comparison by userId |
| `GET` | `/api/ueba/risk-rules` | List risk rules |
| `POST` | `/api/ueba/risk-rules` | Create risk rule |
| `DELETE` | `/api/ueba/risk-rules/:id` | Delete risk rule by id |
| `PATCH` | `/api/ueba/risk-rules/:id` | Update risk rule |
| `GET` | `/api/ueba/stats` | List stats |
| `POST` | `/api/ueba/user-profiles` | Create user profile |
| `GET` | `/api/ueba/user-profiles,/api/ueba/profiles` | Get profile profile |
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
| `PATCH` | `/api/users/:id` | Update user |
| `GET` | `/api/users/:id/model-access` | Get model acces model acces |
| `PUT` | `/api/users/:id/model-access` | Update model acces |
| `POST` | `/api/users/:id/reset-password` | Reset password reset password |
| `GET` | `/api/users/:id/task-access` | Get task acces task acces |
| `PUT` | `/api/users/:id/task-access` | Update task acces |

## v1

| Method | Path | Description |
|--------|------|-------------|
| `ACL` | `/api/v1/admin/export` | ACL /api/v1/admin/export |
| `BIND` | `/api/v1/admin/export` | BIND /api/v1/admin/export |
| `CHECKOUT` | `/api/v1/admin/export` | CHECKOUT /api/v1/admin/export |
| `CONNECT` | `/api/v1/admin/export` | CONNECT /api/v1/admin/export |
| `COPY` | `/api/v1/admin/export` | COPY /api/v1/admin/export |
| `DELETE` | `/api/v1/admin/export` | Delete export |
| `GET` | `/api/v1/admin/export` | Get export export |
| `HEAD` | `/api/v1/admin/export` | HEAD /api/v1/admin/export |
| `LINK` | `/api/v1/admin/export` | LINK /api/v1/admin/export |
| `LOCK` | `/api/v1/admin/export` | LOCK /api/v1/admin/export |
| `M-SEARCH` | `/api/v1/admin/export` | M-SEARCH /api/v1/admin/export |
| `MERGE` | `/api/v1/admin/export` | MERGE /api/v1/admin/export |
| `MKACTIVITY` | `/api/v1/admin/export` | MKACTIVITY /api/v1/admin/export |
| `MKCALENDAR` | `/api/v1/admin/export` | MKCALENDAR /api/v1/admin/export |
| `MKCOL` | `/api/v1/admin/export` | MKCOL /api/v1/admin/export |
| `MOVE` | `/api/v1/admin/export` | MOVE /api/v1/admin/export |
| `NOTIFY` | `/api/v1/admin/export` | NOTIFY /api/v1/admin/export |
| `OPTIONS` | `/api/v1/admin/export` | OPTIONS /api/v1/admin/export |
| `PATCH` | `/api/v1/admin/export` | Update export |
| `POST` | `/api/v1/admin/export` | Export export |
| `PROPFIND` | `/api/v1/admin/export` | PROPFIND /api/v1/admin/export |
| `PROPPATCH` | `/api/v1/admin/export` | PROPPATCH /api/v1/admin/export |
| `PURGE` | `/api/v1/admin/export` | PURGE /api/v1/admin/export |
| `PUT` | `/api/v1/admin/export` | Update export |
| `QUERY` | `/api/v1/admin/export` | QUERY /api/v1/admin/export |
| `REBIND` | `/api/v1/admin/export` | REBIND /api/v1/admin/export |
| `REPORT` | `/api/v1/admin/export` | REPORT /api/v1/admin/export |
| `SEARCH` | `/api/v1/admin/export` | SEARCH /api/v1/admin/export |
| `SOURCE` | `/api/v1/admin/export` | SOURCE /api/v1/admin/export |
| `SUBSCRIBE` | `/api/v1/admin/export` | SUBSCRIBE /api/v1/admin/export |
| `TRACE` | `/api/v1/admin/export` | TRACE /api/v1/admin/export |
| `UNBIND` | `/api/v1/admin/export` | UNBIND /api/v1/admin/export |
| `UNLINK` | `/api/v1/admin/export` | UNLINK /api/v1/admin/export |
| `UNLOCK` | `/api/v1/admin/export` | UNLOCK /api/v1/admin/export |
| `UNSUBSCRIBE` | `/api/v1/admin/export` | UNSUBSCRIBE /api/v1/admin/export |
| `DELETE` | `/api/v1/backups/secure/:id` | Delete secure by id |
| `POST` | `/api/v1/backups/secure/create` | Create create |
| `GET` | `/api/v1/backups/secure/history` | Get history history |
| `POST` | `/api/v1/backups/secure/verify` | Verify verify |
| `GET` | `/api/v1/enrich/:type/:value` | Get :type by value |
| `GET` | `/api/v1/entities/:type/:value/dossier` | Get dossier dossier |
| `POST` | `/api/v1/iocs/bulk/import` | Import import |
| `GET` | `/api/v1/iocs/export` | Get export export |
| `POST` | `/api/v1/iocs/quick-import` | Quick import quick import |
| `GET` | `/api/v1/log-sources/health` | Get health health |
| `POST` | `/api/v1/logs/ingest/batch` | Batch batch |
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

## webhooks

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/webhooks` | List webhooks |
| `POST` | `/api/webhooks` | Create webhook |
| `DELETE` | `/api/webhooks/:id` | Delete webhook by id |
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
