# API coverage backlog

> Generated from the live route inventory. These resources support PATCH/PUT/DELETE
> by id but have no single-item GET, so editing UIs fetch the full list and filter
> client-side. Add GET /:id incrementally, each with tenant-scoping and secret
> masking (per-resource security review). Four were added in 2.3.1
> (correlation-rules, sla-configs, suppression-rules, ai-task-assignments).

| Resource | Existing item methods | Notes |
|----------|----------------------|-------|
| `/api/ai-models/:id` | PATCH |  |
| `/api/api-keys/:id` | DELETE |  |
| `/api/backups/secure/:id` | DELETE |  |
| `/api/cluster/nodes/:id` | DELETE |  |
| `/api/credential-breaches/:id` | PATCH |  |
| `/api/credential-monitoring/domains/:id` | DELETE, PATCH | ⚠️ mask secrets/credentials |
| `/api/dark-web-mentions/:id` | PATCH |  |
| `/api/dashboard-widgets/:id` | DELETE, PUT |  |
| `/api/data-export/webhooks/:id` | DELETE, PUT | ⚠️ mask secrets/credentials |
| `/api/deception/honeypots/:id` | DELETE, PATCH |  |
| `/api/entity-profiling-configs/:id` | DELETE, PATCH |  |
| `/api/exql/learned/:id` | DELETE |  |
| `/api/federated/instances/:id` | DELETE, PATCH | ⚠️ mask secrets/credentials |
| `/api/gate-rules/:id` | DELETE, PUT |  |
| `/api/hunts/:id` | DELETE, PUT |  |
| `/api/ip-access-rules/:id` | DELETE, PATCH |  |
| `/api/maintenance-alerts/config/:id` | PUT |  |
| `/api/misp-configs/:id` | DELETE, PATCH | ⚠️ mask secrets/credentials |
| `/api/network-assets/:id` | DELETE, PATCH |  |
| `/api/network-segments/:id` | DELETE, PATCH |  |
| `/api/notification-channels/:id` | DELETE, PATCH | ⚠️ mask secrets/credentials |
| `/api/offense-artifacts/:id` | DELETE, PATCH |  |
| `/api/playbooks/:id` | DELETE, PATCH |  |
| `/api/report-templates/:id` | DELETE, PATCH |  |
| `/api/saved-searches/:id` | DELETE, PATCH |  |
| `/api/scheduled-reports/:id` | DELETE, PUT |  |
| `/api/siem/integrations/:id` | DELETE, PATCH |  |
| `/api/supply-chain/allowlist/:id` | DELETE |  |
| `/api/supply-chain/risks/:id` | PATCH |  |
| `/api/system-security/:id` | PATCH |  |
| `/api/themes/:id` | DELETE, PATCH |  |
| `/api/threat-intel/feeds/:id` | DELETE |  |
| `/api/ueba/anomalies/:id` | PATCH |  |
| `/api/ueba/risk-rules/:id` | DELETE, PATCH |  |
| `/api/users/:id` | DELETE, PATCH |  |
| `/api/webhooks/:id` | DELETE, PATCH | ⚠️ mask secrets/credentials |
