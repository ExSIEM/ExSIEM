# API coverage backlog

> Generated from the live route inventory. These resources support PATCH/PUT/DELETE
> by id but have no single-item GET, so editing UIs fetch the full list and filter
> client-side. Add GET /:id incrementally, each with tenant-scoping and secret
> masking (per-resource security review). Four were added in 2.3.1
> (correlation-rules, sla-configs, suppression-rules, ai-task-assignments); later
> increments added offense-artifacts, report-templates, saved-searches, gate-rules,
> scheduled-reports, themes, ueba-anomalies, dark-web-mentions,
> credential-breaches, network-assets, network-segments, ueba-risk-rules,
> dashboard-widgets, hunts, ip-access-rules, deception-honeypots,
> supply-chain-risks, playbooks, and the secret-masking set (notification-channels,
> misp-configs, webhooks, credential-monitoring-domains, ai-models,
> data-export-webhooks) — each
> tenant-scoped, mirroring its sibling PATCH/PUT/DELETE gate; the secret-masking
> set additionally masks credentials with the same helper the list route uses.

| Resource | Existing item methods | Notes |
|----------|----------------------|-------|
| `/api/api-keys/:id` | DELETE |  |
| `/api/backups/secure/:id` | DELETE |  |
| `/api/cluster/nodes/:id` | DELETE |  |
| `/api/entity-profiling-configs/:id` | DELETE, PATCH |  |
| `/api/exql/learned/:id` | DELETE |  |
| `/api/federated/instances/:id` | DELETE, PATCH | ⚠️ mask secrets/credentials |
| `/api/maintenance-alerts/config/:id` | PUT |  |
| `/api/siem/integrations/:id` | DELETE, PATCH |  |
| `/api/supply-chain/allowlist/:id` | DELETE |  |
| `/api/system-security/:id` | PATCH |  |
| `/api/threat-intel/feeds/:id` | DELETE |  |
| `/api/users/:id` | DELETE, PATCH |  |
