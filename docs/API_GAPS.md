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
> data-export-webhooks, users) — plus system-security. Each is tenant-scoped,
> mirroring its sibling PATCH/PUT/DELETE gate; the secret-masking set additionally
> strips credentials with the same helper the list route uses.

users and system-security were added in a later increment (users masks
passwordHash/mfaSecret/backupCodes like its list route; system-security returns
the caller's tenant record when :id matches).

The remaining entries are **not** the "edit-UI fetches the full list" gap and are
intentionally left:

**Delete-only** (no PATCH/PUT, so no list-fetch-and-filter edit UI needs a GET):

| Resource | Existing item methods |
|----------|----------------------|
| `/api/api-keys/:id` | DELETE |
| `/api/backups/secure/:id` | DELETE |
| `/api/cluster/nodes/:id` | DELETE |
| `/api/exql/learned/:id` | DELETE |
| `/api/supply-chain/allowlist/:id` | DELETE |
| `/api/threat-intel/feeds/:id` | DELETE |

**Stale** — listed by an older route-inventory snapshot but **no such route is
registered anywhere in `server/`** today (the sibling PATCH/DELETE the entry
claims does not exist), so there is nothing to mirror:

- `/api/entity-profiling-configs/:id`
- `/api/federated/instances/:id`
- `/api/siem/integrations/:id`
- `/api/maintenance-alerts/config/:id` (the live route is keyed by `:key`, not `:id`)
