# ExSIEM API Reference

All API endpoints are prefixed with the base URL of your ExSIEM instance (e.g., `https://your-exsiem.com`).

---

## Authentication

ExSIEM uses **session-based authentication**. All endpoints (unless noted) require an active session established by logging in.

### Native Login

```
POST /api/auth/login
```

**Request:**
```json
{
  "email": "admin@example.com",
  "password": "YourPassword123!"
}
```

**Response (no MFA):** `200 OK`
```json
{
  "user": { "id": "...", "email": "admin@example.com", "role": "admin", "tenantId": "..." },
  "requiresMfa": false
}
```

**Response (MFA enabled):** `200 OK`
```json
{ "requiresMfa": true, "mfaToken": "temp-token" }
```

---

```
POST /api/auth/mfa-login-verify
```

Submit the 6-digit TOTP code after login when MFA is enabled.

**Request:**
```json
{ "code": "123456", "mfaToken": "temp-token" }
```

**Response:** `200 OK` — same as login response without MFA.

---

```
POST /api/auth/register
```

Create the first admin account (only works when no users exist).

**Request:**
```json
{
  "email": "admin@example.com",
  "password": "StrongPassword123!",
  "firstName": "Admin",
  "lastName": "User"
}
```

---

```
GET /api/auth/setup-status
```

Returns whether initial setup is needed (no users in database).

**Response:**
```json
{ "needsSetup": true }
```

---

```
GET /api/auth/user
```

Returns the currently authenticated user.

---

```
GET /api/logout
```

Clears the session and redirects to `/`.

---

## Log Ingestion

### HTTP Bulk Ingestion (Fluent Bit, Filebeat, etc.)

```
POST /api/logs/ingest
```

**Authentication:** Bearer token (from Settings → Log Sources) or `X-Api-Key` header.

**Content-Type:** `application/json`, `application/x-ndjson`, or `text/plain`

**JSON Array format:**
```json
[
  {
    "message": "SSH login failed for root from 10.0.0.1",
    "level": "warn",
    "source": "ubuntu-server-01",
    "timestamp": "2026-03-02T12:00:00Z",
    "category": "auth"
  }
]
```

**ECS (Elastic Common Schema) format** — from Filebeat:
```json
{
  "@timestamp": "2026-03-02T12:00:00Z",
  "message": "Connection from 192.168.1.1",
  "log": { "level": "info", "logger": "firewall" },
  "host": { "name": "fw-01", "ip": "10.0.0.1" }
}
```

**Plain syslog text** (`Content-Type: text/plain`):
```
<134>Mar  2 12:00:00 firewall01 kernel: Blocked connection from 1.2.3.4
```

**Response:**
```json
{ "accepted": 100, "rejected": 0, "batchId": "uuid", "total": 100 }
```

Logs are enqueued in the batch writer and flushed to PostgreSQL within 10–100 ms.

---

### File Upload

```
POST /api/files/upload
```

**Content-Type:** `multipart/form-data`

**Fields:**
- `file` — log file (CSV, TXT, JSON, NDJSON, syslog). Max 50 MB.
- `tenantId` — (optional) target tenant ID

**Response:**
```json
{
  "id": "uuid",
  "filename": "auth.log",
  "size": 12345,
  "status": "processing"
}
```

---

### Agent-Based Ingestion (BindPlane / Fluent Bit agent)

```
POST /api/fluentbit/logs/:agentId
POST /api/bindplane/logs/:agentId
POST /api/agents/logs
```

These endpoints accept logs from registered agent configurations. Create agents in Settings → Log Sources.

---

## Security Logs

```
GET /api/security-logs
```

**Query parameters:**
- `tenantId` — filter by tenant (admin only)
- `limit` — number of results (default 500, max 10000)
- `level` — filter by level: `error`, `warn`, `info`, `debug`
- `source` — filter by source hostname
- `category` — filter by category

**Response:**
```json
[
  {
    "id": "uuid",
    "tenantId": "uuid",
    "source": "ubuntu-server-01",
    "level": "warn",
    "category": "auth",
    "message": "SSH login failed for root",
    "timestamp": "2026-03-02T12:00:00Z",
    "sourceIp": "10.0.0.1",
    "sourceAgentType": "syslog",
    "rawPayload": { ... }
  }
]
```

---

```
GET /api/logs/statistics
```

Aggregated log statistics by level, category, and time window.

---

```
GET /api/logs/analytics
```

Time-series analytics for log volume trends.

---

```
POST /api/logs/ai-search
```

AI-powered natural language search across logs.

**Request:**
```json
{ "query": "show me failed SSH logins from external IPs in the last hour" }
```

---

```
GET /api/logs/export
```

Export logs as CSV or JSON.

**Query parameters:**
- `format` — `csv` or `json`
- `from` — ISO timestamp
- `to` — ISO timestamp
- `level` — filter
- `limit` — max rows

---

```
GET /api/logs/disk-usage
```

Returns current log storage disk usage statistics.

---

```
GET /api/logs/health
```

Returns log ingestion pipeline health (syslog server status, batch writer stats, queue depths).

---

```
GET /api/logs/management
```

Returns log management configuration (retention policies, storage tiers).

---

```
POST /api/logs/archive
```

Manually trigger archiving of old logs to cold storage.

---

```
POST /api/logs/cleanup
```

Remove logs older than the configured retention period.

---

```
POST /api/logs/emergency-cleanup
```

Emergency cleanup — removes excess logs when storage is critically full.

**Admin only.**

---

```
POST /api/logs/verify-integrity
```

Verify log integrity using stored checksums.

---

## Dashboard

```
GET /api/dashboard-stats
```

Returns dashboard summary statistics (total logs, active threats, alert counts, etc.).

---

```
GET /api/dashboard-data/security-logs
```

Recent security logs formatted for the dashboard widget.

---

```
GET /api/dashboard-data/ai-insights
```

Recent AI-generated insights formatted for the dashboard widget.

---

```
GET /api/dashboard-data/system-metrics
```

System performance metrics (CPU, memory, EPS).

---

## Offenses

Offenses are correlated security incidents composed of multiple related alerts and logs.

```
GET /api/offenses
```

List all offenses for the current tenant.

**Query parameters:**
- `status` — `open`, `investigating`, `closed`
- `severity` — `critical`, `high`, `medium`, `low`
- `limit` — default 100

---

```
POST /api/offenses
```

**Request:**
```json
{
  "title": "Brute Force Attack on SSH",
  "description": "Multiple failed login attempts detected",
  "severity": "high",
  "status": "open",
  "sourceIp": "192.168.1.100"
}
```

---

```
GET /api/offenses/:id
```

Get a specific offense with full details.

---

```
DELETE /api/offenses/:id
```

Delete an offense.

---

```
GET /api/offenses/:offenseId/logs
```

Get all logs associated with an offense.

---

```
GET /api/offenses/:offenseId/notes
POST /api/offenses/:offenseId/notes
```

Get or add analyst notes to an offense.

---

```
GET /api/offenses/:offenseId/attachments
```

List file attachments on an offense.

---

```
POST /api/offenses/:offenseId/ai-summary
```

Generate an AI-powered summary and recommended response for the offense.

**Response:**
```json
{
  "summary": "A brute-force SSH attack from 192.168.1.100 made 847 attempts...",
  "severity": "high",
  "recommendedActions": ["Block IP 192.168.1.100", "Review SSH config", ...],
  "iocs": ["192.168.1.100"],
  "mitreTechniques": ["T1110.001"]
}
```

---

## Alerts

```
GET /api/alerts
```

List alerts. Optionally filter by status, severity, or time range.

---

```
POST /api/alerts
```

Create a new alert manually.

---

```
GET /api/alerts/:id
```

Get alert details.

---

```
PATCH /api/alerts/:id
```

Update alert fields (status, assignee, notes).

---

```
POST /api/alerts/:id/acknowledge
```

Acknowledge an alert.

---

```
POST /api/alerts/:id/resolve
```

Resolve an alert.

---

```
POST /api/alerts/:id/escalate
```

Escalate an alert (creates offense if not already linked).

---

```
GET /api/alerts/:id/notes
POST /api/alerts/:id/notes
```

Get or add analyst notes to an alert.

---

```
GET /api/alerts/sla/metrics
GET /api/alerts/sla/breaches
```

SLA compliance metrics and breach list.

---

```
GET /api/alerts/stats/summary
```

Alert counts by status, severity, and category.

---

## AI Models

```
GET /api/ai-models
```

List all configured AI models for the current tenant.

**Response:**
```json
[
  {
    "id": "uuid",
    "name": "llama3.2",
    "modelType": "ollama",
    "endpoint": "http://localhost:11434",
    "isActive": true,
    "gpuAccelerated": true,
    "maxTokens": 4096,
    "temperature": 0.7
  }
]
```

---

```
POST /api/ai-models
```

Add a new AI model.

**Request:**
```json
{
  "name": "llama3.2",
  "modelType": "ollama",
  "endpoint": "http://localhost:11434",
  "isActive": true,
  "maxTokens": 4096,
  "temperature": 0.7
}
```

`modelType` values: `openai`, `anthropic`, `google`, `azure`, `ollama`, `vllm`, `llamafile`, `lmstudio`, `custom_api`

---

```
POST /api/ai-models/:id/test
```

Test connectivity and response from a configured AI model.

**Response:**
```json
{
  "success": true,
  "latencyMs": 423,
  "modelResponse": "I am llama3.2, ready to analyze security logs..."
}
```

---

```
GET /api/ai/discover-local
```

Auto-discover AI models running on the local machine (Ollama at `http://localhost:11434`).

**Response:**
```json
{
  "ollama": {
    "available": true,
    "baseUrl": "http://localhost:11434",
    "models": [
      { "name": "llama3.2", "size": 2000000000, "modifiedAt": "2026-03-01T..." }
    ]
  }
}
```

---

```
GET /api/ai-model-status
```

Current health status of all AI models (latency, error rate, circuit breaker state).

---

```
GET /api/ai-cache-stats
```

AI response cache statistics (hit rate, entries, memory usage).

---

## MISP Threat Intelligence

```
GET /api/misp-configs
```

List all MISP server configurations.

---

```
POST /api/misp-configs
```

Add a MISP server.

**Request:**
```json
{
  "name": "Main MISP",
  "url": "https://misp.example.com",
  "apiKey": "your-misp-api-key",
  "verifySsl": true,
  "isActive": true
}
```

---

```
POST /api/misp-configs/:id/sync
```

Trigger a manual sync with the MISP instance.

---

```
POST /api/misp-configs/:id/test
```

Test connectivity to a MISP server.

---

```
POST /api/misp-configs/:id/search-attributes
```

Search for IOCs in the MISP instance.

**Request:**
```json
{ "value": "192.168.1.100", "type": "ip-dst" }
```

---

```
POST /api/misp-configs/:id/import-attributes
```

Import attributes from a MISP event into ExSIEM.

---

```
GET /api/misp-configs/:id/events/:eventId
```

Get a specific MISP event.

---

## IOC Management

```
GET /api/iocs
```

List all IOC entries for the tenant.

**Query parameters:**
- `type` — `ip`, `domain`, `hash`, `email`, `url`
- `severity` — `critical`, `high`, `medium`, `low`
- `limit` — default 500

---

```
POST /api/iocs
```

Create an IOC entry manually.

**Request:**
```json
{
  "value": "192.168.1.100",
  "type": "ip",
  "severity": "high",
  "description": "Known C2 server",
  "tags": ["apt29", "c2"]
}
```

---

```
DELETE /api/iocs/:id
```

Delete an IOC entry.

---

```
POST /api/iocs/:iocId/enrich-misp
```

Enrich an IOC with data from all configured MISP servers.

---

## Playbooks (SOAR)

```
GET /api/playbooks
```

List all playbooks.

---

```
POST /api/playbooks
```

Create a playbook.

**Request:**
```json
{
  "name": "Block Brute Force IP",
  "description": "Automatically block IPs with 10+ failed logins",
  "trigger": "alert",
  "conditions": [
    { "field": "category", "operator": "equals", "value": "auth" },
    { "field": "failedAttempts", "operator": "greaterThan", "value": 10 }
  ],
  "actions": [
    { "type": "block_ip", "params": { "duration": 3600 } },
    { "type": "create_offense" },
    { "type": "notify_slack", "params": { "channel": "#security" } }
  ]
}
```

---

```
POST /api/playbooks/:id/execute
```

Manually execute a playbook against a specific offense or alert.

**Request:**
```json
{ "offenseId": "uuid" }
```

---

```
GET /api/playbooks/:id/executions
```

List execution history for a playbook.

---

```
GET /api/soar/playbooks
POST /api/soar/playbooks
GET /api/soar/playbooks/:id
POST /api/soar/playbooks/:id/execute
GET /api/soar/executions
POST /api/soar/check-triggers
```

SOAR (Security Orchestration, Automation, and Response) endpoints — used by the SOAR engine for automated playbook execution.

---

## Correlation Rules

```
GET /api/correlation-rules
```

List all correlation rules.

---

```
POST /api/correlation-rules
```

Create a correlation rule.

**Request:**
```json
{
  "name": "SSH Brute Force Detection",
  "description": "Triggers when 10+ failed logins from same IP in 5 minutes",
  "conditions": "COUNT(events) > 10 AND events.category = 'auth' AND events.level = 'warn'",
  "timeWindow": 300,
  "severity": "high",
  "mitreAttack": ["T1110"],
  "isActive": true
}
```

---

```
POST /api/correlation-rules/ai-generate
```

Use AI to automatically generate a correlation rule from a natural language description.

**Request:**
```json
{ "description": "Alert when a user logs in from two different countries within 1 hour" }
```

---

```
PATCH /api/correlation-rules/:id
DELETE /api/correlation-rules/:id
```

Update or delete a correlation rule.

---

## UEBA (User and Entity Behavior Analytics)

```
GET /api/ueba/user-profiles
POST /api/ueba/user-profiles
PATCH /api/ueba/user-profiles/:id
```

Manage UEBA user behavior profiles.

---

```
GET /api/ueba/anomalies
POST /api/ueba/anomalies
PATCH /api/ueba/anomalies/:id
```

Manage detected behavioral anomalies.

---

```
GET /api/ueba/risk-rules
POST /api/ueba/risk-rules
PATCH /api/ueba/risk-rules/:id
DELETE /api/ueba/risk-rules/:id
```

Configure UEBA risk scoring rules.

---

## Entity Profiling

```
GET /api/entity-profiling/entity-profiles
```

List all entity profiles (IPs, domains, users, hashes, emails).

---

```
GET /api/entity-profiling/entity-profiles/:id
```

Get a specific entity profile with full details.

---

```
GET /api/entity-profiling/entity-profiles/:id/sightings
```

Get all sightings (occurrences) of an entity across logs, IOCs, and UEBA.

---

```
POST /api/entity-profiling/entity-profiling/aggregate
```

Trigger entity aggregation — scans all sources and builds/updates entity profiles.

---

```
GET /api/entity-profiling/entity-profiling/stats
```

Entity profiling statistics (total profiles, high-risk count, last run time).

---

```
GET /api/entity-profiling/entity-profiling-configs
POST /api/entity-profiling/entity-profiling-configs
PATCH /api/entity-profiling/entity-profiling-configs/:id
```

Configure ML weights and risk thresholds per entity type.

---

## Compliance

```
GET /api/compliance/frameworks
```

List available compliance frameworks.

**Response:**
```json
[
  { "id": "soc2", "name": "SOC 2", "controls": 64 },
  { "id": "hipaa", "name": "HIPAA", "controls": 45 },
  { "id": "pci-dss", "name": "PCI-DSS", "controls": 281 },
  { "id": "nist", "name": "NIST CSF", "controls": 108 },
  { "id": "iso27001", "name": "ISO 27001", "controls": 93 }
]
```

---

```
GET /api/compliance/reports
POST /api/compliance/reports
POST /api/compliance/reports/generate
```

Generate and list compliance reports.

**Generate request:**
```json
{
  "frameworkId": "soc2",
  "title": "Q1 2026 SOC 2 Assessment",
  "period": { "from": "2026-01-01", "to": "2026-03-31" }
}
```

---

## Multi-Tenant Management

```
GET /api/tenants
```

List all tenants. **Admin only.**

---

```
POST /api/tenants
```

Create a new tenant.

**Request:**
```json
{
  "name": "Acme Corp",
  "slug": "acme",
  "plan": "enterprise",
  "contactEmail": "security@acme.com"
}
```

---

```
PATCH /api/tenants/:id
```

Update tenant settings.

---

## User Management

```
GET /api/users
```

List users for the current tenant. **Admin only.**

---

```
POST /api/users
```

Create a new user.

**Request:**
```json
{
  "email": "analyst@example.com",
  "password": "StrongPassword123!",
  "firstName": "Jane",
  "lastName": "Analyst",
  "role": "analyst"
}
```

`role` values: `admin`, `analyst`

---

```
PATCH /api/users/:id
DELETE /api/users/:id
```

Update or delete a user.

---

## Security & Access Control

### API Keys

```
GET /api/api-keys
```

List API keys for the current tenant.

---

```
POST /api/api-keys
```

Create an API key.

**Request:**
```json
{
  "name": "Fluent Bit Agent",
  "scopes": ["logs:write"],
  "expiresAt": "2027-01-01T00:00:00Z"
}
```

**Response includes the key value only once:**
```json
{
  "id": "uuid",
  "name": "Fluent Bit Agent",
  "key": "exsiem_sk_...",   // Only shown at creation
  "prefix": "exsiem_sk_abc1"
}
```

---

```
DELETE /api/api-keys/:id
```

Revoke an API key.

---

### IP Access Rules

```
GET /api/ip-access-rules
POST /api/ip-access-rules
DELETE /api/ip-access-rules/:id
```

Manage IP allow/block rules (supports CIDR notation).

**Create request:**
```json
{
  "type": "block",
  "cidr": "192.168.100.0/24",
  "description": "Block legacy office subnet"
}
```

---

### MFA

```
POST /api/auth/mfa-setup
```

Initiate TOTP 2FA setup. Returns a QR code URL and backup codes.

---

```
POST /api/auth/mfa-verify
```

Verify a TOTP code to complete 2FA setup.

**Request:**
```json
{ "code": "123456" }
```

---

```
POST /api/auth/mfa-disable
```

Disable 2FA (requires password confirmation).

---

## Security Audit Log

```
GET /api/security/login-events
```

List login events with IP addresses and success/failure status.

---

```
GET /api/security/audit-events
```

List all security audit events (logins, API key creation, config changes, etc.).

---

```
GET /api/security/sessions
```

List active sessions for the current user.

---

```
DELETE /api/security/sessions/:id
```

Revoke a specific session.

---

```
DELETE /api/security/sessions
```

Revoke all sessions except the current one.

---

```
GET /api/security/lockouts
```

List locked-out accounts. **Admin only.**

---

```
POST /api/security/lockouts/:userId/unlock
```

Unlock a locked-out account. **Admin only.**

---

```
GET /api/security/dashboard
```

Security dashboard summary (recent logins, suspicious activity, critical events).

---

## Webhooks & Notifications

```
GET /api/webhooks
POST /api/webhooks
PATCH /api/webhooks/:id
DELETE /api/webhooks/:id
```

Manage notification webhooks (Slack, Discord, Teams, Telegram, PagerDuty, OpsGenie, ServiceNow, Jira, ntfy.sh, custom HTTP).

**Create request:**
```json
{
  "name": "Security Team Slack",
  "type": "slack",
  "url": "https://hooks.slack.com/services/...",
  "events": ["offense.created", "alert.critical", "threat.detected"],
  "isActive": true
}
```

Supported `type` values: `slack`, `discord`, `teams`, `telegram`, `pagerduty`, `opsgenie`, `servicenow`, `jira`, `ntfy`, `email`, `custom`

---

## Log Sources (Agents)

```
GET /api/agents
```

List all registered log source agents.

---

```
POST /api/agents
```

Register a new log source / agent token.

**Request:**
```json
{
  "name": "Production Web Servers",
  "type": "fluent-bit",
  "description": "Fluent Bit agents on web tier"
}
```

**Response includes the agent token (shown once):**
```json
{
  "id": "uuid",
  "name": "Production Web Servers",
  "token": "exsiem_agent_...",
  "createdAt": "2026-03-02T..."
}
```

---

```
POST /api/agents/:id/revoke
```

Revoke an agent token.

---

## Reports

```
GET /api/reports
```

List generated reports.

---

```
POST /api/reports/generate
```

Generate a new threat intelligence report.

**Request:**
```json
{
  "templateId": "uuid",
  "period": { "from": "2026-01-01", "to": "2026-03-31" },
  "title": "Q1 2026 Threat Report"
}
```

---

```
GET /api/reports/download/:filename
```

Download a generated report file.

---

```
GET /api/report-templates
POST /api/report-templates
DELETE /api/report-templates/:id
```

Manage report templates.

---

## Data Retention

```
GET /api/retention-policies
POST /api/retention-policies
GET /api/retention-policies/default
GET /api/retention-policies/:id
PATCH /api/retention-policies/:id  
DELETE /api/retention-policies/:id
GET /api/retention-policies/tenant/:tenantId
```

Manage data retention policies (how long logs, alerts, and offenses are kept before automatic deletion).

---

## Storage Backends

```
GET /api/storage/buckets
POST /api/storage/buckets
PATCH /api/storage/buckets/:id
DELETE /api/storage/buckets/:id
POST /api/storage/buckets/:id/test
GET /api/storage/config
POST /api/storage/config
GET /api/storage/usage
```

Configure cloud/on-premise object storage backends (for log archiving and report storage).

---

## Backup

```
GET /api/backups
```

List all backups.

---

```
POST /api/backups
```

Create a new backup of all database tables.

---

```
GET /api/backups/:id/download
```

Download a backup file.

---

```
GET /api/exports/:tableName
```

Export a specific database table as JSON or CSV.

**Query parameters:**
- `format` — `json` (default) or `csv`

---

```
GET /api/storage-info
```

Object storage information (total size, backup count, available space).

---

## Custom Dashboards

```
GET /api/custom-dashboards
POST /api/custom-dashboards
GET /api/custom-dashboards/:id
PUT /api/custom-dashboards/:id
DELETE /api/custom-dashboards/:id
```

CRUD for custom dashboards.

---

```
POST /api/custom-dashboards/ai-generate
```

Generate a custom dashboard layout using AI.

**Request:**
```json
{ "description": "Executive security overview with KPIs and trend charts" }
```

---

```
GET /api/custom-dashboards/:dashboardId/widgets
POST /api/custom-dashboards/:dashboardId/widgets
PUT /api/dashboard-widgets/:id
DELETE /api/dashboard-widgets/:id
```

Manage widgets within a custom dashboard.

---

```
GET /api/custom-dashboards/:dashboardId/shares
POST /api/custom-dashboards/:dashboardId/share
```

Share a dashboard with other users or tenants.

---

## Enterprise Observability

```
GET /api/enterprise/observability
```

**Requires authentication.**

Returns full system observability data including:
- Health score (0-100)
- **Batch log writer stats** (EPS, peak EPS, batch sizes, queue depths per priority lane)
- Event queue stats (priority queues, back-pressure, circuit breaker)
- AI load balancer stats (model health, latency, circuit breakers, token usage)
- System metrics (uptime, memory)

**Response:**
```json
{
  "timestamp": "2026-03-02T...",
  "healthScore": 95,
  "batchWriter": {
    "eventsPerSecond": 245000,
    "peakEps": 487000,
    "totalEnqueued": 1500000000,
    "totalWritten": 1499998000,
    "totalDropped": 2000,
    "totalBatches": 8500,
    "avgBatchSize": 5882,
    "lastFlushMs": 8,
    "queueDepths": {
      "critical": 0,
      "high": 142,
      "medium": 8000,
      "low": 12000
    }
  },
  "eventQueue": { ... },
  "aiModels": {
    "totalRequests": 45000,
    "successRate": "99.2",
    "avgLatency": 387,
    "healthyModels": 3,
    "models": [ ... ]
  },
  "system": {
    "uptime": 86400,
    "memoryMB": 512,
    "memoryMaxMB": 8192
  }
}
```

---

```
GET /api/enterprise/queue-stats
```

Event queue statistics only.

---

```
GET /api/enterprise/ai-health
```

AI load balancer health — all model statuses.

---

```
GET /api/enterprise/cache
DELETE /api/enterprise/cache
```

View and clear AI response cache.

---

```
GET /api/enterprise/budget/:tenantId
POST /api/enterprise/budget/:tenantId
```

Get or set AI token/cost budget for a tenant.

---

## MITRE ATT&CK

```
GET /api/mitre/tactics
GET /api/mitre/techniques
GET /api/mitre/techniques/:techniqueId
GET /api/mitre/techniques/:techniqueId/alerts
GET /api/mitre/techniques/:techniqueId/rules
GET /api/mitre/coverage
```

MITRE ATT&CK framework integration — view techniques, coverage, and associated alerts.

---

## System

```
GET /api/system-status
```

Returns overall system health status (database, syslog server, AI models, batch writer).

---

```
GET /api/metrics
```

Raw performance metrics (request counts, latency percentiles, error rates).

---

```
GET /api/performance/dashboard
GET /api/performance/system
GET /api/performance/api
GET /api/performance/analytics
GET /api/performance/regressions
GET /api/performance/alerts
```

Performance monitoring endpoints.

---

## Mobile API

Optimized endpoints for mobile app consumption. All return minimal payloads.

```
GET /api/mobile/dashboard
GET /api/mobile/offenses
GET /api/mobile/alerts
GET /api/mobile/ueba-anomalies
GET /api/mobile/playbooks
GET /api/mobile/quick-stats
```

---

## Dark Web Monitoring

```
GET /api/dark-web-mentions
POST /api/dark-web-mentions
```

Dark web mention tracking for brand/credential exposure monitoring.

---

```
GET /api/credential-monitoring/domains
POST /api/credential-monitoring/domains
DELETE /api/credential-monitoring/domains/:id
GET /api/credential-breaches
POST /api/credential-breaches
```

Credential breach monitoring and domain watchlist management.

---

## Reference Sets

```
GET /api/reference-sets
POST /api/reference-sets
```

Manage reference sets (lists of known-good IPs, domains, users) used in correlation rules.

---

## Network Assets

```
GET /api/network-assets
POST /api/network-assets
PATCH /api/network-assets/:id
DELETE /api/network-assets/:id
```

Network asset inventory management.

---

```
GET /api/network-segments
POST /api/network-segments
PATCH /api/network-segments/:id
DELETE /api/network-segments/:id
```

Network segment/zone management.

---

## Error Responses

All error responses follow this format:

```json
{
  "message": "Human-readable error description",
  "code": "ERROR_CODE",
  "details": { ... }
}
```

| HTTP Status | Meaning |
|---|---|
| `400` | Bad request — invalid input |
| `401` | Unauthenticated — login required |
| `403` | Unauthorized — insufficient permissions |
| `404` | Resource not found |
| `409` | Conflict — duplicate resource |
| `422` | Validation error |
| `429` | Rate limited |
| `500` | Internal server error |

---

## Rate Limits

| Endpoint Group | Limit |
|---|---|
| Authentication (`/api/auth/*`) | 10 requests / 15 minutes / IP |
| AI endpoints (`/api/ai/*`, AI search) | 30 requests / 15 minutes / user |
| Log ingestion (`/api/logs/ingest`) | 500 requests / 15 minutes / token |
| General API | 100 requests / 15 minutes / IP |

Rate limit headers are included in all responses:
- `X-RateLimit-Limit` — requests allowed in window
- `X-RateLimit-Remaining` — requests remaining
- `X-RateLimit-Reset` — Unix timestamp when window resets

---

## WebSocket API

Connect to real-time events via WebSocket at `/ws`.

**Authentication:** Requires an active browser session (cookie).

After connecting, subscribe to channels:

```javascript
const ws = new WebSocket('wss://your-exsiem/ws');

ws.onopen = () => {
  ws.send(JSON.stringify({
    type: 'subscribe',
    channel: 'threats'    // or 'offenses', 'alerts', 'ueba', 'dark_web'
  }));
};

ws.onmessage = (event) => {
  const msg = JSON.parse(event.data);
  // msg.type: 'new_threat' | 'new_offense' | 'new_alert' | 'ueba_anomaly' | ...
  // msg.data: { ... }
};
```

All WebSocket messages are scoped to the authenticated user's tenant. Cross-tenant data is never broadcast.
