# ExSIEM SOC API Reference

API-first design. Everything you can do in the UI, you can do via API. This is the **copy-paste cookbook** for SOC operations — for conventions, auth, roles, and full request/response documentation see [API.md](API.md); for the exhaustive endpoint index see [API_DOCUMENTATION.md](API_DOCUMENTATION.md).

**Base URL:** `https://your-exsiem:5000/api`
**Auth:** Cookie-based session, `X-API-Key: exsiem_...`, or `Authorization: Bearer exsiem_...`

---

## Log Ingestion

```bash
# Ingest a single log (auto-parsed by 78 parsers)
curl -X POST /api/logs/ingest \
  -H "Content-Type: application/json" \
  -d '{"raw": "Mar 20 08:15:22 server sshd[12345]: Failed password for admin from 10.0.0.1 port 22 ssh2"}'

# Batch ingest (up to 10,000 logs)
curl -X POST /api/logs/ingest/batch \
  -H "Content-Type: application/json" \
  -d '{"logs": [
    {"raw": "CEF:0|Vendor|Product|1.0|100|Login Failed|7|src=10.0.0.1 dst=192.168.1.1"},
    {"message": "Unauthorized access attempt", "source": "firewall", "level": "error", "sourceIp": "203.0.113.5"}
  ]}'
```

Each batch entry is read through ExNorm exactly as a single `/api/logs/ingest` record is:
nested ECS objects and every declared spelling land in the typed columns and the normalized
document, and the record's own value wins over what the parser finds in the text — see
[EXNORM.md](EXNORM.md).

## ExQL Query Language

```bash
# Run an ExQL query
curl -X POST /api/exql/execute \
  -d '{"query": "source=firewall level=error last 24h | top 10 sourceIp"}'

# Get syntax reference
curl /api/exql/syntax
```

## Alerts

```bash
# List alerts
curl /api/siem/alerts?limit=50&offset=0

# Create alert (severity and category are required)
curl -X POST /api/siem/alerts \
  -d '{"title": "Suspicious Activity", "description": "...", "severity": "high", "category": "intrusion"}'

# Acknowledge, escalate, resolve (resolve requires resolution notes)
curl -X POST /api/siem/alerts/{id}/acknowledge
curl -X POST /api/siem/alerts/{id}/escalate -d '{"escalatedTo": "tier2", "reason": "needs deeper look"}'
curl -X POST /api/siem/alerts/{id}/resolve -d '{"resolution": "Blocked source IP; no further activity."}'

# BULK: Acknowledge all new low-severity alerts older than 48h
curl -X POST /api/alerts/bulk/acknowledge \
  -d '{"filter": {"severity": "low", "olderThanHours": 48}}'

# BULK: Close specific alerts
curl -X POST /api/alerts/bulk/close \
  -d '{"alertIds": ["id1", "id2", "id3"]}'

# BULK: Escalate alerts
curl -X POST /api/alerts/bulk/escalate \
  -d '{"alertIds": ["id1", "id2"], "escalateTo": "soc-lead@company.com"}'
```

## Offenses

```bash
# List offenses
curl /api/offenses

# Create offense
curl -X POST /api/offenses \
  -d '{"title": "APT Activity", "description": "...", "severity": "critical"}'

# Update offense
curl -X PATCH /api/offenses/{id} \
  -d '{"status": "investigating", "assignedTo": "analyst-1"}'

# BULK: Update multiple offenses
curl -X POST /api/offenses/bulk/update \
  -d '{"offenseIds": ["id1", "id2"], "status": "closed"}'

# Add a comment to an offense (stored as an offense note — the page's Comments thread)
curl -X POST /api/offenses/{id}/notes \
  -d '{"content": "Investigated, false positive."}'
```

## Response Actions

```bash
# Block an IP (adds to IOC blocklist + creates containment alert)
curl -X POST /api/response/block-ip \
  -d '{"ip": "203.0.113.5", "reason": "C2 callback detected", "duration": 24}'

# Unblock IP
curl -X POST /api/response/unblock-ip \
  -d '{"ip": "203.0.113.5"}'

# Isolate host (creates critical containment alert)
curl -X POST /api/response/isolate-host \
  -d '{"hostname": "WORKSTATION-42", "reason": "Ransomware detected"}'

# Watch user (flags for enhanced BLADE monitoring)
curl -X POST /api/response/watch-user \
  -d '{"username": "jsmith", "reason": "Insider threat investigation"}'

# Unwatch user
curl -X POST /api/response/unwatch-user \
  -d '{"username": "jsmith"}'
```

## AI Investigation

```bash
# Run LLM-powered investigation (22 actions, 3-phase: plan→execute→synthesize)
curl -X POST /api/ai-analyst/investigate \
  -d '{"query": "investigate 10.0.0.1 for lateral movement"}'

# With offense context
curl -X POST /api/ai-analyst/investigate \
  -d '{"query": "what happened?", "offenseId": "offense-id-here"}'

# List available AI actions
curl /api/ai-analyst/actions
```

## BLADE (Behavioral Analytics)

```bash
# List BLADE anomalies
curl /api/ueba/anomalies?limit=50

# Get BLADE detectors info
curl /api/blade/detectors

# Get entity risk profile
curl /api/ueba/user-profiles

# Update anomaly status
curl -X PATCH /api/ueba/anomalies/{id} \
  -d '{"status": "false_positive"}'
```

## Causality (Attack Chains)

```bash
# Discover attack chains (tenant-wide)
curl -X POST /api/causality/analyze

# Analyze chain for specific offense
curl -X POST /api/causality/offense/{offenseId}

# List discovered attack paths
curl /api/attack-paths
```

## Threat Intelligence

```bash
# List configured feeds
curl /api/threat-intel/feeds

# Add feed
curl -X POST /api/threat-intel/feeds \
  -d '{"name": "abuse.ch ThreatFox", "type": "abusech", "url": "https://threatfox.abuse.ch/export/json/recent/", "pollIntervalMinutes": 30}'

# Trigger immediate poll
curl -X POST /api/threat-intel/poll

# Check indicator against threat intel
curl -X POST /api/ai-analyst/investigate \
  -d '{"query": "check threat intel for 203.0.113.5"}'
```

## IOCs

```bash
# List IOCs
curl /api/iocs

# Create IOC
curl -X POST /api/iocs \
  -d '{"value": "evil.com", "type": "domain", "threatLevel": "high", "source": "manual"}'

# Bulk import IOCs (up to 50,000)
curl -X POST /api/iocs/bulk/import \
  -d '{"iocs": [
    {"value": "10.0.0.1", "type": "ip", "threatLevel": "critical"},
    {"value": "evil.com", "type": "domain", "threatLevel": "high"}
  ]}'

# Export IOCs (JSON, CSV, or STIX 2.1)
curl /api/iocs/export?format=json
curl /api/iocs/export?format=csv
curl /api/iocs/export?format=stix
```

## Correlation Rules

```bash
# List rules
curl /api/siem/correlation-rules

# Create rule
curl -X POST /api/siem/correlation-rules \
  -d '{"name": "Brute Force", "ruleType": "threshold", "conditions": [...]}'

# AI-generate a rule from description
curl -X POST /api/siem/correlation-rules/ai-generate \
  -d '{"description": "Detect 5+ failed logins from same IP within 10 minutes"}'
```

## SOAR Playbooks

```bash
# List playbooks
curl /api/soar/playbooks

# Execute playbook
curl -X POST /api/soar/playbooks/{id}/execute \
  -d '{"triggerData": {"alertId": "..."}}'

# List recent executions
curl /api/soar/executions
```

## Saved Searches

```bash
# Create saved search with schedule
curl -X POST /api/saved-searches \
  -d '{"name": "Failed SSH Daily", "query": "auth failures last 24h | count by sourceIp", "schedule": "*/30 * * * *", "alertOnResults": true, "alertSeverity": "high", "alertMinResults": 10}'

# List saved searches
curl /api/saved-searches

# Run now
curl -X POST /api/saved-searches/{id}/run

# Get run history
curl /api/saved-searches/{id}/history
```

## Engine Stats

```bash
# Pipeline stats (EPS, throughput, errors)
curl /api/stats/pipeline

# All engine health
curl /api/stats/engines

# Ingestion stats
curl /api/stats/ingestion

# System health
curl /api/system-status
```

## Custom Parsers

```bash
# List custom parsers
curl /api/custom-parsers

# Create parser
curl -X POST /api/custom-parsers \
  -d '{"name": "My Custom Format", "detectRegex": "MYAPP\\[\\d+\\]", "fieldRules": [{"field": "sourceIp", "regex": "client=(\\S+)", "group": 1}]}'

# Live test parser
curl -X POST /api/custom-parsers/test \
  -d '{"config": {"detectRegex": "MYAPP", "fieldRules": [...]}, "sampleLines": ["MYAPP[123]: client=10.0.0.1 action=login"]}'
```

## Administration

```bash
# API keys
curl /api/api-keys
curl -X POST /api/api-keys -d '{"name": "automation-key"}'

# Tenants
curl /api/tenants

# Users
curl /api/users

# Backups
curl -X POST /api/backups
curl /api/backups

# Notification channels
curl /api/notification-channels
```
