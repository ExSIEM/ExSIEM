# ExSIEM Architecture

## Overview

ExSIEM is a full-stack open-source SIEM built with TypeScript, React, PostgreSQL, and multi-model AI. It processes security logs in real-time, detects threats using behavioral analytics and correlation rules, and provides LLM-powered investigation.

**Stack:** Node.js/Express → PostgreSQL (Drizzle ORM) → React/Vite → WebSocket

## System Diagram

```
                         ┌─────────────────────────────┐
                         │     Log Sources              │
                         │  Syslog · HTTP · File Upload │
                         └─────────────┬───────────────┘
                                       │
                         ┌─────────────▼───────────────┐
                         │   3,499 Log Parsers          │
                         │   + Custom Parser Engine     │
                         └─────────────┬───────────────┘
                                       │
                         ┌─────────────▼───────────────┐
                         │   Batch Log Writer           │
                         │   Buffered INSERT → flush    │
                         └─────────────┬───────────────┘
                                       │
              ┌────────────────────────┼────────────────────────┐
              │                        │                        │
    ┌─────────▼─────────┐   ┌─────────▼─────────┐   ┌─────────▼─────────┐
    │ Correlation Engine │   │   AI Sampler       │   │   BLADE Engine    │
    │ 1,335 rules        │   │   Rate-limited     │   │   26 detectors    │
    │ Compiled regex     │   │   LLM + rule-based │   │   11 MITRE tactics│
    └────────┬──────────┘   └────────┬──────────┘   └────────┬──────────┘
             │                       │                        │
             ▼                       ▼                        ▼
    ┌──────────────────────────────────────────────────────────────────┐
    │                        Alert Pipeline                           │
    │  Alert → SOAR trigger → Notification → WebSocket → Frontend    │
    │  Critical → Auto-offense → Alert Stitching → SmartScore        │
    └──────────────────────────────────────────────────────────────────┘
             │                       │                        │
    ┌────────▼──────────┐   ┌────────▼──────────┐   ┌────────▼──────────┐
    │ Causality Engine  │   │ Threat Intel Hub  │   │ Saved Searches    │
    │ Attack chains     │   │ STIX/TAXII/MISP   │   │ Scheduled ExQL    │
    │ Root cause ID     │   │ IOC correlation   │   │ Cron + alerting   │
    └───────────────────┘   └───────────────────┘   └───────────────────┘
```

## 15 Background Engines

| Engine | File | Cycle | Purpose |
|--------|------|-------|---------|
| **Real-time Pipeline** | `realtimePipeline.ts` | On flush | Correlates logs against rules, triggers AI analysis |
| **BLADE** | `uebaEngine.ts` | 5 min | Behavioral analytics (statistical, not ML): 26 detectors, z-score self-baselines + peer-group cohort |
| **Alert Stitching** | `alertStitchingEngine.ts` | 60 sec | Groups alerts into offenses, SmartScore 0-100 |
| **Causality Engine** | `causalityEngine.ts` | 10 min | Attack chain discovery, root cause identification |
| **Threat Intel Hub** | `threatIntelHub.ts` | 30 min | IOC feed polling + log correlation |
| **Saved Search Scheduler** | `savedSearches.ts` | 1 min | Runs scheduled ExQL queries |
| **SOAR Engine** | `soarEngine.ts` | On trigger | Playbook execution (17 action types) |
| **Dark Web Monitor** | `darkWebMonitor.ts` | 15 min | Credential breach checking |
| **Retention Enforcement** | `retentionEngine.ts` | 1 hour | Policy-based log deletion |
| **Storage Tiering** | `storageTieringEngine.ts` | 1 hour | Hot → warm → cold → frozen |
| **Artifact Lifecycle** | `artifactLifecycle.ts` | 5 min | Cross-case correlation, relevance decay |
| **DB Optimization** | `dbOptimize.ts` | Startup | Auto-index creation |
| **Out-of-Box Rules** | `outOfBoxRules.ts` | Startup | Seeds 1,262 correlation rules (+ 42 cloud, 31 AI/MCP rules seeded by their own modules — 1,335 total) |
| **Ollama Discovery** | `ollamaDiscovery.ts` | Startup | Auto-finds local AI models |
| **Custom Parser Refresh** | `customParserEngine.ts` | 60 sec | Hot-reloads user-defined parsers |

## Data Flow: Log to Alert

1. Syslog/HTTP → `parseLogLine()` → 3,499 parsers auto-detect format
2. `batchLogWriter.enqueue()` buffers → `INSERT INTO security_logs`
3. Flush callback → `realtimePipeline` evaluates correlation rules
4. Rule match → alert → SOAR trigger → notification → WebSocket push
5. AI sampler → LLM analysis → insights → auto-offense if critical

## ExQL Query Language

Security-optimized query language. Compiles to SQL at runtime.

```
source=firewall level=error last 24h | top 10 sourceIp
ip:10.0.0.1 | timeline
blade:anomalies severity=critical | count by mitreTactic
```

12 data sources · 50 pipe commands · 60 shortcuts · Time range parsing
See `server/exqlEngine.ts`.

## AI Integration

### Agentic Investigation (22 actions)

1. **PLAN** — LLM reads query → outputs JSON action array
2. **EXECUTE** — Each action queries real DB/BLADE/MITRE/IOCs
3. **SYNTHESIZE** — LLM writes investigation report from results

Works without LLM (regex fallback + structured templates).

### Model Routing

`aiModelProvider.ts` routes to: Anthropic Claude, OpenAI GPT, Google Gemini, Ollama/vLLM, or any OpenAI-compatible endpoint.

`aiResourceManager.ts` auto-scales tiers by EPS + latency:
- `rule_based` (0 AI/sec) → `cpu` (20/sec) → `gpu_preferred` (100/sec) → `gpu_forced` (500/sec)

## BLADE — Behavioral Analytics

**Honest framing:** BLADE is **statistical** UEBA, not machine learning. There is no trained model, no neural net, no gradient anywhere in the engine — it is deterministic, explainable statistics (mean / standard deviation / z-score, circular hour-of-day baselines, absolute cold-start floors). That is a deliberate design choice: every anomaly it raises can be traced to the exact numbers that produced it, with no opaque model to tune or trust. LLMs enter only *after* detection, for triage/explanation (`bladeAI.ts`), never for the detection decision itself.

It runs analytics along **two independent dimensions**:

- **Longitudinal (self-baseline):** each entity is compared to its *own* 14-day history and flagged at ≥2.5σ from its personal mean. This is what most of the detectors below do.
- **Cross-sectional (peer-group / cohort):** within the current window, an entity is compared to *its peers right now* — "this account is behaving unlike every other account this hour." This catches what self-baselining structurally cannot: an account with no usable history (freshly compromised or attacker-created), and slow drift where the self-baseline creeps along *with* the attacker (`peer_group_outlier`, cohort z-score across active users, min cohort size + per-metric floors to suppress small-tenant noise).

| Tactic | Detectors |
|--------|-----------|
| Discovery | port_scan, network_sweep, connection_spike, **peer_group_outlier** (cohort) |
| Lateral Movement | abnormal_remote_access, unusual_credential_use, lateral_hopping |
| Command and Control | beaconing, abnormal_dns |
| Exfiltration | unusual_outbound_volume |
| Credential Access | brute_force, credential_dumping |
| Defense Evasion | log_clearing, security_tool_disabled |
| Execution | suspicious_execution, agent_tool_divergence, **agent_pace** (a shell driven at a model's pace: one fresh shell per command, steady and varied — timing and shape, not a baseline) |
| Persistence | persistence_mechanism |
| Privilege Escalation | privilege_escalation, off_hours_privileged_access |
| Collection | data_staging, mass_file_access |
| Initial Access | impossible_travel, unusual_login_hours, agent_server_divergence, **tempo_shift** (an account doing a day's variety of actions in one window, several times its busiest ever) |

26 detectors total (`server/uebaEngine.ts`'s `DETECTORS` registry) across the 11 MITRE tactics above — several detector functions emit more than one named anomaly subtype (e.g. `detectBruteForce` also raises `password_spray`; `detectAbnormalDNS` also raises `dns_volume_spike`), so the live anomaly feed shows a few more distinct names than this table's one-row-per-detector listing.

## Database (144 tables)

Key tables: `security_logs`, `alerts`, `offenses`, `ueba_user_profiles`, `ueba_anomalies`, `attack_paths`, `correlation_rules`, `ioc_entries`, `soar_playbooks`, `ai_models`, `ai_insights`, `tenants`, `users`.

## Frontend (102 pages)

React + shadcn/ui + Tailwind + TanStack Query. WebSocket pushes real-time alerts/offenses/anomalies to all connected clients.

## Logging

All output → `/var/log/ExSIEM.log` (all) + `/var/log/ExSIEM.error` (errors). Audit + security logs kept 365 days. Falls back to `./logs/` if `/var/log` not writable.

## Deployment

```bash
npm install && npm run build && npm start        # Source
docker build -f deploy/Dockerfile .               # Docker
sudo ./exsiem-installer                           # Ubuntu/Debian
./scripts/build-dist.sh                           # Offline tarballs
```
