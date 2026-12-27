# ExSIEM Log Ingestion & AI Search Guide

## Overview

ExSIEM provides comprehensive log ingestion capabilities with AI-powered search and analysis. This guide covers log collection, ingestion APIs, AI search functionality, and real-time log processing.

## Table of Contents

- [Log Ingestion Architecture](#log-ingestion-architecture)
- [Agent-Based Log Collection](#agent-based-log-collection)
- [Modern Log Ingestion APIs](#modern-log-ingestion-apis)
- [Legacy Endpoints](#legacy-endpoints)
- [Reported Phishing Mailbox](#reported-phishing-mailbox)
- [AI-Powered Log Search](#ai-powered-log-search)
- [Log Processing Pipeline](#log-processing-pipeline)
- [File Upload & Batch Processing](#file-upload--batch-processing)
- [Implementation Examples](#implementation-examples)
- [Best Practices](#best-practices)

## Log Ingestion Architecture

### Multi-Stage Processing Pipeline

ExSIEM implements a sophisticated log processing pipeline:

1. **Ingestion Layer**: Agent-based collection and API endpoints
2. **Preprocessing**: Data normalization and validation
3. **AI Analysis**: Multi-LLM threat detection (llm1, llm2, llm3)
4. **MISP Correlation**: IOC matching and threat intelligence
5. **Storage**: Tenant-isolated data persistence
6. **Search & Analytics**: AI-powered search and visualization

### Supported Log Formats

- **Structured Logs**: JSON, CEF (Common Event Format)
- **Semi-Structured**: Syslog, Windows Event Logs
- **Unstructured**: Plain text, custom formats
- **File Formats**: CSV, TXT, JSON files

## Agent-Based Log Collection

### Agent Data Model

```typescript
interface Agent {
  id: string;                    // Unique agent identifier
  name: string;                  // Human-readable name
  description?: string;          // Agent description
  agentType: AgentType;          // Agent implementation type
  apiKey: string;                // Encrypted API key
  status: AgentStatus;           // Current status
  lastSeen?: Date;               // Last activity timestamp
  ipAddress?: string;            // Last known IP
  version?: string;              // Agent software version
  capabilities: string[];        // Supported log types
  configuration: AgentConfig;    // Agent-specific settings
  tenantId: string;              // Tenant isolation
  createdBy: string;             // Creator user ID
  createdAt: Date;
  updatedAt: Date;
}

type AgentType = 'fluentbit' | 'logstash' | 'fluentd' | 'custom' | 'filebeat';
type AgentStatus = 'active' | 'inactive' | 'revoked' | 'error';

interface AgentConfig {
  bufferSize: number;            // Local buffer size
  batchSize: number;             // Upload batch size
  retryAttempts: number;         // Retry configuration
  compressionEnabled: boolean;   // Compression settings
  filterRules: FilterRule[];     // Log filtering
}

interface FilterRule {
  field: string;
  operator: 'equals' | 'contains' | 'regex';
  value: string;
  action: 'include' | 'exclude';
}
```

### Agent Management APIs

#### Get All Agents

```http
GET /api/agents
Authorization: Session
```

**Response:**
```json
[
  {
    "id": "agent-uuid-1",
    "name": "Production Web Server Agent",
    "description": "Log collector for web server cluster",
    "agentType": "fluentbit",
    "status": "active",
    "lastSeen": "2025-01-15T10:25:00Z",
    "ipAddress": "192.168.1.10",
    "version": "1.9.3",
    "capabilities": ["apache", "nginx", "system"],
    "configuration": {
      "bufferSize": 1048576,
      "batchSize": 100,
      "retryAttempts": 3,
      "compressionEnabled": true
    },
    "createdAt": "2025-01-10T09:00:00Z"
  }
]
```

#### Create Agent

```http
POST /api/agents
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "name": "Database Server Agent",
  "description": "Log collector for database servers",
  "agentType": "fluentbit",
  "capabilities": ["mysql", "postgresql", "system"],
  "configuration": {
    "bufferSize": 2097152,
    "batchSize": 200,
    "retryAttempts": 5,
    "compressionEnabled": true,
    "filterRules": [
      {
        "field": "level",
        "operator": "equals",
        "value": "ERROR",
        "action": "include"
      }
    ]
  }
}
```

**Response (201 Created):**
```json
{
  "id": "new-agent-uuid",
  "name": "Database Server Agent",
  "apiKey": "exs_generated_secure_api_key_here",
  "status": "active",
  "configuration": {
    "bufferSize": 2097152,
    "batchSize": 200,
    "retryAttempts": 5,
    "compressionEnabled": true
  },
  "createdAt": "2025-01-15T12:00:00Z"
}
```

#### Revoke Agent

```http
POST /api/agents/{agentId}/revoke
Authorization: Session
```

**Response:**
```json
{
  "id": "agent-uuid",
  "status": "revoked",
  "revokedAt": "2025-01-15T12:00:00Z",
  "message": "Agent access revoked successfully"
}
```

## Modern Log Ingestion APIs

### Secure Agent Log Endpoint

The primary endpoint for secure, API key-authenticated log ingestion:

```http
POST /api/agents/logs
Authorization: Bearer {agent-api-key}
Content-Type: application/json
```

**Request Body (Structured Logs):**
```json
[
  {
    "timestamp": "2025-01-15T10:30:00Z",
    "level": "ERROR",
    "message": "Authentication failed for user admin",
    "source": "auth-service",
    "host": "web-server-01",
    "application": "webapp",
    "metadata": {
      "userId": "user-123",
      "sourceIp": "192.168.1.100",
      "userAgent": "Mozilla/5.0...",
      "sessionId": "sess-456"
    },
    "tags": ["authentication", "security", "failed_login"]
  },
  {
    "timestamp": "2025-01-15T10:31:00Z",
    "level": "INFO",
    "message": "User logout successful",
    "source": "auth-service",
    "host": "web-server-01",
    "metadata": {
      "userId": "user-789",
      "sessionDuration": 3600
    }
  }
]
```

**Request Body (Unstructured Logs):**
```json
[
  {
    "timestamp": "2025-01-15T10:30:00Z",
    "raw": "Jan 15 10:30:00 web-server-01 sshd[1234]: Failed password for admin from 192.168.1.100 port 22 ssh2",
    "source": "syslog",
    "host": "web-server-01"
  }
]
```

**Success Response:**
```json
{
  "message": "Logs processed successfully",
  "agent": "Production Web Server Agent",
  "recordsReceived": 2,
  "recordsProcessed": 2,
  "processingTime": "0.234s",
  "aiAnalysisQueued": true,
  "batchId": "batch-uuid-123"
}
```

**Error Responses:**
```json
// Authentication Error (401)
{
  "message": "Missing or invalid API key",
  "error": "INVALID_API_KEY"
}

// Agent Revoked (401)
{
  "message": "Agent access revoked or suspended",
  "error": "AGENT_REVOKED"
}

// Validation Error (400)
{
  "message": "Invalid log format",
  "error": "VALIDATION_ERROR",
  "details": [
    {
      "field": "timestamp",
      "message": "Invalid ISO 8601 timestamp format"
    }
  ]
}

// Rate Limit (429)
{
  "message": "Log ingestion rate limit exceeded",
  "error": "RATE_LIMIT_EXCEEDED",
  "retryAfter": 60
}
```

### Agent Activity Tracking

Each log submission automatically tracks agent activity:

```typescript
interface AgentActivity {
  id: string;
  agentId: string;
  activityType: 'log_upload' | 'heartbeat' | 'config_update';
  ipAddress?: string;
  userAgent?: string;
  bytesTransferred: number;
  logsProcessed: number;
  status: 'success' | 'error' | 'partial';
  errorMessage?: string;
  processingTime: number;
  createdAt: Date;
}
```

## Legacy Endpoints

### Fluent Bit Endpoint (Deprecated)

```http
POST /api/fluentbit/logs/{agentId}
Content-Type: application/json
```

**Note**: This endpoint is deprecated. Use the modern `/api/agents/logs` endpoint with API key authentication.

### BindPlane Endpoint (Deprecated)

```http
POST /api/bindplane/logs/{agentId}
Content-Type: application/json
```

**Note**: This endpoint is deprecated. Use the modern `/api/agents/logs` endpoint with API key authentication.

## Reported Phishing Mailbox

The one log source every SOC already has and no SIEM reads: the mailbox users
forward suspicious mail to (`phishing@corp.example`). ExSIEM polls it over the
vendor's HTTPS API — **Microsoft Graph** for Microsoft 365, the **Gmail REST
API** for Google Workspace; no IMAP, no new dependency — and turns every
message into **one `email_reported` security event** that the correlation
engine, the IOC matcher and search all see.

It is a pull integration in the same framework as the EDR/SaaS collectors:
**Log Sources → API pull integrations → Microsoft 365 Reported-Phishing Mailbox**
or **Google Workspace Reported-Phishing Mailbox**. Credentials are AES-256-GCM
encrypted at rest and masked in every API response; the poller runs on the
collector schedule; **Test** authenticates, fetches the newest message and shows
the parsed event without storing, marking or moving anything.

### What one event carries

| On the event | From |
|---|---|
| `source` = `mailbox:<address>`, `category` = `email`, `action` = `email_reported` | always |
| Sender (From, Reply-To, Return-Path), recipient, subject, Message-ID, received time | message headers |
| **Reporter** (the user who forwarded it) and the **original sender** | `Fwd:`/`FW:` subject or a forwarded-message marker in the body, plus the quoted `From:` line — best effort; or the attached `.eml`'s own `From:` |
| `spf` / `dkim` / `dmarc` verdicts, sender IP | `Authentication-Results` (the attached `.eml`'s header wins over the forward wrapper's — the wrapper is authenticated by the reporter's own domain) |
| Every URL in the text and HTML bodies, HTML entities decoded, **Safe Links** (`safelinks.protection.outlook.com/?url=`) and **Proofpoint URL Defense** v1/v2/v3 wrappers unwrapped, and their domains | bodies (bounded: 100 URLs, 512 KB examined) |
| Attachments: name, size, content type, **SHA-256** | attachment bytes, hashed and discarded — never stored (bounded: 20 attachments, 8 MB each) |
| The reported message's own From / Subject / Message-ID / Authentication-Results | an attached `.eml` (or an Outlook item attachment, which Graph serves as MIME) — top-level RFC 822 headers only, 64 KB cap. `.msg` (OLE) is recorded as an attachment and not opened. |
| `threatScore` baseline | authentication failures + link count + risky attachment types + Reply-To mismatch + **IOC hit** |
| `threat.indicator.file.hash.sha256` | when an attachment hash is an active Hash indicator in `ioc_entries` — looked up at poll time |

The body itself is not stored; a 256-character preview is. The IOC matcher
reads the URL domains from the message text and the hashes from `iocs`
(`sha256:<hex>`), so imported Domain and Hash indicators fire on a reported
phish with no extra configuration. Two rules ship for it (**Reported Phishing
with Failed Authentication and a Link**, **Reported Phishing Attachment Hash
Matches IOC**) and the ECS tree (`email.*`, `url.*`, `file.*`,
`threat.indicator.*`) is there for your own.

### Microsoft 365 (Graph)

1. **Entra admin center → App registrations → New registration.** Single
   tenant. Note the **Application (client) ID** and **Directory (tenant) ID**.
2. **API permissions → Add a permission → Microsoft Graph → Application
   permissions → `Mail.Read` → Grant admin consent.** Application, not
   delegated: the poller runs with no signed-in user.
3. **Certificates & secrets → New client secret.** Copy the *value* now; it is
   shown once.
4. **Restrict the app to the one mailbox.** `Mail.Read` as granted reads every
   mailbox in the tenant. An Exchange Online **Application Access Policy** cuts
   that down to the phishing mailbox (a mail-enabled security group containing
   it also works):

   ```powershell
   Connect-ExchangeOnline
   New-ApplicationAccessPolicy -AppId <application-client-id> `
     -PolicyScopeGroupId phishing@corp.example -AccessRight RestrictAccess `
     -Description "ExSIEM reported-phishing mailbox"
   Test-ApplicationAccessPolicy -Identity phishing@corp.example -AppId <application-client-id>   # AccessCheckResult: Granted
   Test-ApplicationAccessPolicy -Identity someone.else@corp.example -AppId <application-client-id> # AccessCheckResult: Denied
   ```

   The policy takes up to 30 minutes to apply. (Tenants on Exchange's newer
   *RBAC for Applications* can scope the same way with a management scope.)
5. In ExSIEM: **Log Sources → API pull integrations → Microsoft 365
   Reported-Phishing Mailbox** — client ID, client secret, tenant ID, mailbox
   address; folder defaults to `inbox`. **Test**, then save.

The cursor is the newest `receivedDateTime` ingested; the first poll looks back
24 hours. `mark_as_read` and `move_to_folder` are off by default and not needed
for correctness; if you enable them, they run only after the batch writer has
accepted every event of the poll.

### Google Workspace (Gmail)

1. **Google Cloud console → select a project → APIs & Services → Enable the
   Gmail API.**
2. **IAM & Admin → Service accounts → Create service account** (no project
   roles are needed) → **Keys → Add key → JSON** and download it. Note the
   service account's numeric **client ID** (shown as *Unique ID*).
3. **Google Admin console → Security → Access and data control → API controls →
   Manage Domain Wide Delegation → Add new.** Client ID from step 2, OAuth
   scope `https://www.googleapis.com/auth/gmail.readonly`. Add
   `https://www.googleapis.com/auth/gmail.modify` only if you will turn on
   mark-as-read or move-to-label — the poller asks for the narrower scope
   otherwise.
4. In ExSIEM: **Log Sources → API pull integrations → Google Workspace
   Reported-Phishing Mailbox** — paste the JSON key into *Service-account JSON
   key* (only `client_email` and `private_key` are read from it; it is stored
   encrypted), enter the mailbox address to impersonate; label defaults to
   `INBOX`. **Test**, then save.

The poller signs its own RFC 7523 JWT assertion (RS256, `sub` = the mailbox)
with `node:crypto` and exchanges it at `oauth2.googleapis.com`. The cursor is
the Gmail `historyId`; the first poll lists the last 24 hours and records the
profile's `historyId` *before* listing, so a message that lands mid-poll is
picked up next time rather than skipped. An expired `historyId` (Google keeps
about a week) falls back to a list and starts a fresh cursor.

### Bounds and where they are set

`MAILBOX_POLL_MAX_MESSAGES` (200), `MAILBOX_POLL_MAX_BODY_BYTES` (512 KB) and
`MAILBOX_POLL_MAX_ATTACHMENT_BYTES` (8 MB) are documented in
[CONFIGURATION.md](CONFIGURATION.md#reported-phishing-mailbox-poller); 20
attachments, 100 URLs and 64 KB of `.eml` headers per message are fixed. A
message cap is drained across polls (the cursor advances only over what was
fetched), an attachment over the size cap is recorded as metadata with
`hashSkipped: "too_large"`, and a truncated body or URL list is flagged on the
event — nothing above a cap is silently lost.

Every outbound request goes through the SSRF-guarded fetch with an explicit
allowlist of the four vendor hosts (`login.microsoftonline.com`,
`graph.microsoft.com`, `oauth2.googleapis.com`, `gmail.googleapis.com`); a
mailbox source has no operator-supplied URL at all.

## AI-Powered Log Search

### Natural Language Log Search

The Log Search page's **Ask AI** tab and the endpoint below translate a
plain-English question into ExQL, validate it, run it, and return the rows
together with the ExQL that actually ran. A question has two possible
readers: the tenant's `log_search` model, and the built-in translator
(`server/nlHeuristicTranslator.ts`) that answers when no model does, when the
model's query is rejected, or when the caller refuses the model with
`executionMode: "deterministic"`. The response always says which one ran and,
when it was not the model, why.

```http
POST /api/logs/ai-search
Authorization: Session
Content-Type: application/json
```

**Rate Limiting**: 10 natural-language requests per 5 minutes per IP/user. A
query that is already ExQL is metered on the far larger structured-search
budget instead.

**Request Body:**
```json
{
  "query": "failed logins for user jdoe in the last 15 minutes",
  "timeRange": "24h",
  "startDate": "2026-07-01T00:00:00Z",
  "endDate": "2026-07-02T00:00:00Z",
  "logLevel": "error",
  "category": "all",
  "source": "all",
  "executionMode": "interpreted"
}
```

- `query` (required, ≤ 2000 characters) — plain English, or ExQL, which runs
  verbatim.
- `timeRange` — `1h`, `6h`, `24h`, `7d`, `30d`, `last 7d`, `custom`, or `all`
  (no bound). Applied only when the query names no window of its own.
- `startDate` / `endDate` — ISO-8601. An explicit window is authoritative
  over a model's habitual `last 24h`; a supplied-but-invalid bound is refused
  with 400 rather than silently widened.
- `logLevel`, `category`, `source` — the page's shared dropdowns; `all` and
  `any` mean no filter.
- `executionMode` — `interpreted` (default: a model is consulted when one is
  available for the tenant and user) or `deterministic` (never a model).

**Response:**
```json
{
  "logs": [
    {
      "id": "log-uuid-1",
      "timestamp": "2026-10-08T10:30:00Z",
      "level": "error",
      "message": "Failed password for jdoe from 10.0.0.5 port 51822 ssh2",
      "source": "sshd",
      "category": "authentication",
      "sourceIp": "10.0.0.5",
      "user": "jdoe"
    }
  ],
  "totalCount": 3,
  "query": "auth user:jdoe message:fail last 15m",
  "exqlQuery": "auth user:jdoe message:fail last 15m",
  "queryOrigin": "heuristic",
  "naturalLanguage": true,
  "aiFallbackReason": "model-unavailable",
  "aiCorrected": false,
  "warnings": [],
  "reliability": "direct",
  "hotStoreFallback": false,
  "fallbackReason": null,
  "aiSummary": "Found 3 log entries. 3 error-level events detected. Sources: sshd. user jdoe, source 10.0.0.5.",
  "threatAnalysis": {
    "riskLevel": "high",
    "suspiciousActivities": ["Authentication failures detected (3 of 3 authentication events)", "3 high-severity events"],
    "recommendations": ["Investigate the source IPs for IOC matches", "Review account lockout policies"]
  },
  "executionTime": 41
}
```

- `queryOrigin` — `ai` (the model's query), `learned-cache` (a previously
  learned translation of the same words; no model call), or `heuristic` (the
  built-in translator, or the input was ExQL and ran verbatim).
- `aiFallbackReason` — why a natural-language input did not run through a
  model: `model-unavailable` (none configured, over the monthly budget,
  provider error, empty completion), `model-rejected` (the model answered and
  the server refused its query — invalid after one correction, or it dropped
  an indicator the question named), `deterministic-mode`, or `null` when a
  model answered or the input was ExQL.
- `aiSummary` and `threatAnalysis` are rule-based over the result rows and
  never a model's judgment; the page titles that card accordingly.
- `facets` (who / where / when, counted from the returned rows),
  `reliability`, `hotStoreFallback`, `fallbackReason` and `warnings` are the
  zero-result consistency contract described in `docs/EXQL_REFERENCE.md`.

### Advanced Search Options

#### Complex Queries
```json
{
  "query": "Find all network connections from internal hosts to external domains that occurred after failed authentication events, focusing on potential data exfiltration",
  "timeRange": "7d",
  "correlateEvents": true,
  "threatHunting": true,
  "maxResults": 500
}
```

#### Technical Search
```json
{
  "query": "source_ip:192.168.1.100 AND (failed OR error OR denied) AND timestamp:[now-24h TO now]",
  "queryType": "structured",
  "fields": ["timestamp", "source_ip", "message", "level"],
  "aggregations": {
    "byHour": {
      "field": "timestamp",
      "interval": "1h"
    },
    "bySource": {
      "field": "source",
      "limit": 10
    }
  }
}
```

### Search Result Actions

#### Save Search Query
```http
POST /api/logs/searches/save
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "name": "Failed Login Investigation",
  "query": "Show me all failed login attempts from suspicious IPs",
  "description": "Regular search for monitoring authentication threats",
  "schedule": {
    "enabled": true,
    "frequency": "daily",
    "time": "09:00"
  }
}
```

#### Export Search Results
```http
POST /api/logs/searches/{searchId}/export
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "format": "json",
  "includeMetadata": true,
  "includeAIAnalysis": true
}
```

## Log Processing Pipeline

### Multi-LLM AI Analysis

ExSIEM processes logs through multiple AI models for comprehensive analysis:

```typescript
interface LogProcessingResult {
  logId: string;
  processingStage: ProcessingStage;
  aiResults: AIAnalysisResult[];
  mispCorrelation: MISPCorrelationResult;
  iocMatches: IOCMatch[];
  threatScore: number;
  confidence: number;
  processingTime: number;
  status: 'completed' | 'processing' | 'error';
}

interface AIAnalysisResult {
  modelId: string;
  modelName: string;
  analysis: {
    threatLevel: ThreatLevel;
    confidence: number;
    categories: string[];
    indicators: string[];
    recommendations: string[];
  };
  processingTime: number;
  cost: number;
}

type ProcessingStage = 
  | 'ingestion' 
  | 'preprocessing' 
  | 'ai_analysis_1' 
  | 'ai_analysis_2' 
  | 'ai_analysis_3'
  | 'misp_correlation' 
  | 'ioc_matching' 
  | 'storage' 
  | 'indexing';
```

### Real-Time Processing Status

```http
GET /api/logs/processing/{batchId}
Authorization: Session
```

**Response:**
```json
{
  "batchId": "batch-uuid-123",
  "status": "processing",
  "progress": 0.75,
  "totalLogs": 150,
  "processedLogs": 113,
  "stages": {
    "ingestion": "completed",
    "preprocessing": "completed",
    "ai_analysis_1": "completed",
    "ai_analysis_2": "processing",
    "ai_analysis_3": "pending",
    "misp_correlation": "pending",
    "storage": "pending"
  },
  "estimatedCompletion": "2025-01-15T12:05:00Z",
  "errors": 0
}
```

## File Upload & Batch Processing

### Upload Log Files

```http
POST /api/files/upload
Authorization: Session
Content-Type: multipart/form-data
```

**Form Data:**
- `file`: Log file (CSV, TXT, JSON)
- `description`: Optional file description
- `parseConfig`: Optional parsing configuration

**Supported File Types:**
- **CSV**: Structured log data with headers
- **TXT**: Plain text logs (syslog format)
- **JSON**: Structured JSON logs (one per line or array)

**Response:**
```json
{
  "id": "file-uuid-123",
  "filename": "security_logs_2025-01-15.csv",
  "fileType": "text/csv",
  "fileSize": 2048576,
  "recordCount": 1500,
  "status": "processing",
  "uploadedAt": "2025-01-15T12:00:00Z",
  "estimatedProcessingTime": "3-5 minutes"
}
```

### File Processing Status

```http
GET /api/files/{fileId}/status
Authorization: Session
```

**Response:**
```json
{
  "id": "file-uuid-123",
  "filename": "security_logs_2025-01-15.csv",
  "status": "completed",
  "progress": 100,
  "recordsProcessed": 1500,
  "recordsSuccess": 1485,
  "recordsError": 15,
  "processingTime": "4m 23s",
  "aiAnalysisResults": {
    "threatsDetected": 23,
    "criticalAlerts": 5,
    "iocMatches": 12,
    "averageThreatScore": 6.8
  },
  "errors": [
    {
      "line": 45,
      "error": "Invalid timestamp format",
      "record": "2025-01-15 25:99:00,ERROR,Invalid time"
    }
  ]
}
```

## Implementation Examples

### Agent Log Submission

#### Python Agent Example
```python
import requests
import json
import time
from typing import List, Dict, Any

class ExSIEMAgent:
    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url
        self.api_key = api_key
        self.session = requests.Session()
        self.session.headers.update({
            'Authorization': f'Bearer {api_key}',
            'Content-Type': 'application/json',
            'User-Agent': 'ExSIEM-Agent/1.0'
        })
    
    def submit_logs(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Submit logs to ExSIEM platform"""
        try:
            response = self.session.post(
                f"{self.base_url}/api/agents/logs",
                json=logs,
                timeout=30
            )
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            raise Exception(f"Failed to submit logs: {e}")
    
    def format_syslog_entry(self, raw_log: str, source: str, host: str) -> Dict[str, Any]:
        """Format a raw syslog entry for submission"""
        return {
            'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ'),
            'raw': raw_log,
            'source': source,
            'host': host,
            'level': self.extract_log_level(raw_log),
            'message': self.extract_message(raw_log)
        }
    
    def batch_submit(self, logs: List[Dict[str, Any]], batch_size: int = 100):
        """Submit logs in batches"""
        results = []
        for i in range(0, len(logs), batch_size):
            batch = logs[i:i + batch_size]
            result = self.submit_logs(batch)
            results.append(result)
            time.sleep(1)  # Rate limiting
        return results

# Usage example
agent = ExSIEMAgent('https://your-exsiem.com', 'exs_your_api_key')

# Submit structured logs
logs = [
    {
        'timestamp': '2025-01-15T10:30:00Z',
        'level': 'ERROR',
        'message': 'Authentication failed',
        'source': 'auth-service',
        'metadata': {
            'user': 'admin',
            'source_ip': '192.168.1.100'
        }
    }
]

result = agent.submit_logs(logs)
print(f"Submitted {result['recordsReceived']} logs successfully")
```

#### Node.js Agent Example
```javascript
const axios = require('axios');

class ExSIEMAgent {
    constructor(baseURL, apiKey) {
        this.baseURL = baseURL;
        this.client = axios.create({
            baseURL,
            headers: {
                'Authorization': `Bearer ${apiKey}`,
                'Content-Type': 'application/json',
                'User-Agent': 'ExSIEM-Agent-Node/1.0'
            },
            timeout: 30000
        });
    }
    
    async submitLogs(logs) {
        try {
            const response = await this.client.post('/api/agents/logs', logs);
            return response.data;
        } catch (error) {
            if (error.response) {
                throw new Error(`API Error: ${error.response.status} - ${error.response.data.message}`);
            }
            throw new Error(`Network Error: ${error.message}`);
        }
    }
    
    async healthCheck() {
        try {
            const response = await this.client.get('/api/health');
            return response.status === 200;
        } catch {
            return false;
        }
    }
    
    formatApplicationLog(level, message, metadata = {}) {
        return {
            timestamp: new Date().toISOString(),
            level: level.toUpperCase(),
            message,
            source: 'application',
            host: require('os').hostname(),
            metadata,
            tags: this.generateTags(level, message)
        };
    }
    
    generateTags(level, message) {
        const tags = [level.toLowerCase()];
        
        // Auto-tag based on content
        if (message.toLowerCase().includes('authentication')) {
            tags.push('authentication');
        }
        if (message.toLowerCase().includes('failed') || level === 'ERROR') {
            tags.push('security');
        }
        
        return tags;
    }
}

// Usage
const agent = new ExSIEMAgent('https://your-exsiem.com', 'exs_your_api_key');

// Submit logs with automatic tagging
const log = agent.formatApplicationLog('ERROR', 'Authentication failed for user admin', {
    userId: 'admin',
    sourceIp: '192.168.1.100',
    userAgent: 'Mozilla/5.0...'
});

agent.submitLogs([log])
    .then(result => console.log('Logs submitted:', result))
    .catch(error => console.error('Submission failed:', error));
```

### AI Search Implementation

#### Frontend Search Component
```typescript
import React, { useState } from 'react';
import { useMutation } from '@tanstack/react-query';

interface SearchResult {
  searchId: string;
  results: LogEntry[];
  aiAnalysis: AIAnalysis;
  queryMetrics: QueryMetrics;
}

export const AILogSearch: React.FC = () => {
  const [query, setQuery] = useState('');
  const [timeRange, setTimeRange] = useState('24h');
  const [results, setResults] = useState<SearchResult | null>(null);
  
  const searchMutation = useMutation({
    mutationFn: async (searchParams: SearchParams) => {
      const response = await fetch('/api/logs/ai-search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(searchParams)
      });
      
      if (!response.ok) {
        const error = await response.json();
        throw new Error(error.message);
      }
      
      return response.json();
    },
    onSuccess: (data) => {
      setResults(data);
    }
  });
  
  const handleSearch = () => {
    if (!query.trim()) return;
    
    searchMutation.mutate({
      query,
      timeRange,
      maxResults: 100,
      includeContext: true
    });
  };
  
  return (
    <div className="space-y-6">
      <div className="flex gap-4">
        <div className="flex-1">
          <Input
            placeholder="Ask questions about your logs in natural language..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyPress={(e) => e.key === 'Enter' && handleSearch()}
            data-testid="ai-search-input"
          />
        </div>
        <Select value={timeRange} onValueChange={setTimeRange}>
          <SelectTrigger className="w-32">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="1h">Last Hour</SelectItem>
            <SelectItem value="24h">Last 24h</SelectItem>
            <SelectItem value="7d">Last Week</SelectItem>
            <SelectItem value="30d">Last Month</SelectItem>
          </SelectContent>
        </Select>
        <Button 
          onClick={handleSearch}
          disabled={searchMutation.isPending || !query.trim()}
          data-testid="search-button"
        >
          {searchMutation.isPending ? 'Searching...' : 'Search'}
        </Button>
      </div>
      
      {/* Quick Search Examples */}
      <div className="flex flex-wrap gap-2">
        {[
          'Show failed login attempts',
          'Find suspicious network connections',
          'Detect malware activity',
          'Identify privilege escalation'
        ].map(example => (
          <Button
            key={example}
            variant="outline"
            size="sm"
            onClick={() => setQuery(example)}
            data-testid={`example-${example.replace(/\s+/g, '-').toLowerCase()}`}
          >
            {example}
          </Button>
        ))}
      </div>
      
      {/* Search Results */}
      {results && (
        <div className="space-y-6">
          {/* AI Analysis Summary */}
          <div className="bg-blue-50 rounded-lg p-4">
            <h3 className="font-semibold text-blue-900">AI Analysis</h3>
            <p className="text-blue-800 mt-2">{results.aiAnalysis.summary}</p>
            
            {results.aiAnalysis.recommendations.length > 0 && (
              <div className="mt-4">
                <h4 className="font-medium text-blue-900">Recommendations:</h4>
                <ul className="list-disc list-inside text-blue-800 mt-1">
                  {results.aiAnalysis.recommendations.map((rec, idx) => (
                    <li key={idx}>{rec}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
          
          {/* Search Results */}
          <div className="space-y-3">
            <div className="flex justify-between items-center">
              <h3 className="font-semibold">
                {results.queryMetrics.totalResults} Results 
                ({results.queryMetrics.searchTime})
              </h3>
              <Badge variant="outline">
                Cost: ${results.queryMetrics.cost.toFixed(4)}
              </Badge>
            </div>
            
            {results.results.map((log, idx) => (
              <div key={log.id} className="border rounded-lg p-4" data-testid={`result-${idx}`}>
                <div className="flex justify-between items-start">
                  <div className="flex-1">
                    <div className="flex items-center gap-2 mb-2">
                      <Badge variant={log.level === 'ERROR' ? 'destructive' : 'secondary'}>
                        {log.level}
                      </Badge>
                      <span className="text-sm text-gray-500">{log.source}</span>
                      <span className="text-sm text-gray-500">{log.host}</span>
                    </div>
                    <p className="font-mono text-sm">{log.message}</p>
                    <p className="text-xs text-gray-500 mt-1">
                      {new Date(log.timestamp).toLocaleString()}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge variant="outline">
                      Threat: {log.threatScore}/10
                    </Badge>
                    <Badge variant="outline">
                      Relevance: {Math.round(log.relevanceScore * 100)}%
                    </Badge>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
```

## Best Practices

### 1. Agent Configuration
- **Secure API Keys**: Store API keys securely and rotate regularly
- **Batch Optimization**: Use appropriate batch sizes for your network conditions
- **Error Handling**: Implement robust retry logic with exponential backoff
- **Local Buffering**: Buffer logs locally during network outages

### 2. Log Quality
- **Structured Logging**: Use structured formats (JSON) whenever possible
- **Consistent Timestamps**: Always use ISO 8601 format for timestamps
- **Rich Metadata**: Include relevant context and metadata fields
- **Data Validation**: Validate log data before submission

### 3. AI Search Optimization
- **Specific Queries**: Use specific, focused queries for better results
- **Time Scoping**: Limit searches to relevant time ranges
- **Cost Awareness**: Monitor AI search costs and implement budgets
- **Result Caching**: Save and reuse frequent search patterns

### 4. Performance Optimization
- **Index Strategy**: Ensure proper indexing for search performance
- **Retention Policies**: Implement log retention based on compliance needs
- **Archive Strategy**: Archive old logs to cost-effective storage
- **Load Balancing**: Distribute log ingestion across multiple endpoints

### 5. Security Considerations
- **Transport Security**: Always use HTTPS for log transmission
- **Data Sanitization**: Sanitize sensitive data before logging
- **Access Controls**: Implement proper access controls for log data
- **Audit Trails**: Maintain audit trails for log access and searches

---

This log ingestion and AI search guide provides comprehensive coverage of ExSIEM's log processing capabilities, enabling organizations to effectively collect, process, and analyze security logs for enhanced threat detection and response.