# ExSIEM Threat Intelligence APIs Guide

## Overview

ExSIEM provides comprehensive threat intelligence capabilities including MISP integration, IOC management, offense tracking, and automated threat correlation. This guide covers all threat intelligence APIs and implementation patterns.

## Table of Contents

- [MISP Integration](#misp-integration)
- [IOC Management](#ioc-management)
- [Reference Sets](#reference-sets)
- [Offense Management](#offense-management)
- [AI-Powered Analysis](#ai-powered-analysis)
- [Threat Correlation](#threat-correlation)
- [Implementation Examples](#implementation-examples)
- [Best Practices](#best-practices)

## MISP Integration

### MISP Configuration Management

ExSIEM supports multiple MISP instances for comprehensive threat intelligence feeds.

#### MISP Configuration Data Model

```typescript
interface MISPConfig {
  id: string;                    // Unique configuration ID
  name: string;                  // Human-readable name
  url: string;                   // MISP instance URL
  apiKey: string;                // Encrypted API key
  syncDirection: SyncDirection;  // Pull, Push, or Bidirectional
  syncInterval: number;          // Sync interval in seconds
  isEnabled: boolean;            // Active status
  lastSync?: Date;               // Last successful sync
  syncStatus: SyncStatus;        // Current sync status
  eventFilters: EventFilter[];   // Filtering criteria
  tenantId: string;              // Tenant isolation
  createdAt: Date;
  updatedAt: Date;
}

type SyncDirection = 'pull' | 'push' | 'bidirectional';
type SyncStatus = 'idle' | 'syncing' | 'error' | 'success';

interface EventFilter {
  attribute: string;             // MISP attribute type
  operation: 'equals' | 'contains' | 'matches';
  value: string;
  enabled: boolean;
}
```

### Get MISP Configurations

```http
GET /api/misp-configs
Authorization: Session
```

**Response:**
```json
[
  {
    "id": "misp-uuid-1",
    "name": "Primary MISP Instance",
    "url": "https://misp.company.com",
    "syncDirection": "pull",
    "syncInterval": 3600,
    "isEnabled": true,
    "lastSync": "2025-01-15T10:30:00Z",
    "syncStatus": "success",
    "eventFilters": [
      {
        "attribute": "malware-sample",
        "operation": "equals",
        "value": "true",
        "enabled": true
      }
    ],
    "createdAt": "2025-01-10T09:00:00Z"
  }
]
```

### Create MISP Configuration

```http
POST /api/misp-configs
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "name": "External Threat Feed",
  "url": "https://external-misp.threatintel.com",
  "apiKey": "your-misp-api-key-here",
  "syncDirection": "pull",
  "syncInterval": 1800,
  "eventFilters": [
    {
      "attribute": "threat-level",
      "operation": "equals",
      "value": "high",
      "enabled": true
    },
    {
      "attribute": "category",
      "operation": "contains",
      "value": "malware",
      "enabled": true
    }
  ]
}
```

**Response (201 Created):**
```json
{
  "id": "new-misp-uuid",
  "name": "External Threat Feed",
  "url": "https://external-misp.threatintel.com",
  "syncDirection": "pull",
  "syncInterval": 1800,
  "isEnabled": true,
  "syncStatus": "idle",
  "testStatus": "pending",
  "createdAt": "2025-01-15T12:00:00Z"
}
```

### Test MISP Connection

```http
POST /api/misp-configs/{configId}/test
Authorization: Session
Content-Type: application/json
```

**Request Body (optional):**
```json
{
  "testQuery": {
    "eventId": "12345",
    "attributeType": "ip-src"
  }
}
```

**Success Response:**
```json
{
  "success": true,
  "connectionTime": 0.45,
  "mispVersion": "2.4.158",
  "serverInfo": {
    "version": "2.4.158",
    "pymisp_version": "2.4.158.1",
    "authenticated": true,
    "user_email": "api@company.com"
  },
  "testResults": {
    "eventsCount": 1247,
    "attributesCount": 8934,
    "lastUpdate": "2025-01-15T09:45:00Z"
  }
}
```

**Error Response:**
```json
{
  "success": false,
  "error": "Connection timeout",
  "errorCode": "CONNECTION_TIMEOUT",
  "suggestions": [
    "Verify MISP server URL is accessible",
    "Check API key permissions",
    "Ensure firewall allows outbound connections"
  ]
}
```

### Trigger MISP Sync

```http
POST /api/misp-configs/{configId}/sync
Authorization: Session
Content-Type: application/json
```

**Request Body (optional):**
```json
{
  "syncType": "incremental",
  "timeRange": {
    "from": "2025-01-14T00:00:00Z",
    "to": "2025-01-15T23:59:59Z"
  },
  "forceFullSync": false
}
```

**Response:**
```json
{
  "syncId": "sync-uuid-123",
  "status": "started",
  "estimatedDuration": "5-10 minutes",
  "syncType": "incremental",
  "message": "Sync initiated successfully"
}
```

### Get MISP Sync Status

```http
GET /api/misp-configs/{configId}/sync/{syncId}
Authorization: Session
```

**Response:**
```json
{
  "syncId": "sync-uuid-123",
  "status": "completed",
  "progress": 100,
  "startTime": "2025-01-15T12:00:00Z",
  "endTime": "2025-01-15T12:07:30Z",
  "results": {
    "eventsProcessed": 45,
    "attributesCreated": 234,
    "attributesUpdated": 67,
    "iocCreated": 189,
    "errors": 0
  },
  "logs": [
    "Connecting to MISP instance...",
    "Fetching events since last sync...",
    "Processing 45 events...",
    "Sync completed successfully"
  ]
}
```

## Free feed catalogue

ExSIEM ships a catalogue of **16 public threat-intelligence feeds**. Eight are
enabled automatically on a fresh install, across five independent publishers, so
a new deployment starts matching traffic against known-bad indicators without
anyone hunting down a URL.

### What is enabled by default

| Feed | Publisher | Indicators | Confidence |
|---|---|---|---|
| Feodo Tracker (botnet C2) | abuse.ch | IP | 90 |
| SSL Blacklist (botnet C2) | abuse.ch | IP | 90 |
| URLhaus (malware distribution) | abuse.ch | URL | 85 |
| Compromised hosts | Proofpoint Emerging Threats | IP | 75 |
| Threat-Intel IPs | DigitalSide | IP | 75 |
| Threat-Intel domains | DigitalSide | Domain | 75 |
| CINS Army List | Sentinel IPS | IP | 70 |
| Reported attacker IPs | blocklist.de | IP | 60 |

The confidence is **per feed**, not a constant. A curated botnet-C2 list and a
high-volume list of hosts that touched a honeypot are both useful and are not the
same evidence; scoring them identically makes the number meaningless. That value
flows onto every indicator the feed produces and into the alerts it raises.

### What is catalogued but not enabled

Two reasons a feed is opt-in, and both are shown in the catalogue:

- **Licence.** Spamhaus DROP, OpenPhish's community feed and Phishing Army
  restrict or condition commercial use. They are one click away, but choosing
  them is a decision to make knowingly rather than inherit.
- **Signal, not verdict.** The Tor exit-node list is catalogued at confidence 40
  and threat level `low`, tagged `context` rather than `malware`. Tor use is not
  an attack; the list is there so "an admin logged in from an anonymiser" is
  answerable, not so a privacy-conscious user raises an incident.

Also opt-in: ThreatFox, FireHOL Level 1, DigitalSide URLs and Botvrij domains —
useful, higher-volume, and better enabled deliberately.

### Browsing and enabling

```bash
# What is available, with publisher, licence, indicator kind and confidence
curl -s localhost:5000/api/threat-intel/catalogue | jq '.feeds[] | {key, name, licence, confidence}'

# Enable one for this tenant, by its stable key
curl -s -X POST localhost:5000/api/threat-intel/catalogue/spamhaus-drop/enable

# A feed that needs a publisher account takes its key here
curl -s -X POST localhost:5000/api/threat-intel/catalogue/abusech-threatfox-recent/enable \
  -H 'Content-Type: application/json' -d '{"apiKey":"<your-key>"}'
```

The URL and format always come from the catalogue, never from the request body,
so this endpoint cannot be used to register an arbitrary URL under a trusted
publisher's name and confidence.

### abuse.ch and API keys

abuse.ch requires a free **Auth-Key** for its downloads. Paste it into the feed's
API key field and ExSIEM sends it as abuse.ch's own `Auth-Key` header. Without
one, the poll fails visibly — the feed goes to `error` with the HTTP status — it
does not quietly report a successful poll of zero indicators.

### Adding your own list

A one-indicator-per-line list is feed type `plaintext`:

```bash
curl -s -X POST localhost:5000/api/threat-intel/feeds \
  -H 'Content-Type: application/json' \
  -d '{"name":"Internal blocklist","type":"plaintext","url":"https://intel.example.com/bad-ips.txt","isEnabled":true}'
```

The parser strips `#`, `;` and `//` comments — whole-line and trailing — and takes
the first whitespace- or comma-delimited field, which covers Spamhaus's
`<cidr> ; SBL123`, FireHOL's netsets and lists with a trailing date column. Each
line is classified on its own value, so a mixed list of addresses, domains,
URLs, hashes and networks ingests correctly; the feed's declared kind is only a
fallback for lines that classify as nothing.

A feed the catalogue does not recognise is attributed to **itself** at a modest
confidence of 50. It never inherits a catalogued publisher's name or score.

### A note on verification

The catalogue records each feed's URL, format and licence from its publisher's
documentation. Those URLs were **not** fetched when the catalogue was written —
the build environment's egress policy refuses these hosts — and every entry
carries `verified: false` to say so, which a CI gate enforces. A feed's real
reachability is established by its first poll, which reports an error rather
than a silent zero.

## IOC Management

### IOC Data Model

```typescript
interface IOC {
  id: string;                    // Unique IOC identifier
  type: IOCType;                 // IOC type
  value: string;                 // IOC value
  confidence: number;            // Confidence score (0-100)
  source: string;                // Source of the IOC
  description?: string;          // Human-readable description
  threatLevel: ThreatLevel;      // Threat severity
  tags: string[];                // Associated tags
  firstSeen: Date;               // First observation
  lastSeen: Date;                // Last observation
  expiresAt?: Date;              // Expiration date
  isActive: boolean;             // Active status
  misp_event_id?: string;        // Associated MISP event
  references: Reference[];       // External references
  tenantId: string;              // Tenant isolation
  createdAt: Date;
  updatedAt: Date;
}

type IOCType = 'IP' | 'Domain' | 'URL' | 'Hash' | 'Email' | 'Registry' | 'File';
type ThreatLevel = 'low' | 'medium' | 'high' | 'critical';

interface Reference {
  type: 'url' | 'report' | 'analysis';
  url: string;
  title?: string;
  description?: string;
}
```

### Get IOCs

```http
GET /api/iocs
Authorization: Session
```

**Query Parameters:**
- `type`: Filter by IOC type (IP, Domain, URL, Hash, Email, Registry, File)
- `threatLevel`: Filter by threat level (low, medium, high, critical)
- `source`: Filter by source
- `active`: Filter by active status (true/false)
- `limit`: Number of results (default: 100, max: 1000)
- `offset`: Pagination offset
- `sortBy`: Sort field (createdAt, lastSeen, confidence, threatLevel)
- `sortOrder`: Sort order (asc, desc)

**Response:**
```json
{
  "iocs": [
    {
      "id": "ioc-uuid-1",
      "type": "IP",
      "value": "192.168.1.100",
      "confidence": 95,
      "source": "misp_primary",
      "description": "Known C2 server for Emotet malware",
      "threatLevel": "high",
      "tags": ["malware", "c2", "emotet"],
      "firstSeen": "2025-01-10T08:30:00Z",
      "lastSeen": "2025-01-15T10:15:00Z",
      "isActive": true,
      "misp_event_id": "12345",
      "references": [
        {
          "type": "report",
          "url": "https://threatintel.com/report/emotet-c2",
          "title": "Emotet C2 Infrastructure Analysis"
        }
      ],
      "createdAt": "2025-01-10T08:30:00Z"
    },
    {
      "id": "ioc-uuid-2",
      "type": "Hash",
      "value": "d41d8cd98f00b204e9800998ecf8427e",
      "confidence": 87,
      "source": "manual_entry",
      "description": "Malicious executable hash",
      "threatLevel": "critical",
      "tags": ["malware", "executable", "trojan"],
      "firstSeen": "2025-01-14T14:20:00Z",
      "lastSeen": "2025-01-15T09:45:00Z",
      "isActive": true,
      "createdAt": "2025-01-14T14:20:00Z"
    }
  ],
  "pagination": {
    "total": 1247,
    "limit": 100,
    "offset": 0,
    "hasMore": true
  }
}
```

### Create IOC

```http
POST /api/iocs
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "type": "Domain",
  "value": "malicious-domain.com",
  "confidence": 90,
  "source": "threat_hunting",
  "description": "Domain hosting phishing campaign targeting financial institutions",
  "threatLevel": "high",
  "tags": ["phishing", "financial", "apt"],
  "references": [
    {
      "type": "analysis",
      "url": "https://internal-analysis.company.com/report/123",
      "title": "Phishing Campaign Analysis",
      "description": "Internal analysis of phishing infrastructure"
    }
  ],
  "expiresAt": "2025-02-15T00:00:00Z"
}
```

**Response (201 Created):**
```json
{
  "id": "new-ioc-uuid",
  "type": "Domain",
  "value": "malicious-domain.com",
  "confidence": 90,
  "source": "threat_hunting",
  "description": "Domain hosting phishing campaign targeting financial institutions",
  "threatLevel": "high",
  "tags": ["phishing", "financial", "apt"],
  "firstSeen": "2025-01-15T12:00:00Z",
  "lastSeen": "2025-01-15T12:00:00Z",
  "isActive": true,
  "expiresAt": "2025-02-15T00:00:00Z",
  "createdAt": "2025-01-15T12:00:00Z"
}
```

### Update IOC

```http
PATCH /api/iocs/{iocId}
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "confidence": 95,
  "threatLevel": "critical",
  "tags": ["phishing", "financial", "apt", "active"],
  "description": "Updated: Confirmed active phishing campaign with high success rate",
  "isActive": true
}
```

### Search IOCs

```http
GET /api/iocs/search
Authorization: Session
```

**Query Parameters:**
- `q`: Search query (IOC value or pattern)
- `type`: IOC type filter
- `fuzzy`: Enable fuzzy matching (true/false)
- `limit`: Number of results

**Response:**
```json
{
  "query": "192.168.1",
  "matches": [
    {
      "ioc": {
        "id": "ioc-uuid-1",
        "type": "IP",
        "value": "192.168.1.100",
        "threatLevel": "high",
        "confidence": 95
      },
      "matchType": "prefix",
      "score": 0.95
    }
  ],
  "totalMatches": 3
}
```

### Bulk IOC Operations

```http
POST /api/iocs/bulk
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "action": "create",
  "iocs": [
    {
      "type": "IP",
      "value": "10.0.0.1",
      "confidence": 85,
      "source": "bulk_import",
      "threatLevel": "medium",
      "tags": ["suspicious"]
    },
    {
      "type": "Domain",
      "value": "suspicious-site.net",
      "confidence": 78,
      "source": "bulk_import",
      "threatLevel": "medium",
      "tags": ["suspicious"]
    }
  ]
}
```

**Response:**
```json
{
  "processed": 2,
  "successful": 2,
  "failed": 0,
  "results": [
    {
      "index": 0,
      "status": "created",
      "id": "new-ioc-uuid-1"
    },
    {
      "index": 1,
      "status": "created",
      "id": "new-ioc-uuid-2"
    }
  ]
}
```

## Reference Sets

Reference sets organize and categorize IOCs for efficient threat hunting and correlation.

### Reference Set Data Model

```typescript
interface ReferenceSet {
  id: string;                    // Unique identifier
  name: string;                  // Set name
  description: string;           // Purpose description
  category: string;              // Categorization
  isPublic: boolean;             // Visibility scope
  iocTypes: IOCType[];           // Allowed IOC types
  autoPopulate: boolean;         // Auto-population from MISP
  populationRules: PopulationRule[]; // Auto-population criteria
  iocCount: number;              // Current IOC count
  lastUpdated: Date;             // Last modification
  createdBy: string;             // Creator user ID
  tenantId: string;              // Tenant isolation
  createdAt: Date;
}

interface PopulationRule {
  source: string;                // Source filter
  tags: string[];                // Tag filters
  threatLevel: ThreatLevel[];    // Threat level filters
  confidence: number;            // Minimum confidence
}
```

### Get Reference Sets

```http
GET /api/reference-sets
Authorization: Session
```

**Response:**
```json
[
  {
    "id": "refset-uuid-1",
    "name": "Malware C2 Servers",
    "description": "Known command and control servers for various malware families",
    "category": "threat_intelligence",
    "isPublic": false,
    "iocTypes": ["IP", "Domain"],
    "autoPopulate": true,
    "populationRules": [
      {
        "source": "misp_primary",
        "tags": ["c2", "malware"],
        "threatLevel": ["high", "critical"],
        "confidence": 80
      }
    ],
    "iocCount": 234,
    "lastUpdated": "2025-01-15T10:30:00Z",
    "createdAt": "2025-01-10T09:00:00Z"
  }
]
```

### Create Reference Set

```http
POST /api/reference-sets
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "name": "APT Infrastructure",
  "description": "Infrastructure associated with Advanced Persistent Threat groups",
  "category": "apt_tracking",
  "isPublic": true,
  "iocTypes": ["IP", "Domain", "URL"],
  "autoPopulate": true,
  "populationRules": [
    {
      "source": "misp_external",
      "tags": ["apt"],
      "threatLevel": ["high", "critical"],
      "confidence": 85
    }
  ]
}
```

### Get Reference Set IOCs

```http
GET /api/reference-sets/{setId}/iocs
Authorization: Session
```

**Query Parameters:**
- `type`: Filter by IOC type
- `limit`: Number of results
- `offset`: Pagination offset

**Response:**
```json
{
  "referenceSet": {
    "id": "refset-uuid-1",
    "name": "Malware C2 Servers",
    "iocCount": 234
  },
  "iocs": [
    {
      "id": "ioc-uuid-1",
      "type": "IP",
      "value": "192.168.1.100",
      "threatLevel": "high",
      "confidence": 95,
      "addedAt": "2025-01-15T10:30:00Z"
    }
  ],
  "pagination": {
    "total": 234,
    "limit": 50,
    "offset": 0
  }
}
```

## Offense Management

Offenses represent security incidents requiring investigation and response.

### Offense Data Model

```typescript
interface Offense {
  id: string;                    // Unique offense ID
  title: string;                 // Offense title
  description: string;           // Detailed description
  severity: Severity;            // Severity level
  status: OffenseStatus;         // Current status
  category: string;              // Offense category
  sourceIps: string[];           // Source IP addresses
  destinationIps: string[];      // Destination IP addresses
  affectedAssets: string[];      // Impacted assets
  threatScore: number;           // AI-calculated threat score
  confidence: number;            // Confidence in the analysis
  iocMatches: IOCMatch[];        // Matched IOCs
  mitreTactics: string[];        // MITRE ATT&CK tactics
  mitreIechniques: string[];     // MITRE ATT&CK techniques
  eventCount: number;            // Associated events
  firstEvent: Date;              // First related event
  lastEvent: Date;               // Last related event
  assignedTo?: string;           // Assigned analyst
  estimatedImpact: Impact;       // Business impact
  remediationSteps: string[];    // Recommended actions
  tenantId: string;              // Tenant isolation
  createdAt: Date;
  updatedAt: Date;
}

type Severity = 'low' | 'medium' | 'high' | 'critical';
type OffenseStatus = 'open' | 'investigating' | 'resolved' | 'closed' | 'false_positive';
type Impact = 'low' | 'medium' | 'high' | 'severe';

interface IOCMatch {
  iocId: string;
  iocType: IOCType;
  iocValue: string;
  matchType: 'exact' | 'partial' | 'pattern';
  context: string;
}
```

### Get Offenses

```http
GET /api/offenses
Authorization: Session
```

**Query Parameters:**
- `status`: Filter by status
- `severity`: Filter by severity
- `assignedTo`: Filter by assigned analyst
- `category`: Filter by category
- `limit`: Number of results
- `offset`: Pagination offset
- `sortBy`: Sort field
- `sortOrder`: Sort order

**Response:**
```json
{
  "offenses": [
    {
      "id": "offense-uuid-1",
      "title": "Suspicious Login Activity from Multiple Locations",
      "description": "Multiple failed login attempts followed by successful logins from geographically distant locations",
      "severity": "high",
      "status": "investigating",
      "category": "authentication",
      "sourceIps": ["192.168.1.100", "10.0.0.50"],
      "affectedAssets": ["web-server-01", "auth-server"],
      "threatScore": 8.5,
      "confidence": 87,
      "iocMatches": [
        {
          "iocId": "ioc-uuid-1",
          "iocType": "IP",
          "iocValue": "192.168.1.100",
          "matchType": "exact",
          "context": "Source IP in login attempts"
        }
      ],
      "mitreTactics": ["Initial Access", "Credential Access"],
      "mitreTechniques": ["T1110", "T1078"],
      "eventCount": 45,
      "firstEvent": "2025-01-15T08:30:00Z",
      "lastEvent": "2025-01-15T10:45:00Z",
      "assignedTo": "analyst-user-uuid",
      "estimatedImpact": "medium",
      "remediationSteps": [
        "Block suspicious IP addresses",
        "Force password reset for affected accounts",
        "Enable MFA for all users",
        "Review authentication logs"
      ],
      "createdAt": "2025-01-15T09:00:00Z"
    }
  ],
  "pagination": {
    "total": 89,
    "limit": 20,
    "offset": 0
  }
}
```

### Create Offense

```http
POST /api/offenses
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "title": "Malware Detection on Critical Server",
  "description": "Antivirus software detected multiple malware samples on production database server",
  "severity": "critical",
  "category": "malware",
  "sourceIps": ["10.0.1.150"],
  "affectedAssets": ["db-server-prod-01"],
  "mitreTactics": ["Execution", "Persistence"],
  "mitreTechniques": ["T1059", "T1053"]
}
```

**Response (201 Created):**
```json
{
  "id": "new-offense-uuid",
  "title": "Malware Detection on Critical Server",
  "severity": "critical",
  "status": "open",
  "threatScore": 9.2,
  "confidence": 95,
  "eventCount": 0,
  "createdAt": "2025-01-15T12:00:00Z"
}
```

### Update Offense

```http
PATCH /api/offenses/{offenseId}
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "status": "investigating",
  "assignedTo": "analyst-user-uuid",
  "severity": "high",
  "remediationSteps": [
    "Isolate affected server",
    "Run full antivirus scan",
    "Analyze malware samples",
    "Check for lateral movement"
  ]
}
```

### Get Offense Notes

```http
GET /api/offenses/{offenseId}/notes
Authorization: Session
```

**Response:**
```json
[
  {
    "id": "note-uuid-1",
    "title": "Initial Investigation",
    "content": "Analyzed logs and confirmed malware presence. No signs of data exfiltration detected yet.",
    "noteType": "investigation",
    "priority": "high",
    "isPrivate": false,
    "authorId": "analyst-user-uuid",
    "authorName": "John Analyst",
    "createdAt": "2025-01-15T10:30:00Z"
  }
]
```

### Add Offense Note

```http
POST /api/offenses/{offenseId}/notes
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "title": "Remediation Progress",
  "content": "Server has been isolated and malware samples extracted for analysis. Coordinating with IT team for system rebuild.",
  "noteType": "remediation",
  "priority": "medium",
  "isPrivate": false
}
```

### Generate AI Summary

```http
POST /api/offenses/{offenseId}/ai-summary
Authorization: Session
Content-Type: application/json
```

**Request Body (optional):**
```json
{
  "focusAreas": ["timeline", "impact", "remediation"],
  "includeIOCs": true,
  "includeMITRE": true
}
```

**Response:**
```json
{
  "summary": {
    "executiveSummary": "Critical malware incident affecting production database server with potential for data compromise",
    "threatAssessment": {
      "riskLevel": "high",
      "impactScore": 8.5,
      "urgency": "immediate",
      "businessImpact": "Database operations compromised, potential data breach"
    },
    "timeline": [
      {
        "timestamp": "2025-01-15T08:30:00Z",
        "event": "Initial malware detection by antivirus",
        "significance": "high"
      },
      {
        "timestamp": "2025-01-15T09:15:00Z",
        "event": "Multiple additional malware samples detected",
        "significance": "critical"
      }
    ],
    "iocAnalysis": [
      {
        "ioc": "hash:d41d8cd98f00b204e9800998ecf8427e",
        "type": "Hash",
        "threatLevel": "critical",
        "context": "Known trojan associated with data theft"
      }
    ],
    "mitreMapping": {
      "tactics": ["Initial Access", "Execution", "Persistence"],
      "techniques": ["T1566", "T1059", "T1053"],
      "description": "Attack follows typical enterprise compromise pattern"
    },
    "recommendations": [
      "Immediate server isolation and forensic imaging",
      "Network segmentation to prevent lateral movement",
      "Full malware analysis and IOC extraction",
      "Review backup integrity before system rebuild"
    ]
  },
  "generatedAt": "2025-01-15T12:00:00Z",
  "aiModel": "gpt-4",
  "confidence": 0.92
}
```

## Implementation Examples

### Frontend Threat Intelligence Dashboard

```typescript
import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';

export const ThreatIntelligenceDashboard: React.FC = () => {
  const queryClient = useQueryClient();
  const [selectedIOC, setSelectedIOC] = useState<IOC | null>(null);
  
  const { data: iocs } = useQuery({
    queryKey: ['iocs'],
    queryFn: async () => {
      const response = await fetch('/api/iocs?limit=100&sortBy=lastSeen&sortOrder=desc', {
        credentials: 'include'
      });
      return response.json();
    }
  });
  
  const { data: offenses } = useQuery({
    queryKey: ['offenses'],
    queryFn: async () => {
      const response = await fetch('/api/offenses?status=open&limit=20', {
        credentials: 'include'
      });
      return response.json();
    }
  });
  
  const createOffenseMutation = useMutation({
    mutationFn: async (offenseData: CreateOffenseRequest) => {
      const response = await fetch('/api/offenses', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(offenseData)
      });
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['offenses'] });
    }
  });
  
  const generateAISummaryMutation = useMutation({
    mutationFn: async (offenseId: string) => {
      const response = await fetch(`/api/offenses/${offenseId}/ai-summary`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          focusAreas: ['timeline', 'impact', 'remediation'],
          includeIOCs: true,
          includeMITRE: true
        })
      });
      return response.json();
    }
  });
  
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* Recent IOCs */}
      <div className="bg-white rounded-lg shadow p-6">
        <h3 className="text-lg font-semibold mb-4">Recent IOCs</h3>
        <div className="space-y-3">
          {iocs?.iocs?.map((ioc: IOC) => (
            <div
              key={ioc.id}
              className="flex items-center justify-between p-3 border rounded-lg cursor-pointer hover:bg-gray-50"
              onClick={() => setSelectedIOC(ioc)}
              data-testid={`ioc-item-${ioc.id}`}
            >
              <div>
                <div className="flex items-center gap-2">
                  <Badge variant="outline">{ioc.type}</Badge>
                  <span className="font-mono text-sm">{ioc.value}</span>
                </div>
                <div className="flex items-center gap-2 mt-1">
                  <Badge variant={ioc.threatLevel === 'critical' ? 'destructive' : 'secondary'}>
                    {ioc.threatLevel}
                  </Badge>
                  <span className="text-xs text-gray-500">
                    Confidence: {ioc.confidence}%
                  </span>
                </div>
              </div>
              <div className="text-xs text-gray-500">
                {new Date(ioc.lastSeen).toLocaleDateString()}
              </div>
            </div>
          ))}
        </div>
      </div>
      
      {/* Active Offenses */}
      <div className="bg-white rounded-lg shadow p-6">
        <h3 className="text-lg font-semibold mb-4">Active Offenses</h3>
        <div className="space-y-3">
          {offenses?.offenses?.map((offense: Offense) => (
            <div
              key={offense.id}
              className="p-3 border rounded-lg"
              data-testid={`offense-item-${offense.id}`}
            >
              <div className="flex items-start justify-between">
                <div className="flex-1">
                  <h4 className="font-medium">{offense.title}</h4>
                  <p className="text-sm text-gray-600 mt-1">{offense.description}</p>
                  <div className="flex items-center gap-2 mt-2">
                    <Badge variant={offense.severity === 'critical' ? 'destructive' : 'secondary'}>
                      {offense.severity}
                    </Badge>
                    <Badge variant="outline">{offense.status}</Badge>
                    <span className="text-xs text-gray-500">
                      Threat Score: {offense.threatScore}/10
                    </span>
                  </div>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => generateAISummaryMutation.mutate(offense.id)}
                  disabled={generateAISummaryMutation.isPending}
                  data-testid={`generate-summary-${offense.id}`}
                >
                  AI Summary
                </Button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
```

## Best Practices

### 1. MISP Integration
- **Multiple Sources**: Configure multiple MISP instances for diverse intelligence
- **Filtering**: Use event filters to reduce noise and focus on relevant threats
- **Sync Scheduling**: Schedule syncs during off-peak hours to minimize impact
- **Error Handling**: Implement robust error handling for network and API failures

### 2. IOC Management
- **Data Quality**: Maintain high-quality IOC data with proper confidence scores
- **Lifecycle Management**: Implement IOC expiration and aging policies
- **Source Tracking**: Always track IOC sources for attribution and reliability
- **Bulk Operations**: Use bulk APIs for large-scale IOC management

### 3. Offense Investigation
- **Structured Workflow**: Follow consistent investigation procedures
- **Documentation**: Maintain detailed notes throughout the investigation
- **AI Assistance**: Leverage AI summaries for initial analysis and recommendations
- **Collaboration**: Use shared notes and assignments for team coordination

### 4. Performance Optimization
- **Indexing**: Ensure proper database indexing for IOC searches
- **Caching**: Implement caching for frequently accessed threat intelligence
- **Pagination**: Use pagination for large datasets to maintain performance
- **Background Processing**: Process large MISP syncs in background jobs

---

This threat intelligence guide provides comprehensive coverage of ExSIEM's threat intelligence capabilities, enabling security teams to effectively manage and correlate threat data for enhanced security operations.