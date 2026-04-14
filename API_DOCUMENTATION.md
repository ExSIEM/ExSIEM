# ExSIEM API Documentation

## Overview

ExSIEM is an open source cybersecurity threat intelligence platform designed for Managed Security Service Providers (MSSPs). This comprehensive API documentation covers all endpoints available in the platform.

## Table of Contents

- [Getting Started](#getting-started)
- [Authentication](#authentication)
- [Rate Limiting & Security](#rate-limiting--security)
- [API Endpoints](#api-endpoints)
  - [Health & Monitoring](#health--monitoring)
  - [Authentication & User Management](#authentication--user-management)
  - [Tenant Management](#tenant-management)
  - [Agent Management](#agent-management)
  - [Log Ingestion](#log-ingestion)
  - [AI Model Management](#ai-model-management)
  - [Ori.co GPU Hosting](#orico-gpu-hosting)
  - [System Security & Lockdown](#system-security--lockdown)
  - [Threat Intelligence](#threat-intelligence)
  - [File Management](#file-management)
  - [Custom Dashboards](#custom-dashboards)
  - [Network Asset Management](#network-asset-management)
- [Error Handling](#error-handling)
- [Code Examples](#code-examples)

## Getting Started

### Base URL
```
https://your-exsiem-instance.com/api
```

### Content Type
All API requests should include:
```
Content-Type: application/json
```

### Authentication
Most endpoints require authentication via session-based auth or API keys for agents.

## Authentication

### Session-Based Authentication
ExSIEM uses session-based authentication for web interface and admin operations.

#### Login Process
1. User authentication is handled via `/api/login`
2. Successful authentication creates a session
3. Session cookie is used for subsequent requests

#### User Session Validation
```http
GET /api/auth/user
Authorization: Session cookie
```

**Response:**
```json
{
  "id": "user-uuid",
  "email": "admin@company.com",
  "firstName": "John",
  "lastName": "Doe",
  "role": "admin",
  "tenantId": "tenant-uuid",
  "mfaEnabled": true
}
```

### API Key Authentication (Agents)
Agent endpoints use Bearer token authentication:

```http
Authorization: Bearer exs_your_agent_api_key_here
```

## Rate Limiting & Security

ExSIEM implements comprehensive rate limiting:

- **Authentication**: 5 attempts per 15 minutes per IP/user
- **API Calls**: 100 requests per 15 minutes per IP/user
- **AI Search**: 10 requests per 5 minutes per IP/user
- **File Uploads**: 20 uploads per hour per IP/user

### Security Headers
All responses include security headers:
- `X-Frame-Options: SAMEORIGIN`
- `X-XSS-Protection: 1; mode=block`
- `X-Content-Type-Options: nosniff`

## API Endpoints

### Health & Monitoring

#### Health Check
```http
GET /api/health
GET /health
```
**Description:** Returns basic health status
**Authentication:** None required

**Response:**
```json
{
  "status": "healthy",
  "timestamp": "2025-01-15T10:30:00Z"
}
```

#### Readiness Check
```http
GET /api/readiness
GET /ready
```
**Description:** Returns readiness status for load balancers
**Authentication:** None required

#### Liveness Check
```http
GET /api/liveness
GET /alive
```
**Description:** Returns liveness status for orchestration
**Authentication:** None required

### Authentication & User Management

#### Get All Users
```http
GET /api/users
```
**Description:** Retrieve all users (admin only)
**Authentication:** Session (admin role required)
**Rate Limit:** API limiter

**Response:**
```json
[
  {
    "id": "user-uuid",
    "email": "user@company.com",
    "firstName": "Jane",
    "lastName": "Smith",
    "role": "analyst",
    "tenantId": "tenant-uuid",
    "createdAt": "2025-01-15T10:30:00Z"
  }
]
```

#### Create User
```http
POST /api/users
```
**Description:** Create a new user (admin only)
**Authentication:** Session (admin role required)

**Request Body:**
```json
{
  "email": "newuser@company.com",
  "firstName": "New",
  "lastName": "User",
  "roleId": "role-uuid"
}
```

**Response:**
```json
{
  "id": "new-user-uuid",
  "email": "newuser@company.com",
  "firstName": "New",
  "lastName": "User",
  "roleId": "role-uuid",
  "tenantId": "tenant-uuid",
  "createdAt": "2025-01-15T10:30:00Z"
}
```

#### Update User
```http
PATCH /api/users/{userId}
```
**Description:** Update an existing user (admin only)
**Authentication:** Session (admin role required)

**Request Body:**
```json
{
  "firstName": "Updated",
  "lastName": "Name"
}
```

#### Delete User
```http
DELETE /api/users/{userId}
```
**Description:** Delete a user (admin only, with lockdown mode support)
**Authentication:** Session (admin role required)

**Special Headers for Lockdown Mode:**
```http
X-Confirm-Lockdown-Deletion: true
```

**Response:** `204 No Content`

### Tenant Management

#### Get All Tenants
```http
GET /api/tenants
```
**Description:** Retrieve all tenants (with tenant isolation)
**Authentication:** Session

#### Create Tenant
```http
POST /api/tenants
```
**Description:** Create a new tenant
**Authentication:** Session

**Request Body:**
```json
{
  "name": "Company XYZ",
  "contactEmail": "admin@company.com",
  "alertThreshold": "high"
}
```

#### Update Tenant
```http
PATCH /api/tenants/{tenantId}
```
**Description:** Update tenant configuration
**Authentication:** Session

#### Get Tenant by ID
```http
GET /api/tenants/{tenantId}
```
**Description:** Retrieve specific tenant details
**Authentication:** Session

### Agent Management

#### Get All Agents
```http
GET /api/agents
```
**Description:** Retrieve all agents for the tenant
**Authentication:** Session

**Response:**
```json
[
  {
    "id": "agent-uuid",
    "name": "Production Server Agent",
    "description": "Main production server log collector",
    "agentType": "fluentbit",
    "status": "active",
    "lastSeen": "2025-01-15T10:25:00Z",
    "createdAt": "2025-01-15T09:00:00Z"
  }
]
```

#### Create Agent
```http
POST /api/agents
```
**Description:** Create a new agent with API key
**Authentication:** Session

**Request Body:**
```json
{
  "name": "New Agent",
  "description": "Description of the agent",
  "agentType": "fluentbit"
}
```

**Response:**
```json
{
  "id": "agent-uuid",
  "name": "New Agent",
  "apiKey": "exs_generated_api_key_here",
  "status": "active",
  "createdAt": "2025-01-15T10:30:00Z"
}
```

#### Get Agent by ID
```http
GET /api/agents/{agentId}
```
**Description:** Retrieve specific agent details
**Authentication:** Session

#### Revoke Agent
```http
POST /api/agents/{agentId}/revoke
```
**Description:** Revoke agent access and disable API key
**Authentication:** Session

### Log Ingestion

#### Modern Agent Log Endpoint
```http
POST /api/agents/logs
Authorization: Bearer {agent-api-key}
```
**Description:** Secure log ingestion endpoint for agents
**Authentication:** API Key (Bearer token)

**Request Body:**
```json
[
  {
    "timestamp": "2025-01-15T10:30:00Z",
    "level": "INFO",
    "message": "User login successful",
    "source": "auth-service",
    "metadata": {
      "userId": "user-123",
      "ip": "192.168.1.100"
    }
  }
]
```

**Response:**
```json
{
  "message": "Logs processed successfully",
  "agent": "Production Server Agent",
  "recordsReceived": 1
}
```

#### Legacy Fluent Bit Endpoint
```http
POST /api/fluentbit/logs/{agentId}
Content-Type: application/json
```
**Description:** Legacy endpoint for Fluent Bit agents (deprecated)
**Authentication:** Agent ID validation

#### Legacy BindPlane Endpoint
```http
POST /api/bindplane/logs/{agentId}
Content-Type: application/json
```
**Description:** Legacy endpoint for BindPlane agents (deprecated)
**Authentication:** Agent ID validation

### AI Model Management

#### Get All AI Models
```http
GET /api/ai-models
```
**Description:** Retrieve all configured AI models
**Authentication:** Session

**Response:**
```json
[
  {
    "id": "model-uuid",
    "name": "gpt-4",
    "displayName": "GPT-4 Turbo",
    "modelType": "openai",
    "isEnabled": true,
    "capabilities": ["threat_detection", "log_analysis"],
    "deploymentType": "cloud_api"
  }
]
```

#### Create AI Model
```http
POST /api/ai-models
```
**Description:** Configure a new AI model
**Authentication:** Session

**Request Body:**
```json
{
  "name": "custom-model",
  "displayName": "Custom Threat Detection Model",
  "modelType": "custom_api",
  "endpoint": "https://api.custom-ai.com/v1/chat",
  "maxTokens": 4096,
  "temperature": 0.7,
  "capabilities": ["threat_detection"]
}
```

#### Update AI Model
```http
PATCH /api/ai-models/{modelId}
```
**Description:** Update AI model configuration
**Authentication:** Session

#### Test AI Model
```http
POST /api/ai-models/{modelId}/test
```
**Description:** Test AI model connectivity and functionality
**Authentication:** Session

**Request Body:**
```json
{
  "testPrompt": "Analyze this log for security threats"
}
```

### Ori.co GPU Hosting

#### Configure Ori.co Access
```http
POST /api/ori/configure
```
**Description:** Configure Ori.co GPU hosting credentials
**Authentication:** Session

**Request Body:**
```json
{
  "apiKey": "ori_api_key_here",
  "projectId": "project-123"
}
```

#### Get Instance Types
```http
GET /api/ori/instance-types
```
**Description:** Retrieve available GPU instance types
**Authentication:** Session

**Response:**
```json
[
  {
    "type": "h100-1x",
    "name": "1x H100",
    "memory": "80GB",
    "hourlyRate": "$3.50"
  }
]
```

#### Deploy Model Instance
```http
POST /api/ori/deploy
```
**Description:** Deploy AI model to Ori.co GPU instance
**Authentication:** Session

**Request Body:**
```json
{
  "modelId": "model-uuid",
  "instanceType": "h100-1x",
  "region": "us-east-1"
}
```

#### Get Instance Status
```http
GET /api/ori/instances/{instanceId}
```
**Description:** Get status of deployed instance
**Authentication:** Session

#### Pause Instance
```http
POST /api/ori/instances/{instanceId}/pause
```
**Description:** Pause running instance to save costs
**Authentication:** Session

#### Resume Instance
```http
POST /api/ori/instances/{instanceId}/resume
```
**Description:** Resume paused instance
**Authentication:** Session

#### Delete Instance
```http
DELETE /api/ori/instances/{instanceId}
```
**Description:** Terminate and delete instance
**Authentication:** Session

#### Get Cost Summary
```http
GET /api/ori/cost-summary
```
**Description:** Retrieve cost summary for all instances
**Authentication:** Session

### System Security & Lockdown

#### Get Security Status
```http
GET /api/system-security
```
**Description:** Get current system security configuration (admin only)
**Authentication:** Session (admin role required)

**Response:**
```json
{
  "id": "security-uuid",
  "isLocked": false,
  "allowSelfDeletion": false,
  "maintenanceMode": false,
  "allowedOperations": ["health_check", "login"],
  "tenantId": "tenant-uuid"
}
```

#### Enable System Lockdown
```http
POST /api/system-security/lockdown
```
**Description:** Enable system lockdown mode (admin only)
**Authentication:** Session (admin role required)

**Request Body:**
```json
{
  "allowSelfDeletion": true,
  "maintenanceMessage": "System maintenance in progress"
}
```

**Response:**
```json
{
  "message": "System lockdown enabled successfully",
  "security": {
    "isLocked": true,
    "allowSelfDeletion": true,
    "lockdownEnabledAt": "2025-01-15T10:30:00Z"
  }
}
```

#### Disable System Lockdown
```http
POST /api/system-security/unlock
```
**Description:** Disable system lockdown mode (admin only)
**Authentication:** Session (admin role required)

**Request Body:**
```json
{
  "emergencyCode": "optional-emergency-code"
}
```

#### Update Security Settings
```http
PATCH /api/system-security/{securityId}
```
**Description:** Update system security settings (admin only)
**Authentication:** Session (admin role required)

**Allowed Fields:**
- `maintenanceMode`
- `maintenanceMessage`
- `allowedOperations`

### Threat Intelligence

#### MISP Configuration

##### Get MISP Configs
```http
GET /api/misp-configs
```
**Description:** Retrieve all MISP configurations
**Authentication:** Session

##### Create MISP Config
```http
POST /api/misp-configs
```
**Description:** Configure new MISP instance
**Authentication:** Session

**Request Body:**
```json
{
  "name": "Primary MISP",
  "url": "https://misp.company.com",
  "apiKey": "misp-api-key",
  "syncDirection": "pull",
  "syncInterval": 3600
}
```

##### Test MISP Connection
```http
POST /api/misp-configs/{configId}/test
```
**Description:** Test MISP instance connectivity
**Authentication:** Session

##### Sync MISP Data
```http
POST /api/misp-configs/{configId}/sync
```
**Description:** Trigger manual MISP data synchronization
**Authentication:** Session

#### IOC Management

##### Get IOCs
```http
GET /api/iocs
```
**Description:** Retrieve Indicators of Compromise
**Authentication:** Session

**Query Parameters:**
- `type`: Filter by IOC type (IP, Domain, URL, Hash, Email, Registry, File)
- `threatLevel`: Filter by threat level (low, medium, high, critical)
- `limit`: Limit number of results

##### Create IOC
```http
POST /api/iocs
```
**Description:** Create new IOC entry
**Authentication:** Session

**Request Body:**
```json
{
  "type": "IP",
  "value": "192.168.1.100",
  "confidence": 85,
  "source": "manual_entry",
  "description": "Suspicious IP from threat intelligence",
  "threatLevel": "high",
  "tags": ["malware", "c2"]
}
```

##### Search IOCs
```http
GET /api/iocs/search
```
**Description:** Search IOCs by value or pattern
**Authentication:** Session

**Query Parameters:**
- `q`: Search query
- `type`: IOC type filter

#### Reference Sets

##### Get Reference Sets
```http
GET /api/reference-sets
```
**Description:** Retrieve IOC reference sets/collections
**Authentication:** Session

##### Create Reference Set
```http
POST /api/reference-sets
```
**Description:** Create new reference set for organizing IOCs
**Authentication:** Session

**Request Body:**
```json
{
  "name": "Malware IPs",
  "description": "Known malware command and control IPs",
  "category": "threat_intelligence",
  "isPublic": false
}
```

#### Offense Management

##### Get Offenses
```http
GET /api/offenses
```
**Description:** Retrieve security offenses/incidents
**Authentication:** Session

**Query Parameters:**
- `status`: Filter by status (open, investigating, resolved, closed)
- `severity`: Filter by severity (low, medium, high, critical)
- `limit`: Limit number of results

##### Create Offense
```http
POST /api/offenses
```
**Description:** Create new security offense
**Authentication:** Session

**Request Body:**
```json
{
  "title": "Suspicious Login Activity",
  "description": "Multiple failed login attempts detected",
  "severity": "high",
  "status": "open",
  "category": "authentication",
  "sourceIps": ["192.168.1.100"],
  "affectedAssets": ["web-server-01"]
}
```

##### Get Offense Notes
```http
GET /api/offenses/{offenseId}/notes
```
**Description:** Retrieve notes for specific offense
**Authentication:** Session

##### Add Offense Note
```http
POST /api/offenses/{offenseId}/notes
```
**Description:** Add investigation note to offense
**Authentication:** Session

**Request Body:**
```json
{
  "title": "Investigation Update",
  "content": "Confirmed malicious activity, escalating to security team",
  "noteType": "investigation",
  "priority": "high",
  "isPrivate": false
}
```

##### Generate AI Summary
```http
POST /api/offenses/{offenseId}/ai-summary
```
**Description:** Generate AI-powered offense analysis and remediation recommendations
**Authentication:** Session

### File Management

#### Upload File
```http
POST /api/files/upload
Content-Type: multipart/form-data
```
**Description:** Upload security logs or data files
**Authentication:** Session
**Rate Limit:** Upload limiter (20 per hour)

**Form Data:**
- `file`: File to upload (CSV, TXT, JSON)
- `description`: Optional file description

**Response:**
```json
{
  "id": "file-uuid",
  "filename": "security_logs.csv",
  "fileType": "text/csv",
  "fileSize": 1024000,
  "status": "pending",
  "uploadedAt": "2025-01-15T10:30:00Z"
}
```

#### Get Uploaded Files
```http
GET /api/files
```
**Description:** Retrieve uploaded files for tenant
**Authentication:** Session

### AI Log Search

#### Search Logs with AI
```http
POST /api/logs/ai-search
```
**Description:** Search security logs using natural language
**Authentication:** Session
**Rate Limit:** AI search limiter (10 per 5 minutes)

**Request Body:**
```json
{
  "query": "Show me all failed login attempts from suspicious IPs in the last 24 hours",
  "timeRange": "24h",
  "maxResults": 100
}
```

**Response:**
```json
{
  "results": [
    {
      "timestamp": "2025-01-15T10:30:00Z",
      "message": "Failed login attempt",
      "sourceIp": "192.168.1.100",
      "threatScore": 8.5
    }
  ],
  "threatInsights": [
    "Multiple failed attempts detected from same IP",
    "IP appears in threat intelligence feeds"
  ],
  "recommendations": [
    "Block IP address",
    "Review authentication logs"
  ],
  "totalResults": 15,
  "queryTime": "0.34s"
}
```

### Custom Dashboards

#### Get Dashboards
```http
GET /api/custom-dashboards
```
**Description:** Retrieve custom dashboards
**Authentication:** Session

#### Create Dashboard
```http
POST /api/custom-dashboards
```
**Description:** Create new custom dashboard
**Authentication:** Session

**Request Body:**
```json
{
  "name": "Security Operations Dashboard",
  "description": "Main SOC monitoring dashboard",
  "layout": {
    "rows": 3,
    "columns": 4
  },
  "isPublic": false
}
```

#### AI Generate Dashboard
```http
POST /api/custom-dashboards/ai-generate
```
**Description:** Generate dashboard using AI based on natural language prompt
**Authentication:** Session

**Request Body:**
```json
{
  "prompt": "Create a dashboard showing threat trends, top threats, and system performance metrics"
}
```

#### AI Preview Dashboard
```http
POST /api/custom-dashboards/ai-preview
```
**Description:** Preview AI-generated dashboard before creation
**Authentication:** Session

#### Dashboard Widgets

##### Add Widget to Dashboard
```http
POST /api/custom-dashboards/{dashboardId}/widgets
```
**Description:** Add widget to existing dashboard
**Authentication:** Session

**Request Body:**
```json
{
  "type": "chart",
  "title": "Threat Trends",
  "dataSource": "ai_insights",
  "config": {
    "chartType": "line",
    "timeRange": "7d"
  },
  "position": {
    "x": 0,
    "y": 0,
    "width": 6,
    "height": 4
  }
}
```

### Network Asset Management

#### Get Network Assets
```http
GET /api/network-assets
```
**Description:** Retrieve network assets inventory
**Authentication:** Session

#### Create Network Asset
```http
POST /api/network-assets
```
**Description:** Add new network asset
**Authentication:** Session

**Request Body:**
```json
{
  "name": "Web Server 01",
  "ipAddress": "192.168.1.10",
  "assetType": "server",
  "operatingSystem": "Ubuntu 22.04",
  "criticality": "high",
  "location": "Data Center A"
}
```

#### Get Network Segments
```http
GET /api/network-segments
```
**Description:** Retrieve network segments
**Authentication:** Session

### System Metrics

#### Get Latest Metrics
```http
GET /api/metrics
```
**Description:** Retrieve latest system performance metrics
**Authentication:** Session

**Response:**
```json
{
  "threatsDetected": 142,
  "logsProcessed": 50000,
  "securityInsights": 28,
  "criticalAlerts": 5,
  "averageThreatScore": 6.8,
  "recordedAt": "2025-01-15T10:30:00Z"
}
```

## Error Handling

### Standard Error Response Format
```json
{
  "message": "Error description",
  "error": "Detailed error information (development only)",
  "code": "ERROR_CODE"
}
```

### Common HTTP Status Codes

- `200` - Success
- `201` - Created
- `204` - No Content (successful deletion)
- `400` - Bad Request (validation error)
- `401` - Unauthorized (authentication required)
- `403` - Forbidden (insufficient permissions)
- `404` - Not Found
- `429` - Too Many Requests (rate limited)
- `500` - Internal Server Error

### Authentication Errors
```json
{
  "message": "Unauthorized",
  "code": "AUTH_REQUIRED"
}
```

### Validation Errors
```json
{
  "message": "Validation failed",
  "errors": [
    {
      "field": "email",
      "message": "Invalid email format"
    }
  ]
}
```

### Rate Limiting Errors
```json
{
  "error": "Too many authentication attempts, please try again later"
}
```

## Code Examples

### JavaScript/TypeScript Client

#### Basic API Client Setup
```typescript
class ExSIEMClient {
  private baseURL: string;
  private sessionCookie?: string;

  constructor(baseURL: string) {
    this.baseURL = baseURL;
  }

  async login(credentials: LoginCredentials) {
    const response = await fetch(`${this.baseURL}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(credentials),
      credentials: 'include'
    });
    return response.json();
  }

  async getUsers() {
    const response = await fetch(`${this.baseURL}/api/users`, {
      credentials: 'include'
    });
    return response.json();
  }

  async createAgent(agentData: CreateAgentRequest) {
    const response = await fetch(`${this.baseURL}/api/agents`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(agentData),
      credentials: 'include'
    });
    return response.json();
  }
}
```

#### Agent Log Submission
```typescript
class AgentClient {
  private apiKey: string;
  private baseURL: string;

  constructor(baseURL: string, apiKey: string) {
    this.baseURL = baseURL;
    this.apiKey = apiKey;
  }

  async submitLogs(logs: LogEntry[]) {
    const response = await fetch(`${this.baseURL}/api/agents/logs`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${this.apiKey}`
      },
      body: JSON.stringify(logs)
    });
    return response.json();
  }
}
```

### Python Client

#### Basic Python Client
```python
import requests
from typing import List, Dict, Any

class ExSIEMClient:
    def __init__(self, base_url: str):
        self.base_url = base_url
        self.session = requests.Session()
    
    def login(self, email: str, password: str) -> Dict[str, Any]:
        response = self.session.post(
            f"{self.base_url}/api/login",
            json={"email": email, "password": password}
        )
        response.raise_for_status()
        return response.json()
    
    def get_users(self) -> List[Dict[str, Any]]:
        response = self.session.get(f"{self.base_url}/api/users")
        response.raise_for_status()
        return response.json()
    
    def create_agent(self, agent_data: Dict[str, Any]) -> Dict[str, Any]:
        response = self.session.post(
            f"{self.base_url}/api/agents",
            json=agent_data
        )
        response.raise_for_status()
        return response.json()

class AgentClient:
    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url
        self.api_key = api_key
    
    def submit_logs(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        response = requests.post(
            f"{self.base_url}/api/agents/logs",
            json=logs,
            headers=headers
        )
        response.raise_for_status()
        return response.json()
```

### cURL Examples

#### Authentication and User Management
```bash
# Get current user info
curl -X GET https://your-exsiem-instance.com/api/auth/user \
  -H "Content-Type: application/json" \
  --cookie-jar cookies.txt

# Create new user (admin only)
curl -X POST https://your-exsiem-instance.com/api/users \
  -H "Content-Type: application/json" \
  --cookie cookies.txt \
  -d '{
    "email": "newuser@company.com",
    "firstName": "New",
    "lastName": "User",
    "roleId": "role-uuid"
  }'
```

#### Agent Operations
```bash
# Create agent
curl -X POST https://your-exsiem-instance.com/api/agents \
  -H "Content-Type: application/json" \
  --cookie cookies.txt \
  -d '{
    "name": "Production Server Agent",
    "description": "Main production server log collector",
    "agentType": "fluentbit"
  }'

# Submit logs as agent
curl -X POST https://your-exsiem-instance.com/api/agents/logs \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer exs_your_agent_api_key_here" \
  -d '[
    {
      "timestamp": "2025-01-15T10:30:00Z",
      "level": "ERROR",
      "message": "Authentication failed",
      "source": "auth-service"
    }
  ]'
```

#### AI Operations
```bash
# Test AI model
curl -X POST https://your-exsiem-instance.com/api/ai-models/model-uuid/test \
  -H "Content-Type: application/json" \
  --cookie cookies.txt \
  -d '{
    "testPrompt": "Analyze this log for security threats: User login failed from IP 192.168.1.100"
  }'

# AI log search
curl -X POST https://your-exsiem-instance.com/api/logs/ai-search \
  -H "Content-Type: application/json" \
  --cookie cookies.txt \
  -d '{
    "query": "Show me all suspicious login attempts",
    "timeRange": "24h"
  }'
```

#### System Security
```bash
# Enable system lockdown
curl -X POST https://your-exsiem-instance.com/api/system-security/lockdown \
  -H "Content-Type: application/json" \
  --cookie cookies.txt \
  -d '{
    "allowSelfDeletion": true,
    "maintenanceMessage": "System maintenance in progress"
  }'

# Check security status
curl -X GET https://your-exsiem-instance.com/api/system-security \
  -H "Content-Type: application/json" \
  --cookie cookies.txt
```

## Contributing

When contributing to the ExSIEM API:

1. Follow the existing authentication patterns
2. Implement proper rate limiting for new endpoints
3. Add comprehensive audit logging for security-sensitive operations
4. Ensure proper tenant isolation for multi-tenant endpoints
5. Include input validation using Zod schemas
6. Add appropriate error handling and status codes
7. Update this documentation for any new endpoints

## Support

For API support:
- Check the error response for detailed information
- Review audit logs for security operations
- Consult system metrics for performance issues
- Refer to the open source repository for implementation details

---

**Note:** This documentation covers ExSIEM v1.0. For the latest updates and changes, refer to the project repository and changelog.