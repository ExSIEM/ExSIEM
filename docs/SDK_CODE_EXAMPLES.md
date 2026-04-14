# ExSIEM SDK & Code Examples Guide

## Overview

This guide provides comprehensive code examples and SDK usage patterns for integrating with ExSIEM APIs across multiple programming languages. Examples include authentication, log ingestion, threat intelligence operations, and dashboard management.

## Table of Contents

- [Getting Started](#getting-started)
- [Python SDK Examples](#python-sdk-examples)
- [JavaScript/Node.js Examples](#javascriptnodejs-examples)
- [Go Examples](#go-examples)
- [Java Examples](#java-examples)
- [PowerShell Examples](#powershell-examples)
- [Bash/cURL Examples](#bashcurl-examples)
- [Agent Integration Patterns](#agent-integration-patterns)
- [Error Handling Patterns](#error-handling-patterns)
- [Best Practices](#best-practices)

## Getting Started

### Base Configuration

All examples assume you have the following configuration:

```bash
# Environment Variables
EXSIEM_BASE_URL="https://your-exsiem-instance.com"
EXSIEM_API_KEY="exs_your_api_key_here"  # For agent operations
EXSIEM_SESSION_TOKEN="your_session_token"  # For admin operations
```

### API Endpoints Overview

- **Base URL**: `https://your-exsiem-instance.com/api`
- **Authentication**: Session cookies for web UI, Bearer tokens for agents
- **Content Type**: `application/json` for most endpoints
- **Rate Limits**: Vary by endpoint (see individual API documentation)

## Python SDK Examples

### Installation and Setup

```bash
pip install requests python-dotenv
```

```python
# exsiem_client.py
import os
import requests
import json
from typing import List, Dict, Any, Optional
from datetime import datetime
import time

class ExSIEMClient:
    def __init__(self, base_url: str, api_key: Optional[str] = None, session_token: Optional[str] = None):
        self.base_url = base_url.rstrip('/')
        self.session = requests.Session()
        
        # Configure authentication
        if api_key:
            self.session.headers.update({
                'Authorization': f'Bearer {api_key}',
                'User-Agent': 'ExSIEM-Python-SDK/1.0'
            })
        
        if session_token:
            self.session.cookies.set('sessionId', session_token)
        
        self.session.headers.update({
            'Content-Type': 'application/json'
        })
    
    def _request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        """Make HTTP request with error handling"""
        url = f"{self.base_url}/api{endpoint}"
        
        try:
            response = self.session.request(method, url, **kwargs)
            response.raise_for_status()
            
            if response.content:
                return response.json()
            return {}
            
        except requests.exceptions.HTTPError as e:
            if response.content:
                try:
                    error_data = response.json()
                    raise ExSIEMAPIError(error_data.get('message', str(e)), response.status_code, error_data)
                except json.JSONDecodeError:
                    pass
            raise ExSIEMAPIError(f"HTTP {response.status_code}: {str(e)}", response.status_code)
        
        except requests.exceptions.RequestException as e:
            raise ExSIEMAPIError(f"Request failed: {str(e)}")

class ExSIEMAPIError(Exception):
    def __init__(self, message: str, status_code: Optional[int] = None, response_data: Optional[Dict] = None):
        super().__init__(message)
        self.status_code = status_code
        self.response_data = response_data or {}
```

### Log Ingestion Examples

```python
# log_agent.py
from exsiem_client import ExSIEMClient, ExSIEMAPIError
import logging
from datetime import datetime, timezone
from typing import List, Dict, Any

class ExSIEMLogAgent:
    def __init__(self, base_url: str, api_key: str):
        self.client = ExSIEMClient(base_url, api_key=api_key)
        self.logger = logging.getLogger(__name__)
    
    def submit_logs(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Submit logs to ExSIEM platform"""
        try:
            response = self.client._request('POST', '/agents/logs', json=logs)
            self.logger.info(f"Successfully submitted {response['recordsReceived']} logs")
            return response
        except ExSIEMAPIError as e:
            self.logger.error(f"Failed to submit logs: {e}")
            if e.status_code == 429:  # Rate limit
                self.logger.warning("Rate limit exceeded, implementing backoff")
                time.sleep(60)  # Wait 1 minute
            raise
    
    def format_structured_log(self, level: str, message: str, source: str, **metadata) -> Dict[str, Any]:
        """Format structured log entry"""
        return {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'level': level.upper(),
            'message': message,
            'source': source,
            'host': os.uname().nodename,
            'metadata': metadata,
            'tags': self._generate_tags(level, message, metadata)
        }
    
    def format_syslog_entry(self, raw_log: str, source: str = 'syslog') -> Dict[str, Any]:
        """Format raw syslog entry"""
        return {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'raw': raw_log,
            'source': source,
            'host': os.uname().nodename,
            'level': self._extract_log_level(raw_log),
            'message': self._extract_message(raw_log)
        }
    
    def _generate_tags(self, level: str, message: str, metadata: Dict) -> List[str]:
        """Auto-generate tags based on log content"""
        tags = [level.lower()]
        
        # Security-related tags
        security_keywords = ['failed', 'error', 'authentication', 'login', 'access', 'security']
        if any(keyword in message.lower() for keyword in security_keywords):
            tags.append('security')
        
        # Add metadata-based tags
        if 'user_id' in metadata:
            tags.append('user_activity')
        if 'source_ip' in metadata:
            tags.append('network')
        
        return tags
    
    def _extract_log_level(self, raw_log: str) -> str:
        """Extract log level from raw syslog"""
        level_mapping = {
            'emerg': 'FATAL', 'emergency': 'FATAL',
            'alert': 'FATAL', 'crit': 'ERROR', 'critical': 'ERROR',
            'err': 'ERROR', 'error': 'ERROR',
            'warn': 'WARN', 'warning': 'WARN',
            'notice': 'INFO', 'info': 'INFO',
            'debug': 'DEBUG'
        }
        
        raw_lower = raw_log.lower()
        for key, level in level_mapping.items():
            if key in raw_lower:
                return level
        return 'INFO'
    
    def _extract_message(self, raw_log: str) -> str:
        """Extract message from raw syslog"""
        # Simple message extraction - can be enhanced with regex
        parts = raw_log.split(': ', 1)
        return parts[1] if len(parts) > 1 else raw_log

# Usage Example
if __name__ == "__main__":
    agent = ExSIEMLogAgent(
        base_url="https://your-exsiem.com",
        api_key="exs_your_api_key_here"
    )
    
    # Submit structured logs
    logs = [
        agent.format_structured_log(
            level='ERROR',
            message='Authentication failed for user admin',
            source='auth-service',
            user_id='admin',
            source_ip='192.168.1.100',
            attempt_count=5
        ),
        agent.format_structured_log(
            level='INFO',
            message='User login successful',
            source='auth-service',
            user_id='analyst1',
            source_ip='10.0.0.50',
            session_id='sess-123456'
        )
    ]
    
    try:
        result = agent.submit_logs(logs)
        print(f"Submitted {result['recordsProcessed']} logs successfully")
    except ExSIEMAPIError as e:
        print(f"Error: {e}")
```

### User Management Examples

```python
# user_manager.py
from exsiem_client import ExSIEMClient, ExSIEMAPIError
from typing import List, Dict, Any, Optional

class ExSIEMUserManager:
    def __init__(self, base_url: str, session_token: str):
        self.client = ExSIEMClient(base_url, session_token=session_token)
    
    def get_users(self, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        """Get all users in the tenant"""
        params = {'limit': limit, 'offset': offset}
        return self.client._request('GET', '/users', params=params)
    
    def create_user(self, email: str, first_name: str, last_name: str, role_id: str) -> Dict[str, Any]:
        """Create a new user"""
        user_data = {
            'email': email,
            'firstName': first_name,
            'lastName': last_name,
            'roleId': role_id
        }
        return self.client._request('POST', '/users', json=user_data)
    
    def update_user(self, user_id: str, **updates) -> Dict[str, Any]:
        """Update an existing user"""
        return self.client._request('PATCH', f'/users/{user_id}', json=updates)
    
    def delete_user(self, user_id: str, confirm_lockdown: bool = False) -> None:
        """Delete a user (with lockdown support)"""
        headers = {}
        if confirm_lockdown:
            headers['X-Confirm-Lockdown-Deletion'] = 'true'
        
        return self.client._request('DELETE', f'/users/{user_id}', headers=headers)
    
    def search_users(self, email_pattern: str) -> List[Dict[str, Any]]:
        """Search users by email pattern"""
        all_users = self.get_users(limit=1000)['users']
        return [user for user in all_users if email_pattern.lower() in user['email'].lower()]

# Usage Example
user_manager = ExSIEMUserManager(
    base_url="https://your-exsiem.com",
    session_token="your_session_token"
)

# Create a new analyst
new_user = user_manager.create_user(
    email="analyst@company.com",
    first_name="Jane",
    last_name="Analyst",
    role_id="analyst-role-uuid"
)
print(f"Created user: {new_user['id']}")

# Update user
user_manager.update_user(
    new_user['id'],
    firstName="Jane",
    lastName="Smith-Analyst"
)

# Search users
security_users = user_manager.search_users("security")
print(f"Found {len(security_users)} security users")
```

### AI Search Examples

```python
# ai_search.py
from exsiem_client import ExSIEMClient
from typing import Dict, Any, List

class ExSIEMAISearch:
    def __init__(self, base_url: str, session_token: str):
        self.client = ExSIEMClient(base_url, session_token=session_token)
    
    def search_logs(self, query: str, time_range: str = '24h', max_results: int = 100) -> Dict[str, Any]:
        """Search logs using natural language AI queries"""
        search_request = {
            'query': query,
            'timeRange': time_range,
            'maxResults': max_results,
            'includeContext': True
        }
        return self.client._request('POST', '/logs/ai-search', json=search_request)
    
    def search_failed_logins(self, time_range: str = '24h') -> Dict[str, Any]:
        """Specialized search for failed login attempts"""
        return self.search_logs(
            "Show me all failed login attempts from suspicious IP addresses",
            time_range=time_range
        )
    
    def search_malware_activity(self, time_range: str = '7d') -> Dict[str, Any]:
        """Search for potential malware activity"""
        return self.search_logs(
            "Find logs indicating malware activity, suspicious file downloads, or executable behavior",
            time_range=time_range
        )
    
    def search_privilege_escalation(self, time_range: str = '24h') -> Dict[str, Any]:
        """Search for privilege escalation attempts"""
        return self.search_logs(
            "Detect privilege escalation attempts, sudo usage, and admin account access",
            time_range=time_range
        )

# Usage Example
ai_search = ExSIEMAISearch(
    base_url="https://your-exsiem.com",
    session_token="your_session_token"
)

# Search for security incidents
results = ai_search.search_failed_logins('7d')
print(f"AI Analysis: {results['aiAnalysis']['summary']}")
print(f"Found {len(results['results'])} relevant logs")

for log in results['results'][:5]:  # Show top 5
    print(f"- {log['timestamp']}: {log['message']} (Threat: {log['threatScore']}/10)")
```

## JavaScript/Node.js Examples

### Installation and Setup

```bash
npm install axios dotenv
```

```javascript
// exsiem-client.js
const axios = require('axios');

class ExSIEMClient {
    constructor(baseURL, options = {}) {
        this.baseURL = baseURL.replace(/\/$/, '');
        
        this.axios = axios.create({
            baseURL: `${this.baseURL}/api`,
            timeout: 30000,
            headers: {
                'Content-Type': 'application/json',
                'User-Agent': 'ExSIEM-Node-SDK/1.0'
            }
        });
        
        // Configure authentication
        if (options.apiKey) {
            this.axios.defaults.headers.common['Authorization'] = `Bearer ${options.apiKey}`;
        }
        
        if (options.sessionToken) {
            this.axios.defaults.headers.common['Cookie'] = `sessionId=${options.sessionToken}`;
        }
        
        // Response interceptor for error handling
        this.axios.interceptors.response.use(
            response => response.data,
            error => {
                if (error.response) {
                    const errorMessage = error.response.data?.message || error.message;
                    const statusCode = error.response.status;
                    throw new ExSIEMAPIError(errorMessage, statusCode, error.response.data);
                }
                throw new ExSIEMAPIError(`Network error: ${error.message}`);
            }
        );
    }
}

class ExSIEMAPIError extends Error {
    constructor(message, statusCode = null, responseData = {}) {
        super(message);
        this.name = 'ExSIEMAPIError';
        this.statusCode = statusCode;
        this.responseData = responseData;
    }
}

module.exports = { ExSIEMClient, ExSIEMAPIError };
```

### Log Agent Implementation

```javascript
// log-agent.js
const { ExSIEMClient, ExSIEMAPIError } = require('./exsiem-client');
const os = require('os');

class ExSIEMLogAgent {
    constructor(baseURL, apiKey) {
        this.client = new ExSIEMClient(baseURL, { apiKey });
        this.hostname = os.hostname();
    }
    
    async submitLogs(logs) {
        try {
            const response = await this.client.axios.post('/agents/logs', logs);
            console.log(`Successfully submitted ${response.recordsReceived} logs`);
            return response;
        } catch (error) {
            console.error('Failed to submit logs:', error.message);
            
            if (error.statusCode === 429) {
                console.warn('Rate limit exceeded, waiting before retry...');
                await this.sleep(60000); // Wait 1 minute
            }
            throw error;
        }
    }
    
    formatStructuredLog(level, message, source, metadata = {}) {
        return {
            timestamp: new Date().toISOString(),
            level: level.toUpperCase(),
            message,
            source,
            host: this.hostname,
            metadata,
            tags: this.generateTags(level, message, metadata)
        };
    }
    
    formatApplicationLog(level, message, metadata = {}) {
        return this.formatStructuredLog(level, message, 'application', {
            ...metadata,
            pid: process.pid,
            nodeVersion: process.version
        });
    }
    
    generateTags(level, message, metadata) {
        const tags = [level.toLowerCase()];
        
        // Security-related tags
        if (/failed|error|authentication|login|access|security/i.test(message)) {
            tags.push('security');
        }
        
        // HTTP-related tags
        if (metadata.statusCode) {
            tags.push('http');
            if (metadata.statusCode >= 400) {
                tags.push('error');
            }
        }
        
        // User activity tags
        if (metadata.userId || metadata.username) {
            tags.push('user_activity');
        }
        
        return tags;
    }
    
    async sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }
}

// Express.js middleware example
function createExSIEMLogger(baseURL, apiKey) {
    const agent = new ExSIEMLogAgent(baseURL, apiKey);
    
    return (req, res, next) => {
        const startTime = Date.now();
        
        // Log request
        const requestLog = agent.formatStructuredLog(
            'INFO',
            `${req.method} ${req.path}`,
            'express',
            {
                method: req.method,
                path: req.path,
                userAgent: req.headers['user-agent'],
                sourceIp: req.ip,
                userId: req.user?.id
            }
        );
        
        // Override res.end to log response
        const originalEnd = res.end;
        res.end = function(...args) {
            const duration = Date.now() - startTime;
            
            const responseLog = agent.formatStructuredLog(
                res.statusCode >= 400 ? 'ERROR' : 'INFO',
                `${req.method} ${req.path} - ${res.statusCode}`,
                'express',
                {
                    method: req.method,
                    path: req.path,
                    statusCode: res.statusCode,
                    duration,
                    sourceIp: req.ip,
                    userId: req.user?.id
                }
            );
            
            // Submit logs asynchronously
            agent.submitLogs([requestLog, responseLog]).catch(console.error);
            
            originalEnd.apply(this, args);
        };
        
        next();
    };
}

module.exports = { ExSIEMLogAgent, createExSIEMLogger };

// Usage Example
const agent = new ExSIEMLogAgent('https://your-exsiem.com', 'exs_your_api_key');

// Submit application logs
const logs = [
    agent.formatApplicationLog('ERROR', 'Database connection failed', {
        database: 'userdb',
        error: 'Connection timeout',
        retryAttempt: 3
    }),
    agent.formatApplicationLog('INFO', 'User session created', {
        userId: 'user-123',
        sessionId: 'sess-456'
    })
];

agent.submitLogs(logs)
    .then(result => console.log('Logs submitted:', result))
    .catch(error => console.error('Failed to submit logs:', error));
```

### Dashboard Management

```javascript
// dashboard-manager.js
const { ExSIEMClient } = require('./exsiem-client');

class ExSIEMDashboardManager {
    constructor(baseURL, sessionToken) {
        this.client = new ExSIEMClient(baseURL, { sessionToken });
    }
    
    async getDashboards(category = null, isPublic = null) {
        const params = {};
        if (category) params.category = category;
        if (isPublic !== null) params.isPublic = isPublic;
        
        return await this.client.axios.get('/custom-dashboards', { params });
    }
    
    async createDashboard(dashboardConfig) {
        return await this.client.axios.post('/custom-dashboards', dashboardConfig);
    }
    
    async generateAIDashboard(prompt, options = {}) {
        const request = {
            prompt,
            dashboardType: options.type || 'security_operations',
            complexity: options.complexity || 'intermediate',
            theme: options.theme || 'cybersecurity',
            targetAudience: options.audience || 'soc_analysts',
            dataTimeRange: options.timeRange || '7d'
        };
        
        return await this.client.axios.post('/custom-dashboards/ai-generate', request);
    }
    
    async addWidget(dashboardId, widgetConfig) {
        return await this.client.axios.post(`/custom-dashboards/${dashboardId}/widgets`, widgetConfig);
    }
    
    async shareDashboard(dashboardId, shareConfig) {
        return await this.client.axios.post(`/custom-dashboards/${dashboardId}/share`, shareConfig);
    }
}

// Usage Example
const dashboardManager = new ExSIEMDashboardManager(
    'https://your-exsiem.com',
    'your_session_token'
);

// Create an AI-generated dashboard
dashboardManager.generateAIDashboard(
    'Create a comprehensive security monitoring dashboard for SOC operations with threat trends and real-time alerts',
    {
        type: 'security_operations',
        complexity: 'advanced',
        theme: 'cybersecurity'
    }
).then(result => {
    console.log('AI Dashboard Generated:', result.dashboard.name);
    console.log('AI Insights:', result.aiInsights.designReasoning);
}).catch(console.error);
```

## Go Examples

### HTTP Client Implementation

```go
// exsiem/client.go
package exsiem

import (
    "bytes"
    "encoding/json"
    "fmt"
    "io"
    "net/http"
    "net/url"
    "time"
)

type Client struct {
    BaseURL    string
    HTTPClient *http.Client
    APIKey     string
    SessionToken string
}

type ClientOption func(*Client)

func WithAPIKey(apiKey string) ClientOption {
    return func(c *Client) {
        c.APIKey = apiKey
    }
}

func WithSessionToken(token string) ClientOption {
    return func(c *Client) {
        c.SessionToken = token
    }
}

func WithTimeout(timeout time.Duration) ClientOption {
    return func(c *Client) {
        c.HTTPClient.Timeout = timeout
    }
}

func NewClient(baseURL string, opts ...ClientOption) *Client {
    client := &Client{
        BaseURL: baseURL,
        HTTPClient: &http.Client{
            Timeout: 30 * time.Second,
        },
    }
    
    for _, opt := range opts {
        opt(client)
    }
    
    return client
}

func (c *Client) makeRequest(method, endpoint string, body interface{}) (*http.Response, error) {
    url, err := url.JoinPath(c.BaseURL, "api", endpoint)
    if err != nil {
        return nil, fmt.Errorf("invalid URL: %w", err)
    }
    
    var reqBody io.Reader
    if body != nil {
        jsonData, err := json.Marshal(body)
        if err != nil {
            return nil, fmt.Errorf("failed to marshal request body: %w", err)
        }
        reqBody = bytes.NewBuffer(jsonData)
    }
    
    req, err := http.NewRequest(method, url, reqBody)
    if err != nil {
        return nil, fmt.Errorf("failed to create request: %w", err)
    }
    
    // Set headers
    req.Header.Set("Content-Type", "application/json")
    req.Header.Set("User-Agent", "ExSIEM-Go-SDK/1.0")
    
    if c.APIKey != "" {
        req.Header.Set("Authorization", "Bearer "+c.APIKey)
    }
    
    if c.SessionToken != "" {
        req.AddCookie(&http.Cookie{
            Name:  "sessionId",
            Value: c.SessionToken,
        })
    }
    
    return c.HTTPClient.Do(req)
}

type APIError struct {
    Message    string `json:"message"`
    StatusCode int    `json:"statusCode"`
    Details    map[string]interface{} `json:"details"`
}

func (e APIError) Error() string {
    return fmt.Sprintf("API Error %d: %s", e.StatusCode, e.Message)
}
```

### Log Agent Implementation

```go
// exsiem/logs.go
package exsiem

import (
    "encoding/json"
    "fmt"
    "log"
    "os"
    "runtime"
    "time"
)

type LogAgent struct {
    client   *Client
    hostname string
}

type LogEntry struct {
    Timestamp string                 `json:"timestamp"`
    Level     string                 `json:"level"`
    Message   string                 `json:"message"`
    Source    string                 `json:"source"`
    Host      string                 `json:"host"`
    Metadata  map[string]interface{} `json:"metadata,omitempty"`
    Tags      []string               `json:"tags,omitempty"`
}

type LogSubmissionResponse struct {
    Message          string `json:"message"`
    Agent            string `json:"agent"`
    RecordsReceived  int    `json:"recordsReceived"`
    RecordsProcessed int    `json:"recordsProcessed"`
    ProcessingTime   string `json:"processingTime"`
    AIAnalysisQueued bool   `json:"aiAnalysisQueued"`
    BatchID          string `json:"batchId"`
}

func NewLogAgent(baseURL, apiKey string) *LogAgent {
    hostname, _ := os.Hostname()
    
    return &LogAgent{
        client:   NewClient(baseURL, WithAPIKey(apiKey)),
        hostname: hostname,
    }
}

func (la *LogAgent) SubmitLogs(logs []LogEntry) (*LogSubmissionResponse, error) {
    resp, err := la.client.makeRequest("POST", "/agents/logs", logs)
    if err != nil {
        return nil, fmt.Errorf("failed to submit logs: %w", err)
    }
    defer resp.Body.Close()
    
    if resp.StatusCode != 201 {
        var apiErr APIError
        if err := json.NewDecoder(resp.Body).Decode(&apiErr); err == nil {
            apiErr.StatusCode = resp.StatusCode
            return nil, apiErr
        }
        return nil, fmt.Errorf("HTTP %d: request failed", resp.StatusCode)
    }
    
    var result LogSubmissionResponse
    if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
        return nil, fmt.Errorf("failed to decode response: %w", err)
    }
    
    return &result, nil
}

func (la *LogAgent) FormatStructuredLog(level, message, source string, metadata map[string]interface{}) LogEntry {
    return LogEntry{
        Timestamp: time.Now().UTC().Format(time.RFC3339),
        Level:     level,
        Message:   message,
        Source:    source,
        Host:      la.hostname,
        Metadata:  metadata,
        Tags:      la.generateTags(level, message, metadata),
    }
}

func (la *LogAgent) FormatApplicationLog(level, message string, metadata map[string]interface{}) LogEntry {
    if metadata == nil {
        metadata = make(map[string]interface{})
    }
    
    metadata["go_version"] = runtime.Version()
    metadata["pid"] = os.Getpid()
    
    return la.FormatStructuredLog(level, message, "application", metadata)
}

func (la *LogAgent) generateTags(level, message string, metadata map[string]interface{}) []string {
    tags := []string{level}
    
    // Security-related tags
    securityKeywords := []string{"failed", "error", "authentication", "login", "access", "security"}
    for _, keyword := range securityKeywords {
        if contains(message, keyword) {
            tags = append(tags, "security")
            break
        }
    }
    
    // Metadata-based tags
    if _, exists := metadata["user_id"]; exists {
        tags = append(tags, "user_activity")
    }
    
    if _, exists := metadata["source_ip"]; exists {
        tags = append(tags, "network")
    }
    
    return tags
}

func contains(str, substr string) bool {
    return len(str) >= len(substr) && (str == substr || 
        (len(str) > len(substr) && 
         (str[:len(substr)] == substr || 
          str[len(str)-len(substr):] == substr ||
          hasSubstring(str, substr))))
}

func hasSubstring(str, substr string) bool {
    for i := 0; i <= len(str)-len(substr); i++ {
        if str[i:i+len(substr)] == substr {
            return true
        }
    }
    return false
}

// Usage Example
func main() {
    agent := NewLogAgent("https://your-exsiem.com", "exs_your_api_key")
    
    logs := []LogEntry{
        agent.FormatApplicationLog("ERROR", "Database connection failed", map[string]interface{}{
            "database": "userdb",
            "error":    "connection timeout",
            "retry_attempt": 3,
        }),
        agent.FormatApplicationLog("INFO", "User session created", map[string]interface{}{
            "user_id":    "user-123",
            "session_id": "sess-456",
        }),
    }
    
    result, err := agent.SubmitLogs(logs)
    if err != nil {
        log.Printf("Failed to submit logs: %v", err)
        return
    }
    
    log.Printf("Successfully submitted %d logs", result.RecordsProcessed)
}
```

## Java Examples

### HTTP Client Implementation

```java
// ExSIEMClient.java
package com.exsiem.client;

import com.fasterxml.jackson.databind.ObjectMapper;
import okhttp3.*;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public class ExSIEMClient {
    private static final MediaType JSON = MediaType.get("application/json; charset=utf-8");
    
    private final String baseUrl;
    private final OkHttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final String apiKey;
    private final String sessionToken;
    
    public ExSIEMClient(String baseUrl, String apiKey, String sessionToken) {
        this.baseUrl = baseUrl.replaceAll("/$", "");
        this.apiKey = apiKey;
        this.sessionToken = sessionToken;
        this.objectMapper = new ObjectMapper();
        
        OkHttpClient.Builder builder = new OkHttpClient.Builder()
            .connectTimeout(Duration.ofSeconds(30))
            .readTimeout(Duration.ofSeconds(30))
            .writeTimeout(Duration.ofSeconds(30));
        
        this.httpClient = builder.build();
    }
    
    public <T> T makeRequest(String method, String endpoint, Object body, Class<T> responseType) 
            throws ExSIEMException {
        try {
            String url = baseUrl + "/api" + endpoint;
            
            Request.Builder requestBuilder = new Request.Builder()
                .url(url)
                .header("Content-Type", "application/json")
                .header("User-Agent", "ExSIEM-Java-SDK/1.0");
            
            if (apiKey != null && !apiKey.isEmpty()) {
                requestBuilder.header("Authorization", "Bearer " + apiKey);
            }
            
            if (sessionToken != null && !sessionToken.isEmpty()) {
                requestBuilder.header("Cookie", "sessionId=" + sessionToken);
            }
            
            RequestBody requestBody = null;
            if (body != null) {
                String json = objectMapper.writeValueAsString(body);
                requestBody = RequestBody.create(json, JSON);
            }
            
            switch (method.toUpperCase()) {
                case "GET":
                    requestBuilder.get();
                    break;
                case "POST":
                    requestBuilder.post(requestBody != null ? requestBody : RequestBody.create("", JSON));
                    break;
                case "PUT":
                    requestBuilder.put(requestBody != null ? requestBody : RequestBody.create("", JSON));
                    break;
                case "PATCH":
                    requestBuilder.patch(requestBody != null ? requestBody : RequestBody.create("", JSON));
                    break;
                case "DELETE":
                    requestBuilder.delete(requestBody);
                    break;
                default:
                    throw new ExSIEMException("Unsupported HTTP method: " + method);
            }
            
            try (Response response = httpClient.newCall(requestBuilder.build()).execute()) {
                if (!response.isSuccessful()) {
                    String errorBody = response.body() != null ? response.body().string() : "";
                    throw new ExSIEMException("HTTP " + response.code() + ": " + errorBody, response.code());
                }
                
                if (responseType == Void.class) {
                    return null;
                }
                
                String responseBody = response.body() != null ? response.body().string() : "{}";
                return objectMapper.readValue(responseBody, responseType);
            }
        } catch (IOException e) {
            throw new ExSIEMException("Request failed: " + e.getMessage(), e);
        }
    }
    
    public static class ExSIEMException extends Exception {
        private final int statusCode;
        
        public ExSIEMException(String message) {
            super(message);
            this.statusCode = -1;
        }
        
        public ExSIEMException(String message, int statusCode) {
            super(message);
            this.statusCode = statusCode;
        }
        
        public ExSIEMException(String message, Throwable cause) {
            super(message, cause);
            this.statusCode = -1;
        }
        
        public int getStatusCode() {
            return statusCode;
        }
    }
}
```

### Log Agent Implementation

```java
// ExSIEMLogAgent.java
package com.exsiem.client;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Instant;
import java.util.*;
import java.util.logging.Logger;

public class ExSIEMLogAgent {
    private static final Logger logger = Logger.getLogger(ExSIEMLogAgent.class.getName());
    
    private final ExSIEMClient client;
    private final String hostname;
    
    public ExSIEMLogAgent(String baseUrl, String apiKey) {
        this.client = new ExSIEMClient(baseUrl, apiKey, null);
        
        try {
            this.hostname = InetAddress.getLocalHost().getHostName();
        } catch (UnknownHostException e) {
            throw new RuntimeException("Failed to get hostname", e);
        }
    }
    
    public LogSubmissionResponse submitLogs(List<LogEntry> logs) throws ExSIEMClient.ExSIEMException {
        try {
            LogSubmissionResponse response = client.makeRequest(
                "POST", 
                "/agents/logs", 
                logs, 
                LogSubmissionResponse.class
            );
            
            logger.info("Successfully submitted " + response.getRecordsReceived() + " logs");
            return response;
            
        } catch (ExSIEMClient.ExSIEMException e) {
            logger.severe("Failed to submit logs: " + e.getMessage());
            
            if (e.getStatusCode() == 429) {
                logger.warning("Rate limit exceeded, implementing backoff");
                try {
                    Thread.sleep(60000); // Wait 1 minute
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
            }
            throw e;
        }
    }
    
    public LogEntry formatStructuredLog(String level, String message, String source, Map<String, Object> metadata) {
        LogEntry entry = new LogEntry();
        entry.setTimestamp(Instant.now().toString());
        entry.setLevel(level.toUpperCase());
        entry.setMessage(message);
        entry.setSource(source);
        entry.setHost(hostname);
        entry.setMetadata(metadata != null ? metadata : new HashMap<>());
        entry.setTags(generateTags(level, message, entry.getMetadata()));
        
        return entry;
    }
    
    public LogEntry formatApplicationLog(String level, String message, Map<String, Object> metadata) {
        if (metadata == null) {
            metadata = new HashMap<>();
        }
        
        metadata.put("java_version", System.getProperty("java.version"));
        metadata.put("pid", ProcessHandle.current().pid());
        
        return formatStructuredLog(level, message, "application", metadata);
    }
    
    private List<String> generateTags(String level, String message, Map<String, Object> metadata) {
        List<String> tags = new ArrayList<>();
        tags.add(level.toLowerCase());
        
        // Security-related tags
        String[] securityKeywords = {"failed", "error", "authentication", "login", "access", "security"};
        for (String keyword : securityKeywords) {
            if (message.toLowerCase().contains(keyword)) {
                tags.add("security");
                break;
            }
        }
        
        // Metadata-based tags
        if (metadata.containsKey("user_id")) {
            tags.add("user_activity");
        }
        
        if (metadata.containsKey("source_ip")) {
            tags.add("network");
        }
        
        return tags;
    }
    
    // Data classes
    public static class LogEntry {
        private String timestamp;
        private String level;
        private String message;
        private String source;
        private String host;
        private Map<String, Object> metadata;
        private List<String> tags;
        
        // Getters and setters
        public String getTimestamp() { return timestamp; }
        public void setTimestamp(String timestamp) { this.timestamp = timestamp; }
        
        public String getLevel() { return level; }
        public void setLevel(String level) { this.level = level; }
        
        public String getMessage() { return message; }
        public void setMessage(String message) { this.message = message; }
        
        public String getSource() { return source; }
        public void setSource(String source) { this.source = source; }
        
        public String getHost() { return host; }
        public void setHost(String host) { this.host = host; }
        
        public Map<String, Object> getMetadata() { return metadata; }
        public void setMetadata(Map<String, Object> metadata) { this.metadata = metadata; }
        
        public List<String> getTags() { return tags; }
        public void setTags(List<String> tags) { this.tags = tags; }
    }
    
    public static class LogSubmissionResponse {
        private String message;
        private String agent;
        
        @JsonProperty("recordsReceived")
        private int recordsReceived;
        
        @JsonProperty("recordsProcessed")
        private int recordsProcessed;
        
        @JsonProperty("processingTime")
        private String processingTime;
        
        @JsonProperty("aiAnalysisQueued")
        private boolean aiAnalysisQueued;
        
        @JsonProperty("batchId")
        private String batchId;
        
        // Getters and setters
        public String getMessage() { return message; }
        public void setMessage(String message) { this.message = message; }
        
        public String getAgent() { return agent; }
        public void setAgent(String agent) { this.agent = agent; }
        
        public int getRecordsReceived() { return recordsReceived; }
        public void setRecordsReceived(int recordsReceived) { this.recordsReceived = recordsReceived; }
        
        public int getRecordsProcessed() { return recordsProcessed; }
        public void setRecordsProcessed(int recordsProcessed) { this.recordsProcessed = recordsProcessed; }
        
        public String getProcessingTime() { return processingTime; }
        public void setProcessingTime(String processingTime) { this.processingTime = processingTime; }
        
        public boolean isAiAnalysisQueued() { return aiAnalysisQueued; }
        public void setAiAnalysisQueued(boolean aiAnalysisQueued) { this.aiAnalysisQueued = aiAnalysisQueued; }
        
        public String getBatchId() { return batchId; }
        public void setBatchId(String batchId) { this.batchId = batchId; }
    }
}

// Usage Example
public class ExampleUsage {
    public static void main(String[] args) {
        ExSIEMLogAgent agent = new ExSIEMLogAgent("https://your-exsiem.com", "exs_your_api_key");
        
        List<ExSIEMLogAgent.LogEntry> logs = Arrays.asList(
            agent.formatApplicationLog("ERROR", "Database connection failed", 
                Map.of("database", "userdb", "error", "connection timeout")),
            agent.formatApplicationLog("INFO", "User session created", 
                Map.of("user_id", "user-123", "session_id", "sess-456"))
        );
        
        try {
            ExSIEMLogAgent.LogSubmissionResponse result = agent.submitLogs(logs);
            System.out.println("Successfully submitted " + result.getRecordsProcessed() + " logs");
        } catch (ExSIEMClient.ExSIEMException e) {
            System.err.println("Failed to submit logs: " + e.getMessage());
        }
    }
}
```

## PowerShell Examples

### PowerShell Module

```powershell
# ExSIEM.psm1
class ExSIEMClient {
    [string]$BaseUrl
    [string]$ApiKey
    [string]$SessionToken
    [Microsoft.PowerShell.Commands.WebRequestSession]$Session
    
    ExSIEMClient([string]$BaseUrl, [string]$ApiKey, [string]$SessionToken) {
        $this.BaseUrl = $BaseUrl.TrimEnd('/')
        $this.ApiKey = $ApiKey
        $this.SessionToken = $SessionToken
        $this.Session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
        
        if ($SessionToken) {
            $cookie = New-Object System.Net.Cookie("sessionId", $SessionToken, "/", ([System.Uri]$BaseUrl).Host)
            $this.Session.Cookies.Add($cookie)
        }
    }
    
    [hashtable] MakeRequest([string]$Method, [string]$Endpoint, [object]$Body) {
        $uri = "$($this.BaseUrl)/api$Endpoint"
        $headers = @{
            'Content-Type' = 'application/json'
            'User-Agent' = 'ExSIEM-PowerShell-SDK/1.0'
        }
        
        if ($this.ApiKey) {
            $headers['Authorization'] = "Bearer $($this.ApiKey)"
        }
        
        $params = @{
            Uri = $uri
            Method = $Method
            Headers = $headers
            WebSession = $this.Session
            ContentType = 'application/json'
        }
        
        if ($Body) {
            $params.Body = $Body | ConvertTo-Json -Depth 10
        }
        
        try {
            $response = Invoke-RestMethod @params
            return $response
        }
        catch {
            $statusCode = $_.Exception.Response.StatusCode.Value__
            $errorMessage = $_.Exception.Message
            
            if ($_.Exception.Response.Content) {
                try {
                    $errorContent = $_.Exception.Response.Content | ConvertFrom-Json
                    $errorMessage = $errorContent.message
                }
                catch {
                    # Use original error message if JSON parsing fails
                }
            }
            
            throw "ExSIEM API Error $statusCode`: $errorMessage"
        }
    }
}

class ExSIEMLogAgent {
    [ExSIEMClient]$Client
    [string]$Hostname
    
    ExSIEMLogAgent([string]$BaseUrl, [string]$ApiKey) {
        $this.Client = [ExSIEMClient]::new($BaseUrl, $ApiKey, $null)
        $this.Hostname = $env:COMPUTERNAME
    }
    
    [hashtable] SubmitLogs([array]$Logs) {
        try {
            $response = $this.Client.MakeRequest('POST', '/agents/logs', $Logs)
            Write-Host "Successfully submitted $($response.recordsReceived) logs" -ForegroundColor Green
            return $response
        }
        catch {
            Write-Error "Failed to submit logs: $_"
            
            if ($_ -match "429") {
                Write-Warning "Rate limit exceeded, waiting before retry..."
                Start-Sleep -Seconds 60
            }
            throw
        }
    }
    
    [hashtable] FormatStructuredLog([string]$Level, [string]$Message, [string]$Source, [hashtable]$Metadata) {
        if (-not $Metadata) {
            $Metadata = @{}
        }
        
        return @{
            timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            level = $Level.ToUpper()
            message = $Message
            source = $Source
            host = $this.Hostname
            metadata = $Metadata
            tags = $this.GenerateTags($Level, $Message, $Metadata)
        }
    }
    
    [hashtable] FormatApplicationLog([string]$Level, [string]$Message, [hashtable]$Metadata) {
        if (-not $Metadata) {
            $Metadata = @{}
        }
        
        $Metadata.powershell_version = $PSVersionTable.PSVersion.ToString()
        $Metadata.pid = $PID
        
        return $this.FormatStructuredLog($Level, $Message, 'application', $Metadata)
    }
    
    [array] GenerateTags([string]$Level, [string]$Message, [hashtable]$Metadata) {
        $tags = @($Level.ToLower())
        
        # Security-related tags
        $securityKeywords = @('failed', 'error', 'authentication', 'login', 'access', 'security')
        foreach ($keyword in $securityKeywords) {
            if ($Message -ilike "*$keyword*") {
                $tags += 'security'
                break
            }
        }
        
        # Metadata-based tags
        if ($Metadata.ContainsKey('user_id')) {
            $tags += 'user_activity'
        }
        
        if ($Metadata.ContainsKey('source_ip')) {
            $tags += 'network'
        }
        
        return $tags
    }
}

# Exported functions
function New-ExSIEMClient {
    param(
        [Parameter(Mandatory)]
        [string]$BaseUrl,
        
        [string]$ApiKey,
        
        [string]$SessionToken
    )
    
    return [ExSIEMClient]::new($BaseUrl, $ApiKey, $SessionToken)
}

function New-ExSIEMLogAgent {
    param(
        [Parameter(Mandatory)]
        [string]$BaseUrl,
        
        [Parameter(Mandatory)]
        [string]$ApiKey
    )
    
    return [ExSIEMLogAgent]::new($BaseUrl, $ApiKey)
}

function Submit-ExSIEMLogs {
    param(
        [Parameter(Mandatory)]
        [ExSIEMLogAgent]$Agent,
        
        [Parameter(Mandatory)]
        [array]$Logs
    )
    
    return $Agent.SubmitLogs($Logs)
}

function Format-ExSIEMLog {
    param(
        [Parameter(Mandatory)]
        [ExSIEMLogAgent]$Agent,
        
        [Parameter(Mandatory)]
        [string]$Level,
        
        [Parameter(Mandatory)]
        [string]$Message,
        
        [string]$Source = 'powershell',
        
        [hashtable]$Metadata = @{}
    )
    
    return $Agent.FormatStructuredLog($Level, $Message, $Source, $Metadata)
}

# Export module members
Export-ModuleMember -Function @(
    'New-ExSIEMClient',
    'New-ExSIEMLogAgent', 
    'Submit-ExSIEMLogs',
    'Format-ExSIEMLog'
)
```

### Usage Examples

```powershell
# Import the module
Import-Module .\ExSIEM.psm1

# Create log agent
$agent = New-ExSIEMLogAgent -BaseUrl "https://your-exsiem.com" -ApiKey "exs_your_api_key"

# Format logs
$logs = @(
    Format-ExSIEMLog -Agent $agent -Level "ERROR" -Message "PowerShell script execution failed" -Source "powershell" -Metadata @{
        script_name = "Deploy-Application.ps1"
        error_code = "E001"
        user = $env:USERNAME
    },
    Format-ExSIEMLog -Agent $agent -Level "INFO" -Message "PowerShell module imported successfully" -Source "powershell" -Metadata @{
        module_name = "ExSIEM"
        version = "1.0.0"
    }
)

# Submit logs
try {
    $result = Submit-ExSIEMLogs -Agent $agent -Logs $logs
    Write-Host "Successfully submitted $($result.recordsProcessed) logs"
}
catch {
    Write-Error "Failed to submit logs: $_"
}
```

## Bash/cURL Examples

### Bash Script for Log Submission

```bash
#!/bin/bash
# exsiem-agent.sh

# Configuration
EXSIEM_BASE_URL="${EXSIEM_BASE_URL:-https://your-exsiem.com}"
EXSIEM_API_KEY="${EXSIEM_API_KEY}"
HOSTNAME="$(hostname)"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Logging functions
log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

# Check dependencies
check_dependencies() {
    for cmd in curl jq; do
        if ! command -v "$cmd" &> /dev/null; then
            log_error "$cmd is required but not installed"
            exit 1
        fi
    done
}

# Generate timestamp in ISO 8601 format
get_timestamp() {
    date -u +"%Y-%m-%dT%H:%M:%S.%3NZ"
}

# Format structured log entry
format_log() {
    local level="$1"
    local message="$2"
    local source="${3:-bash}"
    local metadata="${4:-{}}"
    
    # Generate tags based on content
    local tags="[\"$(echo "$level" | tr '[:upper:]' '[:lower:']')\""
    
    if echo "$message" | grep -iq -E "(failed|error|authentication|login|access|security)"; then
        tags="$tags, \"security\""
    fi
    
    tags="$tags]"
    
    cat <<EOF
{
    "timestamp": "$(get_timestamp)",
    "level": "${level^^}",
    "message": "$message",
    "source": "$source",
    "host": "$HOSTNAME",
    "metadata": $metadata,
    "tags": $tags
}
EOF
}

# Submit logs to ExSIEM
submit_logs() {
    local logs_json="$1"
    
    if [[ -z "$EXSIEM_API_KEY" ]]; then
        log_error "EXSIEM_API_KEY environment variable is required"
        return 1
    fi
    
    local response
    response=$(curl -s -w "\n%{http_code}" \
        -X POST \
        -H "Authorization: Bearer $EXSIEM_API_KEY" \
        -H "Content-Type: application/json" \
        -H "User-Agent: ExSIEM-Bash-Agent/1.0" \
        -d "$logs_json" \
        "$EXSIEM_BASE_URL/api/agents/logs")
    
    local http_code
    http_code=$(echo "$response" | tail -n1)
    local body
    body=$(echo "$response" | sed '$d')
    
    case "$http_code" in
        201)
            log_info "Successfully submitted logs"
            echo "$body" | jq -r '.message'
            return 0
            ;;
        401)
            log_error "Authentication failed - check your API key"
            return 1
            ;;
        429)
            log_warn "Rate limit exceeded - waiting 60 seconds"
            sleep 60
            return 2
            ;;
        *)
            log_error "HTTP $http_code: $(echo "$body" | jq -r '.message // "Unknown error"')"
            return 1
            ;;
    esac
}

# Submit single log entry
submit_single_log() {
    local level="$1"
    local message="$2"
    local source="${3:-bash}"
    local metadata="${4:-{}}"
    
    local log_entry
    log_entry=$(format_log "$level" "$message" "$source" "$metadata")
    
    local logs_array="[$log_entry]"
    
    submit_logs "$logs_array"
}

# Submit multiple logs
submit_multiple_logs() {
    local logs_array="["
    local first=true
    
    while IFS= read -r line; do
        if [[ -n "$line" ]]; then
            if [[ "$first" == true ]]; then
                first=false
            else
                logs_array="$logs_array,"
            fi
            logs_array="$logs_array$line"
        fi
    done
    
    logs_array="$logs_array]"
    
    submit_logs "$logs_array"
}

# Monitor system events and send logs
monitor_system() {
    log_info "Starting system monitoring..."
    
    # Monitor auth.log for security events
    if [[ -f /var/log/auth.log ]]; then
        tail -F /var/log/auth.log | while read -r line; do
            if echo "$line" | grep -q "Failed password"; then
                local ip
                ip=$(echo "$line" | grep -oP 'from \K[0-9.]+')
                local user
                user=$(echo "$line" | grep -oP 'for \K\w+')
                
                local metadata
                metadata=$(jq -n \
                    --arg ip "$ip" \
                    --arg user "$user" \
                    '{source_ip: $ip, user: $user, event_type: "failed_login"}')
                
                submit_single_log "ERROR" "Failed password authentication" "auth" "$metadata"
            fi
        done &
    fi
    
    # Monitor system load
    while true; do
        local load
        load=$(uptime | awk -F'load average:' '{print $2}' | awk '{print $1}' | tr -d ',')
        
        if (( $(echo "$load > 5.0" | bc -l) )); then
            local metadata
            metadata=$(jq -n --arg load "$load" '{load_average: $load, threshold_exceeded: true}')
            
            submit_single_log "WARN" "High system load detected" "system" "$metadata"
        fi
        
        sleep 300  # Check every 5 minutes
    done &
    
    wait
}

# Main script logic
main() {
    check_dependencies
    
    case "${1:-}" in
        "monitor")
            monitor_system
            ;;
        "log")
            shift
            local level="${1:-INFO}"
            local message="${2:-Test log message}"
            local source="${3:-bash}"
            local metadata="${4:-{}}"
            
            submit_single_log "$level" "$message" "$source" "$metadata"
            ;;
        "test")
            log_info "Testing ExSIEM connection..."
            
            # Create test logs
            local test_logs
            test_logs=$(cat <<EOF
[
    $(format_log "INFO" "ExSIEM bash agent test started" "test" '{"test_id": "bash-001"}'),
    $(format_log "WARN" "This is a test warning message" "test" '{"test_id": "bash-002", "category": "warning"}'),
    $(format_log "ERROR" "This is a test error message" "test" '{"test_id": "bash-003", "category": "error"}')
]
EOF
)
            
            submit_logs "$test_logs"
            ;;
        *)
            cat <<EOF
Usage: $0 <command> [args...]

Commands:
    monitor                     - Start continuous system monitoring
    log <level> <message> [source] [metadata]  - Submit single log entry
    test                        - Submit test logs to verify connection

Environment Variables:
    EXSIEM_BASE_URL            - ExSIEM instance URL (default: https://your-exsiem.com)
    EXSIEM_API_KEY             - Agent API key (required)

Examples:
    $0 test
    $0 log ERROR "Application startup failed" "myapp" '{"error_code": "E001"}'
    $0 monitor
EOF
            ;;
    esac
}

# Run main function with all arguments
main "$@"
```

### cURL Examples

```bash
# Test connection and submit single log
curl -X POST "https://your-exsiem.com/api/agents/logs" \
  -H "Authorization: Bearer exs_your_api_key" \
  -H "Content-Type: application/json" \
  -H "User-Agent: cURL-Agent/1.0" \
  -d '[
    {
      "timestamp": "2025-01-15T12:00:00.000Z",
      "level": "INFO",
      "message": "Test log from cURL",
      "source": "curl",
      "host": "localhost",
      "metadata": {
        "test": true,
        "method": "curl"
      },
      "tags": ["info", "test"]
    }
  ]'

# Submit multiple logs with different levels
curl -X POST "https://your-exsiem.com/api/agents/logs" \
  -H "Authorization: Bearer exs_your_api_key" \
  -H "Content-Type: application/json" \
  -d '[
    {
      "timestamp": "2025-01-15T12:00:00.000Z",
      "level": "ERROR",
      "message": "Authentication failed for user admin",
      "source": "auth-service",
      "host": "web-server-01",
      "metadata": {
        "user": "admin",
        "source_ip": "192.168.1.100",
        "attempt_count": 5
      },
      "tags": ["error", "security", "authentication"]
    },
    {
      "timestamp": "2025-01-15T12:01:00.000Z",
      "level": "INFO",
      "message": "User logout successful",
      "source": "auth-service", 
      "host": "web-server-01",
      "metadata": {
        "user": "analyst1",
        "session_duration": 3600
      },
      "tags": ["info", "authentication"]
    }
  ]'

# Get system health status
curl -X GET "https://your-exsiem.com/api/health" \
  -H "Accept: application/json"

# AI search example (requires session authentication)
curl -X POST "https://your-exsiem.com/api/logs/ai-search" \
  -H "Cookie: sessionId=your_session_token" \
  -H "Content-Type: application/json" \
  -d '{
    "query": "Show me failed login attempts from suspicious IP addresses",
    "timeRange": "24h",
    "maxResults": 50,
    "includeContext": true
  }'
```

## Error Handling Patterns

### Comprehensive Error Handling

```python
# error_handling.py
import time
import random
from typing import Callable, Any, Optional

class ExSIEMRetryableError(Exception):
    """Error that can be retried"""
    pass

class ExSIEMPermanentError(Exception):
    """Error that should not be retried"""
    pass

def exponential_backoff_retry(
    func: Callable, 
    max_retries: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 60.0,
    jitter: bool = True
) -> Any:
    """
    Retry function with exponential backoff
    """
    for attempt in range(max_retries + 1):
        try:
            return func()
        except ExSIEMPermanentError:
            # Don't retry permanent errors
            raise
        except ExSIEMRetryableError as e:
            if attempt == max_retries:
                raise
            
            # Calculate delay with exponential backoff
            delay = min(base_delay * (2 ** attempt), max_delay)
            
            # Add jitter to prevent thundering herd
            if jitter:
                delay = delay * (0.5 + 0.5 * random.random())
            
            print(f"Attempt {attempt + 1} failed: {e}. Retrying in {delay:.1f}s...")
            time.sleep(delay)

def handle_api_error(status_code: int, response_data: dict) -> Exception:
    """
    Convert HTTP status codes to appropriate exception types
    """
    error_message = response_data.get('message', 'Unknown error')
    
    # Retryable errors
    if status_code in [429, 502, 503, 504]:
        return ExSIEMRetryableError(f"HTTP {status_code}: {error_message}")
    
    # Permanent errors
    if status_code in [400, 401, 403, 404]:
        return ExSIEMPermanentError(f"HTTP {status_code}: {error_message}")
    
    # Server errors - may be retryable
    if 500 <= status_code < 600:
        return ExSIEMRetryableError(f"HTTP {status_code}: {error_message}")
    
    return ExSIEMPermanentError(f"HTTP {status_code}: {error_message}")

# Usage example
def robust_log_submission(agent, logs):
    def submit():
        try:
            return agent.submit_logs(logs)
        except ExSIEMAPIError as e:
            raise handle_api_error(e.status_code, e.response_data)
    
    return exponential_backoff_retry(submit)
```

## Best Practices

### 1. Authentication and Security
- **Secure API Key Storage**: Store API keys in environment variables or secure vaults
- **API Key Rotation**: Implement regular API key rotation
- **Rate Limit Handling**: Implement exponential backoff for rate limit responses
- **HTTPS Only**: Always use HTTPS for API communications

### 2. Log Quality and Format
- **Structured Logging**: Use structured JSON format for better parsing
- **Consistent Timestamps**: Always use ISO 8601 format with timezone
- **Rich Metadata**: Include relevant context and correlation IDs
- **Appropriate Tagging**: Use meaningful tags for log categorization

### 3. Performance Optimization
- **Batch Submissions**: Submit logs in batches rather than individually
- **Compression**: Use gzip compression for large payloads
- **Connection Pooling**: Reuse HTTP connections when possible
- **Async Processing**: Use asynchronous processing for high-volume scenarios

### 4. Error Handling and Resilience
- **Retry Logic**: Implement intelligent retry with exponential backoff
- **Circuit Breaker**: Use circuit breaker pattern for external dependencies
- **Graceful Degradation**: Continue operation even if log submission fails
- **Local Buffering**: Buffer logs locally during outages

### 5. Monitoring and Observability
- **Health Checks**: Implement regular health check calls
- **Metrics Collection**: Track submission rates, errors, and latencies
- **Alerting**: Set up alerts for failed submissions or high error rates
- **Log Validation**: Validate log format before submission

### 6. Documentation and Maintenance
- **Version Tracking**: Track SDK versions and API compatibility
- **Configuration Management**: Centralize configuration management
- **Testing**: Implement comprehensive unit and integration tests
- **Documentation**: Maintain up-to-date API documentation and examples

---

This SDK and code examples guide provides comprehensive implementation patterns across multiple programming languages, enabling developers to integrate effectively with ExSIEM APIs for log ingestion, threat intelligence, and platform management operations.