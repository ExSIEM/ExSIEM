# ExSIEM Broken Features List — Comprehensive Audit

## Status Legend
- **FAKE** — Returns hardcoded/random data, never touches the database
- **STUB** — Function exists but returns null/empty/throws
- **DISCONNECTED** — Real code exists but is never called
- **PARTIAL** — Some parts work, critical pieces missing
- **WORKING** — Fully functional after our fixes

---

## 1. FAKE — Returns Random/Hardcoded Data

### 1a. Log Analytics (`GET /api/logs/analytics`)
- `generateLogAnalytics()` returns `Math.random()` for everything
- totalLogs, logsByLevel, logsByComponent, topErrors, slowestOperations — all fake
- **Fix:** Query actual securityLogs table with GROUP BY

### 1b. SOC Operations Dashboard (`GET /api/siem/operations-status`)
- CPU, memory, disk, connections, latency — all `Math.random()`
- Component statuses (api_server, database, correlation_engine) — hardcoded "healthy"
- **Fix:** Use `process.memoryUsage()`, `os.cpus()`, `os.freemem()`, batchWriter stats, DB pool stats

### 1c. Compliance Report Generation (`POST /api/siem/compliance-reports/:id/run`)
- `setTimeout` + random scores: `Math.floor(Math.random() * 30) + 70`
- passedControls, failedControls — all random
- **Fix:** Run actual compliance checks against data (which controls have evidence vs gaps)

### 1d. Report Download (`GET /api/reports/download/:filename`)
- Returns literal string "Mock report content"
- **Fix:** Generate real PDF/CSV from stored report data

### 1e. Chart Data (`GET /api/chart/cost-reduction`)
- Hardcoded monthly data: `[12, 18, 15, 24, 31, 28, 35, 42, 38, 45, 52, 47]`
- **Fix:** Query actual monthly threat counts from securityLogs

### 1f. AI Dashboard Generation
- `setTimeout(1500 + Math.random() * 1500)` fake delay
- `generateDashboardFromPrompt()` returns mock widget configs
- **Fix:** Already partially real (calls Claude), but add error handling for no AI configured

### 1g. MFA Provider Connection Test
- Validates string patterns (e.g., `clientId.startsWith("0oa")`) instead of actually connecting
- **Fix:** Make real HTTP request to provider's API endpoint

---

## 2. STUB — Returns null/empty/throws

### 2a. Onboarding Progress (5 methods)
- `createOnboardingProgress` → returns null
- `getOnboardingProgress` → returns null
- `updateOnboardingProgress` → returns null
- `completeOnboardingStep` → returns null
- `resetOnboardingProgress` → returns null
- **Fix:** Implement in DatabaseStorage using onboardingProgress table

### 2b. InMemoryStorage AI Task Assignments (4 methods)
- `createAiTaskAssignment` → returns null
- `getAiTaskAssignments` → returns []
- `getAiTaskAssignment` → returns null
- `updateAiTaskAssignment` → returns null
- **Note:** DatabaseStorage HAS real implementations; InMemoryStorage is the fallback

### 2c. InMemoryStorage API Keys
- `getApiKeys` → returns []
- `getApiKeyByHash` → returns undefined
- **Note:** DatabaseStorage has real implementations

### 2d. InMemoryStorage Compliance
- `getComplianceFrameworks` → returns []
- `createComplianceFramework` → throws
- `getComplianceReports` → returns []

### 2e. Notification Channel Test (`POST /api/notification-channels/:id/test`)
- Returns `{ message: "Test notification sent successfully" }` without doing anything
- **Fix:** Load channel config, call integrationService send function

---

## 3. DISCONNECTED — Code Exists, Never Called

### 3a. `aiDashboardService.ts` (1,074 lines)
- Complete AI dashboard analysis service
- Zero imports anywhere
- **Fix:** Wire into dashboard creation endpoints

### 3b. `federatedSearchService.ts` (496 lines)
- Cross-tenant search service
- Zero imports
- **Fix:** Wire into search endpoints or mark as future feature

### 3c. `logIngestionService.ts` (520 lines)
- AI-powered log triage with OpenAI
- Only imported by itself
- **Fix:** Already addressed via realtimePipeline (our AI sampler replaces this)

### 3d. Notification Integration Sending
- `integrationService.ts` has real Slack/Discord/Teams/Telegram/PagerDuty senders
- But notification channel test endpoint doesn't call them
- Alert creation doesn't trigger notifications
- **Fix:** Wire alerts → notification channels

---

## 4. PARTIAL — Some Parts Work

### 4a. AI Log Search (`POST /api/logs/ai-search`)
- Calls `claudeService.processNaturalLanguageQuery()` which works if Anthropic key is set
- Falls back to basic keyword search
- **FIXED in productionSiem** but routes.ts version still uses old mock flow for non-Claude path

### 4b. Offenses
- CRUD works ✓
- Manual creation works ✓
- Auto-creation from file upload works (our fix) ✓
- Auto-creation from syslog pipeline works (our fix) ✓
- Linking logs to offenses — partially works

### 4c. MISP Integration
- `mispService.ts` has real HTTP calls to MISP instances
- But only works if MISP URL + API key are configured
- No auto-correlation with incoming logs

---

## 5. WORKING (after our fixes)

- ✅ Authentication (local + OIDC SSO)
- ✅ MFA (TOTP)
- ✅ Syslog ingestion (UDP + TCP)
- ✅ HTTP log ingestion (`POST /api/logs/ingest`)
- ✅ Batch log writer with priority lanes
- ✅ Correlation rule engine (real-time evaluation)
- ✅ AI analysis sampling pipeline
- ✅ Auto alert/offense creation
- ✅ File upload with real AI analysis
- ✅ MITRE ATT&CK pattern matching
- ✅ Out-of-box correlation rules (22 rules)
- ✅ Log parsers (5 formats + auto-detect)
- ✅ S3/GCS/MinIO/Local storage backends
- ✅ API key management
- ✅ Tenant management
- ✅ User management with roles
- ✅ WebSocket real-time updates
- ✅ Health/readiness/liveness endpoints
- ✅ Security headers + rate limiting
- ✅ Log search with pagination (`GET /api/siem/logs`)
- ✅ AI-powered log search (`POST /api/siem/ai-log-search`)
