/**
 * EDR collectors — mock-server unit tests for the three new first-class
 * platforms (Cisco Umbrella, M365 Audit, MS Sentinel).
 *
 * We monkey-patch globalThis.fetch and route each request to a canned
 * vendor response. The poller is then run with a synthetic EdrCollector
 * and we assert the BatchLogEntry[] output is shaped correctly: timestamps
 * recovered, severity → level mapping, action surfaced, source/category
 * set, cursor advanced.
 *
 * Run:  npx tsx tests/edr-collectors-mock.test.ts
 *
 * No DB access required — we import only the poll functions, not
 * runCollectorPoll (which writes to edr_collectors after success).
 */

if (!process.env.DATABASE_URL) {
  // Module-load of edrCollectors imports ./db which validates DATABASE_URL
  // upfront. Stub so the import succeeds; the pollers never actually call
  // the pool in this test.
  process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
}
if (!process.env.SESSION_SECRET) {
  process.env.SESSION_SECRET = "x".repeat(32);
}
if (!process.env.FIELD_ENCRYPTION_KEY) {
  // Required by encryptField in edrCollectors at module load
  process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
}

// ── Tiny test scaffolding ────────────────────────────────────────────────────
let passed = 0;
let failed = 0;
const failures: string[] = [];

function assert(cond: any, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else      { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
function assertEq<T>(actual: T, expected: T, msg: string): void {
  const ok = JSON.stringify(actual) === JSON.stringify(expected);
  if (ok) { passed++; console.log(`  ✅ ${msg}`); }
  else    { failed++; failures.push(`${msg} (expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)})`); console.log(`  ❌ ${msg} (expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)})`); }
}
function section(name: string): void {
  console.log(`\n── ${name} ──`);
}

// ── fetch mock ───────────────────────────────────────────────────────────────
type FetchHandler = (url: string, init?: RequestInit) => Response | Promise<Response>;
const originalFetch = globalThis.fetch;
const routes: Array<{ match: (url: string, init?: RequestInit) => boolean; handler: FetchHandler }> = [];
const seenRequests: Array<{ url: string; method: string; body?: string; auth?: string }> = [];

function jsonResponse(status: number, body: any, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

// The pollers no longer call global fetch — they use a rebind-safe module-scoped
// wrapper (safeFetchJson pins the validated IP into the socket, closing the
// DNS-rebinding TOCTOU). So we inject the canned handler through the module's
// test seam instead of monkey-patching globalThis.fetch (which the shadow would
// bypass). A real Response satisfies the wrapper's EdrFetchResponse shape.
let edrTestModule: typeof import("../server/edrCollectors") | null = null;
async function installFetchMock(): Promise<void> {
  edrTestModule = edrTestModule ?? await import("../server/edrCollectors");
  edrTestModule.__setEdrFetchForTests((async (input: any, init?: RequestInit) => {
    const url = typeof input === "string" ? input : (input.url ?? String(input));
    const headers = init?.headers as Record<string, string> | undefined;
    seenRequests.push({
      url,
      method: init?.method ?? "GET",
      body: init?.body ? String(init.body) : undefined,
      auth: headers?.Authorization ?? headers?.authorization,
    });
    for (const r of routes) {
      if (r.match(url, init)) return r.handler(url, init);
    }
    throw new Error(`unmocked fetch: ${init?.method ?? "GET"} ${url}`);
  }) as any);
}
function uninstallFetchMock(): void {
  edrTestModule?.__setEdrFetchForTests(null);
  void originalFetch;
}
function resetRoutes(): void {
  routes.length = 0;
  seenRequests.length = 0;
}
function route(matcher: string | RegExp, handler: FetchHandler): void {
  routes.push({
    match: (url) => typeof matcher === "string" ? url.startsWith(matcher) : matcher.test(url),
    handler,
  });
}

// ── Synthetic collector helper ───────────────────────────────────────────────
function mkCollector(over: any): any {
  return {
    id: "test-id",
    tenantId: "tenant-1",
    name: "test",
    platform: "cisco_umbrella",
    baseUrl: null,
    clientId: "ci",
    clientSecret: "cs",
    apiToken: null,
    extraConfig: {},
    enabled: true,
    pollInterval: 120,
    lastPolledAt: null,
    lastEventCursor: null,
    lastError: null,
    eventsCollected: 0,
    createdAt: new Date(),
    ...over,
  };
}

// ── Tests ────────────────────────────────────────────────────────────────────

async function testCiscoUmbrella(): Promise<void> {
  section("Cisco Umbrella");
  resetRoutes();

  // OAuth token
  route("https://api.umbrella.com/auth/v2/token", () =>
    jsonResponse(200, { access_token: "ut-1234", token_type: "Bearer", expires_in: 3600 }));

  // Activity API — return a blocked DNS lookup + an allowed one
  route("https://reports.api.umbrella.com/v2/organizations/", () =>
    jsonResponse(200, {
      data: [
        {
          timestamp: 1717459200000, // 2024-06-04T00:00:00Z
          verdict: "blocked",
          domain: "malware.example.com",
          internalip: "10.0.0.5",
          identities: [{ label: "alice@corp.com", type: "user" }],
        },
        {
          timestamp: 1717459260000,
          verdict: "allowed",
          domain: "github.com",
          internalip: "10.0.0.6",
          identities: [{ label: "bob@corp.com", type: "user" }],
        },
      ],
    }));

  const { pollCiscoUmbrella } = await import("../server/edrCollectors");
  const c = mkCollector({
    platform: "cisco_umbrella",
    extraConfig: { umbrella_org_id: "9999" },
    lastEventCursor: "2024-06-04T00:00:00Z",
  });

  const result = await pollCiscoUmbrella(c);

  // Auth call shape
  const authReq = seenRequests[0];
  assert(authReq.url.includes("/auth/v2/token"), "auth endpoint hit");
  assertEq(authReq.method, "POST", "auth POST");
  assert(authReq.auth?.startsWith("Basic "), "auth Basic header");
  assertEq(Buffer.from(authReq.auth!.replace("Basic ", ""), "base64").toString("utf8"), "ci:cs", "Basic header is base64(client:secret)");
  assertEq(authReq.body, "grant_type=client_credentials", "client_credentials body");

  // Activity call shape
  const actReq = seenRequests[1];
  assert(actReq.url.includes("/organizations/9999/activity"), "org_id substituted");
  assertEq(actReq.auth, "Bearer ut-1234", "activity uses bearer token from auth response");

  // Output mapping
  assertEq(result.events.length, 2, "2 events emitted");
  const e0 = result.events[0];
  assertEq(e0.source, "cisco_umbrella", "source=cisco_umbrella");
  assertEq(e0.category, "DNS", "category=DNS");
  assertEq(e0.level, "warn", "blocked → warn");
  assertEq(e0.action, "blocked", "action=blocked");
  assertEq(e0.sourceIp, "10.0.0.5", "sourceIp from internalip");
  assertEq(e0.protocol, "dns", "protocol=dns");
  assertEq(e0.user, "alice@corp.com", "user from identities[0].label");
  assert(/malware\.example\.com/.test(e0.message), "message includes domain");

  const e1 = result.events[1];
  assertEq(e1.level, "info", "allowed → info");
  assertEq(e1.action, "allowed", "action=allowed");

  // Cursor advance
  const cursorDate = new Date(result.cursor);
  assert(cursorDate.getTime() >= new Date("2024-06-04T00:01:00Z").getTime(), "cursor advances past latest event timestamp");
}

async function testM365Audit(): Promise<void> {
  section("Microsoft 365 Audit (Unified Management Activity)");
  resetRoutes();

  // OAuth token
  route(/^https:\/\/login\.microsoftonline\.com\/.*\/oauth2\/v2\.0\/token$/, () =>
    jsonResponse(200, { access_token: "m365-token", token_type: "Bearer", expires_in: 3600 }));

  // Subscription start — idempotent (returns 200 OK with already-running shape)
  route(/^https:\/\/manage\.office\.com\/api\/v1\.0\/.*\/activity\/feed\/subscriptions\/start/, () =>
    jsonResponse(200, { contentType: "Audit.General", status: "enabled" }));

  // Content list
  route(/^https:\/\/manage\.office\.com\/api\/v1\.0\/.*\/activity\/feed\/subscriptions\/content/, () =>
    jsonResponse(200, [
      {
        contentUri: "https://manage.office.com/api/v1.0/blob-001",
        contentCreated: "2024-06-04T01:00:00Z",
        contentExpiration: "2024-06-11T01:00:00Z",
        contentId: "blob-001",
        contentType: "Audit.General",
      },
    ]));

  // Content blob — an array of audit events
  route("https://manage.office.com/api/v1.0/blob-001", () =>
    jsonResponse(200, [
      {
        CreationTime: "2024-06-04T00:55:12Z",
        Operation: "UserLoggedIn",
        Workload: "AzureActiveDirectory",
        UserId: "alice@corp.com",
        ClientIP: "203.0.113.5",
        ResultStatus: "Succeeded",
      },
      {
        CreationTime: "2024-06-04T00:56:30Z",
        Operation: "UserLoginFailed",
        Workload: "AzureActiveDirectory",
        UserId: "bob@corp.com",
        ClientIP: "203.0.113.99",
        ResultStatus: "Failed",
      },
    ]));

  const { pollM365Audit } = await import("../server/edrCollectors");
  const c = mkCollector({
    platform: "m365_audit",
    extraConfig: { azure_tenant_id: "tenant-uuid", m365_content_type: "Audit.General" },
    lastEventCursor: "2024-06-04T00:00:00Z",
  });

  const result = await pollM365Audit(c);

  // Auth call shape
  const authReq = seenRequests[0];
  assert(authReq.url.includes("/tenant-uuid/oauth2/v2.0/token"), "azure_tenant_id in token URL");
  assert(authReq.body!.includes("scope=https%3A%2F%2Fmanage.office.com%2F.default"), "manage.office.com scope");

  // Subscription start fired
  assert(seenRequests.some(r => r.url.includes("/subscriptions/start")), "idempotent subscription start called");

  // Content list fired
  assert(seenRequests.some(r => r.url.includes("/subscriptions/content")), "content list called");

  // Blob fetched
  assert(seenRequests.some(r => r.url === "https://manage.office.com/api/v1.0/blob-001"), "content blob fetched");

  // Output mapping
  assertEq(result.events.length, 2, "2 audit events emitted");
  const ok = result.events.find(e => /UserLoggedIn/.test(e.action ?? ""));
  const fail = result.events.find(e => /UserLoginFailed/.test(e.action ?? ""));
  assert(!!ok && !!fail, "both events present");
  assertEq(ok!.level, "info", "Succeeded → info");
  assertEq(fail!.level, "warn", "Failed → warn");
  assertEq(ok!.sourceIp, "203.0.113.5", "sourceIp from ClientIP");
  assertEq(ok!.user, "alice@corp.com", "user from UserId");
  assert(ok!.source.startsWith("m365_"), "source prefixed m365_");
  assert(/AzureActiveDirectory/.test(ok!.category), "category from Workload");

  // Cursor advanced to contentCreated
  assertEq(result.cursor, "2024-06-04T01:00:00Z", "cursor = latest blob contentCreated");
}

async function testMsSentinel(): Promise<void> {
  section("Microsoft Sentinel (incidents)");
  resetRoutes();

  route(/^https:\/\/login\.microsoftonline\.com\/.*\/oauth2\/v2\.0\/token$/, () =>
    jsonResponse(200, { access_token: "arm-token", token_type: "Bearer", expires_in: 3600 }));

  route(/^https:\/\/management\.azure\.com\/subscriptions\/.*\/Microsoft\.SecurityInsights\/incidents/, () =>
    jsonResponse(200, {
      value: [
        {
          id: "/subscriptions/sub/.../incidents/inc-001",
          name: "inc-001",
          properties: {
            createdTimeUtc: "2024-06-04T02:00:00Z",
            title: "Suspicious sign-in from impossible location",
            severity: "High",
            status: "New",
            owner: { email: "soc-lead@corp.com", userPrincipalName: "soc-lead@corp.com" },
          },
        },
        {
          id: "/subscriptions/sub/.../incidents/inc-002",
          name: "inc-002",
          properties: {
            createdTimeUtc: "2024-06-04T02:30:00Z",
            title: "Mass file access",
            severity: "Medium",
            status: "Active",
            owner: null,
          },
        },
        {
          id: "/subscriptions/sub/.../incidents/inc-003",
          name: "inc-003",
          properties: {
            createdTimeUtc: "2024-06-04T03:00:00Z",
            title: "Low-confidence anomaly",
            severity: "Low",
            status: "Closed",
            owner: null,
          },
        },
      ],
    }));

  const { pollMsSentinel } = await import("../server/edrCollectors");
  const c = mkCollector({
    platform: "ms_sentinel",
    extraConfig: {
      azure_tenant_id: "tenant-uuid",
      azure_subscription_id: "sub-uuid",
      azure_resource_group: "rg-soc",
      sentinel_workspace_name: "law-soc",
    },
    lastEventCursor: "2024-06-04T00:00:00Z",
  });

  const result = await pollMsSentinel(c);

  // Auth shape
  const authReq = seenRequests[0];
  assert(authReq.url.includes("/tenant-uuid/oauth2/v2.0/token"), "azure_tenant_id in token URL");
  assert(authReq.body!.includes("scope=https%3A%2F%2Fmanagement.azure.com%2F.default"), "management.azure.com scope");

  // Incidents URL shape
  const incReq = seenRequests[1];
  assert(incReq.url.includes("/subscriptions/sub-uuid/resourceGroups/rg-soc/"), "subscription + RG substituted");
  assert(incReq.url.includes("workspaces/law-soc"), "workspace name substituted");
  assert(incReq.url.includes("api-version=2023-02-01"), "api-version pinned");
  assert(incReq.url.includes("%24filter=") || incReq.url.includes("$filter="), "OData $filter present");
  assertEq(incReq.auth, "Bearer arm-token", "ARM token used for incidents call");

  // Output mapping — severity → level
  assertEq(result.events.length, 3, "3 incidents emitted");
  const high = result.events.find(e => /Suspicious sign-in/.test(e.message ?? ""));
  const med  = result.events.find(e => /Mass file access/.test(e.message ?? ""));
  const low  = result.events.find(e => /Low-confidence/.test(e.message ?? ""));
  assert(!!high && !!med && !!low, "all 3 incidents present");
  assertEq(high!.level, "error", "High → error");
  assertEq(med!.level, "warn", "Medium → warn");
  assertEq(low!.level, "info", "Low → info");
  assertEq(high!.action, "New", "status → action (New)");
  assertEq(med!.action, "Active", "status → action (Active)");
  assertEq(high!.user, "soc-lead@corp.com", "owner.email → user");
  assertEq(high!.source, "ms_sentinel", "source=ms_sentinel");
  assertEq(high!.category, "SIEM", "category=SIEM");

  // Cursor advance
  assertEq(result.cursor, "2024-06-04T03:00:00Z", "cursor = latest createdTimeUtc");
}

async function testConnectivityFailures(): Promise<void> {
  section("Connectivity error paths");
  resetRoutes();

  // 401 from Umbrella
  route("https://api.umbrella.com/auth/v2/token", () =>
    jsonResponse(401, { error: "invalid_client" }));

  const { pollCiscoUmbrella } = await import("../server/edrCollectors");
  let caught = false;
  try {
    await pollCiscoUmbrella(mkCollector({ platform: "cisco_umbrella", extraConfig: { umbrella_org_id: "1" } }));
  } catch (e: any) {
    caught = true;
    assert(/auth/i.test(e.message ?? ""), `Umbrella 401 surfaces "auth" failure (got: ${e.message})`);
  }
  assert(caught, "Umbrella 401 throws");

  // 429 with Retry-After → RateLimitError
  resetRoutes();
  route("https://api.umbrella.com/auth/v2/token", () =>
    new Response("{}", { status: 429, headers: { "Retry-After": "30", "Content-Type": "application/json" } }));

  caught = false;
  try {
    await pollCiscoUmbrella(mkCollector({ platform: "cisco_umbrella", extraConfig: { umbrella_org_id: "1" } }));
  } catch (e: any) {
    caught = true;
    assertEq(e.name, "RateLimitError", "429 maps to RateLimitError class");
    assert(e.retryAfterMs === 30_000, "Retry-After: 30 → retryAfterMs=30000");
  }
  assert(caught, "Umbrella 429 throws");

  // Missing required config — MS Sentinel without workspace_name
  const { pollMsSentinel } = await import("../server/edrCollectors");
  caught = false;
  try {
    await pollMsSentinel(mkCollector({
      platform: "ms_sentinel",
      extraConfig: { azure_tenant_id: "t", azure_subscription_id: "s", azure_resource_group: "r" },
    }));
  } catch (e: any) {
    caught = true;
    assert(/sentinel_workspace_name/.test(e.message ?? ""), "Sentinel missing-config error names the bad key");
  }
  assert(caught, "Sentinel missing-config throws before any fetch");
}

// ── CrowdStrike Falcon ──────────────────────────────────────────────────────
async function testCrowdStrike(): Promise<void> {
  section("CrowdStrike Falcon");
  resetRoutes();
  route("https://api.crowdstrike.com/oauth2/token", () =>
    jsonResponse(200, { access_token: "cs-tok", expires_in: 1800 }));
  route(/^https:\/\/api\.crowdstrike\.com\/detects\/queries\/detects/, () =>
    jsonResponse(200, { resources: ["det-1", "det-2"] }));
  route("https://api.crowdstrike.com/detects/entities/summaries/GET/v1", () =>
    jsonResponse(200, { resources: [
      { created_timestamp: "2024-06-04T02:00:00Z", max_severity: 80, description: "Suspicious PowerShell", device: { local_ip: "10.0.0.5" } },
      { created_timestamp: "2024-06-04T02:10:00Z", max_severity: 30, description: "Allowed download",    device: { local_ip: "10.0.0.6" } },
    ] }));
  const { pollCrowdstrike } = await import("../server/edrCollectors");
  const result = await pollCrowdstrike(mkCollector({ platform: "crowdstrike", lastEventCursor: "2024-06-04T01:00:00Z" }));
  assertEq(seenRequests[0].method, "POST", "OAuth token POST");
  assert(seenRequests[0].body!.includes("client_id=ci"), "client_id in token body");
  assertEq(seenRequests[1].auth, "Bearer cs-tok", "Query call uses bearer");
  assertEq(result.events.length, 2, "2 detections emitted");
  const high = result.events.find(e => /PowerShell/.test(e.message ?? ""));
  const low  = result.events.find(e => /download/.test(e.message ?? ""));
  assertEq(high!.level, "error", "severity 80 → error");
  assertEq(low!.level, "info", "severity 30 → info");
  assertEq(high!.source, "crowdstrike_falcon", "source tag");
  assertEq(high!.sourceIp, "10.0.0.5", "device.local_ip → sourceIp");
  assertEq(result.cursor, "2024-06-04T02:10:00Z", "cursor advanced to latest");
}

// ── SentinelOne ─────────────────────────────────────────────────────────────
async function testSentinelOne(): Promise<void> {
  section("SentinelOne");
  resetRoutes();
  route(/^https:\/\/usea1\.sentinelone\.net\/api\/v2\.1\/threats/, () =>
    jsonResponse(200, { data: [
      // SentinelOne v2.1 carries the detection-time IP under agentDetectionInfo;
      // agentRealtimeInfo is current agent state and has no agentIpV4 (the parser
      // reads agentDetectionInfo — this mock previously used the wrong container).
      { threatInfo: { createdAt: "2024-06-04T03:00:00Z", threatName: "TrojanX", confidenceLevel: "malicious" },
        agentDetectionInfo: { agentIpV4: "10.0.0.7" } },
      { threatInfo: { createdAt: "2024-06-04T03:30:00Z", threatName: "AdwareY", confidenceLevel: "suspicious" },
        agentDetectionInfo: { agentIpV4: "10.0.0.8" } },
    ] }));
  const { pollSentinelOne } = await import("../server/edrCollectors");
  const result = await pollSentinelOne(mkCollector({
    platform: "sentinelone", apiToken: "s1-tok", lastEventCursor: "2024-06-04T02:00:00Z",
  }));
  assertEq(seenRequests[0].auth, "ApiToken s1-tok", "ApiToken auth header");
  assertEq(result.events.length, 2, "2 threats emitted");
  const malicious = result.events.find(e => /TrojanX/.test(e.message ?? ""));
  const suspicious = result.events.find(e => /AdwareY/.test(e.message ?? ""));
  assertEq(malicious!.level, "error", "malicious → error");
  assertEq(suspicious!.level, "warn", "suspicious → warn");
  assertEq(malicious!.sourceIp, "10.0.0.7", "agentIpV4 → sourceIp");
  assertEq(result.cursor, "2024-06-04T03:30:00Z", "cursor = latest createdAt");
}

// ── Microsoft Defender for Endpoint ─────────────────────────────────────────
async function testMsDefender(): Promise<void> {
  section("Microsoft Defender for Endpoint");
  resetRoutes();
  route(/^https:\/\/login\.microsoftonline\.com\/.*\/oauth2\/v2\.0\/token$/, () =>
    jsonResponse(200, { access_token: "mde-tok", expires_in: 3600 }));
  route(/^https:\/\/api\.securitycenter\.microsoft\.com\/api\/alerts/, () =>
    jsonResponse(200, { value: [
      { createdDateTime: "2024-06-04T04:00:00Z", title: "Lateral movement detected", severity: "High",
        evidence: [{ ipAddress: "10.0.0.9" }] },
      { createdDateTime: "2024-06-04T04:15:00Z", title: "Suspicious script", severity: "Medium",
        evidence: [{ ipAddress: "10.0.0.10" }] },
    ] }));
  const { pollMsDefender } = await import("../server/edrCollectors");
  const result = await pollMsDefender(mkCollector({
    platform: "ms_defender", extraConfig: { azureTenantId: "tnt-uuid" },
    lastEventCursor: "2024-06-04T03:00:00Z",
  }));
  assert(seenRequests[0].body!.includes("securitycenter.microsoft.com"), "Defender scope in token request");
  assertEq(seenRequests[1].auth, "Bearer mde-tok", "Alerts call uses bearer");
  assertEq(result.events.length, 2, "2 alerts emitted");
  const high = result.events.find(e => /Lateral/.test(e.message ?? ""));
  assertEq(high!.level, "error", "High → error");
  assertEq(high!.sourceIp, "10.0.0.9", "evidence[0].ipAddress → sourceIp");
}

// ── Okta System Log ─────────────────────────────────────────────────────────
async function testOkta(): Promise<void> {
  section("Okta System Log");
  resetRoutes();
  route(/^https:\/\/yourorg\.okta\.com\/api\/v1\/logs/, () =>
    jsonResponse(200, [
      { published: "2024-06-04T05:00:00Z", eventType: "user.authentication.auth_via_mfa",
        actor: { alternateId: "alice@corp.com" }, outcome: { result: "SUCCESS" }, displayMessage: "MFA pass",
        client: { ipAddress: "203.0.113.20" } },
      { published: "2024-06-04T05:05:00Z", eventType: "user.session.access_admin_app",
        actor: { alternateId: "alice@corp.com" }, outcome: { result: "FAILURE", reason: "Denied by policy" },
        displayMessage: "Admin access denied", client: { ipAddress: "203.0.113.21" } },
    ]));
  const { pollOkta } = await import("../server/edrCollectors");
  const result = await pollOkta(mkCollector({
    platform: "okta", baseUrl: "https://yourorg.okta.com", apiToken: "okta-tok",
    lastEventCursor: "2024-06-04T04:00:00Z",
  }));
  assertEq(seenRequests[0].auth, "SSWS okta-tok", "Okta SSWS auth");
  assertEq(result.events.length, 2, "2 events emitted");
  const fail = result.events.find(e => /Admin/.test(e.message ?? ""));
  assertEq(fail!.level, "warn", "FAILURE outcome → warn");
  assertEq(fail!.user, "alice@corp.com", "actor.alternateId → user");
  assertEq(fail!.sourceIp, "203.0.113.21", "client.ipAddress → sourceIp");
}

// ── GitHub Audit Log ────────────────────────────────────────────────────────
async function testGithubAudit(): Promise<void> {
  section("GitHub Audit Log");
  resetRoutes();
  route(/^https:\/\/api\.github\.com\/orgs\/.*\/audit-log/, () =>
    jsonResponse(200, [
      { "@timestamp": 1717470000000, action: "repo.access", actor: "alice", actor_ip: "203.0.113.30" },
      { "@timestamp": 1717470600000, action: "team.add_member", actor: "bob", actor_ip: "203.0.113.31" },
    ]));
  const { pollGithubAudit } = await import("../server/edrCollectors");
  const result = await pollGithubAudit(mkCollector({
    platform: "github_audit", apiToken: "gh-pat",
    extraConfig: { githubOrg: "acme" },
    lastEventCursor: "2024-06-04T05:00:00Z",
  }));
  assertEq(seenRequests[0].auth, "Bearer gh-pat", "GitHub PAT auth");
  assert(seenRequests[0].url.includes("/orgs/acme/audit-log"), "org substituted");
  assertEq(result.events.length, 2, "2 events emitted");
  assert(/repo\.access/.test(result.events[0].message ?? ""), "action surfaced in message");
}

// ── Cloudflare ──────────────────────────────────────────────────────────────
async function testCloudflare(): Promise<void> {
  section("Cloudflare");
  resetRoutes();
  // Cloudflare logs/received returns NDJSON
  const ndjson = [
    JSON.stringify({ EdgeStartTimestamp: "2024-06-04T06:00:00Z", FirewallMatchesActions: ["block"],
      ClientIP: "203.0.113.40", ClientRequestHTTPMethodName: "GET", ClientRequestPath: "/.env" }),
    JSON.stringify({ EdgeStartTimestamp: "2024-06-04T06:05:00Z", FirewallMatchesActions: ["managed_challenge"],
      ClientIP: "203.0.113.41", ClientRequestHTTPMethodName: "POST", ClientRequestPath: "/login" }),
  ].join("\n");
  route(/^https:\/\/api\.cloudflare\.com\/client\/v4\/zones\/.*\/logs\/received/, () =>
    new Response(ndjson, { status: 200, headers: { "Content-Type": "application/x-ndjson" } }));
  const { pollCloudflare } = await import("../server/edrCollectors");
  const result = await pollCloudflare(mkCollector({
    platform: "cloudflare", apiToken: "cf-tok", extraConfig: { zoneId: "zone-uuid" },
    lastEventCursor: "2024-06-04T05:30:00Z",
  }));
  assertEq(seenRequests[0].auth, "Bearer cf-tok", "Cloudflare bearer");
  assert(seenRequests[0].url.includes("/zones/zone-uuid/"), "zoneId substituted");
  assertEq(result.events.length, 2, "2 NDJSON events emitted");
  const blocked = result.events.find(e => /\.env/.test(e.message ?? ""));
  assertEq(blocked!.level, "warn", "block action → warn");
  assertEq(blocked!.sourceIp, "203.0.113.40", "ClientIP → sourceIp");
}

// ── Azure Entra ID (sign-ins) ───────────────────────────────────────────────
async function testAzureEntra(): Promise<void> {
  section("Azure Entra ID");
  resetRoutes();
  route(/^https:\/\/login\.microsoftonline\.com\/.*\/oauth2\/v2\.0\/token$/, () =>
    jsonResponse(200, { access_token: "graph-tok", expires_in: 3600 }));
  route(/^https:\/\/graph\.microsoft\.com\/v1\.0\/auditLogs\/signIns/, () =>
    jsonResponse(200, { value: [
      { createdDateTime: "2024-06-04T07:00:00Z", userPrincipalName: "alice@corp.com",
        appDisplayName: "Outlook", status: { errorCode: 0, failureReason: "" },
        ipAddress: "203.0.113.50" },
      { createdDateTime: "2024-06-04T07:30:00Z", userPrincipalName: "bob@corp.com",
        appDisplayName: "Teams", status: { errorCode: 50126, failureReason: "Invalid creds" },
        ipAddress: "203.0.113.51" },
    ] }));
  const { pollAzureEntra } = await import("../server/edrCollectors");
  const result = await pollAzureEntra(mkCollector({
    platform: "azure_entra", extraConfig: { azureTenantId: "tnt" },
    lastEventCursor: "2024-06-04T06:00:00Z",
  }));
  assert(seenRequests[0].body!.includes("graph.microsoft.com"), "Graph scope requested");
  assertEq(seenRequests[1].auth, "Bearer graph-tok", "signIns uses graph token");
  assertEq(result.events.length, 2, "2 sign-ins emitted");
  const failed = result.events.find(e => /bob/.test(e.user ?? ""));
  assertEq(failed!.level, "warn", "errorCode != 0 → warn");
  assertEq(failed!.sourceIp, "203.0.113.51", "ipAddress → sourceIp");
}

// ── GCP Audit Logs ──────────────────────────────────────────────────────────
async function testGcpAudit(): Promise<void> {
  section("GCP Cloud Audit Logs");
  resetRoutes();
  route("https://logging.googleapis.com/v2/entries:list", () =>
    jsonResponse(200, { entries: [
      { timestamp: "2024-06-04T08:00:00Z", severity: "ERROR",
        protoPayload: { methodName: "google.iam.SetIamPolicy", authenticationInfo: { principalEmail: "alice@corp.com" } } },
      { timestamp: "2024-06-04T08:15:00Z", severity: "INFO",
        protoPayload: { methodName: "storage.objects.get", authenticationInfo: { principalEmail: "bob@corp.com" } } },
    ] }));
  const { pollGcpAudit } = await import("../server/edrCollectors");
  const result = await pollGcpAudit(mkCollector({
    platform: "gcp_audit", apiToken: "ya29-token",
    extraConfig: { gcpProjectId: "my-proj" },
    lastEventCursor: "2024-06-04T07:00:00Z",
  }));
  assertEq(seenRequests[0].auth, "Bearer ya29-token", "GCP bearer");
  assert(seenRequests[0].body!.includes("my-proj"), "project filter in body");
  assertEq(result.events.length, 2, "2 entries emitted");
  const err = result.events.find(e => /SetIamPolicy/.test(e.message ?? ""));
  assertEq(err!.level, "error", "GCP ERROR severity → error");
  assertEq(err!.user, "alice@corp.com", "principalEmail → user");
}

// ── Palo Alto Cortex XDR ────────────────────────────────────────────────────
async function testPaloAlto(): Promise<void> {
  section("Palo Alto Cortex XDR");
  resetRoutes();
  route(/^https:\/\/api-fqdn\.xdr\.us\.paloaltonetworks\.com\/public_api\/v1\/alerts\/get_alerts_multi_events/, () =>
    jsonResponse(200, { reply: { alerts: [
      { alert_id: "a-100", creation_time: 1717480000000, severity: "high",
        description: "Lateral movement to DC", user_name: "alice", local_ip: "10.0.0.50" },
      { alert_id: "a-101", creation_time: 1717480300000, severity: "low",
        description: "User login from new device", user_name: "bob", local_ip: "10.0.0.51" },
    ] } }));
  const { pollPaloAlto } = await import("../server/edrCollectors");
  const result = await pollPaloAlto(mkCollector({
    platform: "palo_alto", baseUrl: "https://api-fqdn.xdr.us.paloaltonetworks.com",
    clientId: "42", apiToken: "xdr-api-key",
    lastEventCursor: "2024-06-04T07:00:00Z",
  }));
  // Cortex XDR uses x-xdr-auth-id and HMAC headers (no Authorization)
  const req = seenRequests[0];
  assert(req.url.includes("/alerts/get_alerts_multi_events"), "alerts endpoint hit");
  assertEq(result.events.length, 2, "2 alerts emitted");
  const high = result.events.find(e => /Lateral/.test(e.message ?? ""));
  assertEq(high!.level, "error", "high severity → error");
}

// ── Splunk ──────────────────────────────────────────────────────────────────
async function testSplunk(): Promise<void> {
  section("Splunk");
  resetRoutes();
  // Splunk uses exec_mode=oneshot → POST returns results directly (no
  // separate poll). Mock returns the results envelope on POST.
  route(/^https:\/\/splunk\.example\.com:8089\/services\/search\/jobs/, () =>
    jsonResponse(200, { results: [
      { _time: "2024-06-04T09:00:00Z", _raw: "alert: ssh brute force from 203.0.113.60",
        source: "ssh", sourcetype: "linux_secure", host: "bastion-01" },
    ] }));
  const { pollSplunk } = await import("../server/edrCollectors");
  const result = await pollSplunk(mkCollector({
    platform: "splunk", baseUrl: "https://splunk.example.com:8089", apiToken: "splunk-tok",
    extraConfig: { splunk_search: "search index=security | head 10" },
    lastEventCursor: "2024-06-04T08:00:00Z",
  }));
  assertEq(seenRequests[0].auth, "Bearer splunk-tok", "Splunk bearer");
  assert(result.events.length >= 1, "at least 1 result event emitted");
}

// ── Carbon Black ────────────────────────────────────────────────────────────
async function testCarbonBlack(): Promise<void> {
  section("VMware Carbon Black");
  resetRoutes();
  route(/^https:\/\/defense\.conferdeploy\.net\/appservices\/v6\/orgs\/.*\/alerts\/_search/, () =>
    jsonResponse(200, { results: [
      { id: "cb-1", create_time: "2024-06-04T10:00:00Z", severity: 8, reason: "Malware blocked",
        device_external_ip: "203.0.113.70", device_username: "alice" },
      { id: "cb-2", create_time: "2024-06-04T10:30:00Z", severity: 3, reason: "Policy violation",
        device_external_ip: "203.0.113.71", device_username: "bob" },
    ] }));
  const { pollCarbonBlack } = await import("../server/edrCollectors");
  const result = await pollCarbonBlack(mkCollector({
    platform: "carbon_black", baseUrl: "https://defense.conferdeploy.net",
    clientId: "ORG-KEY-XYZ", apiToken: "API-ID/API-SECRET",
    lastEventCursor: "2024-06-04T09:00:00Z",
  }));
  // CB uses X-Auth-Token: ${apiToken}/${orgKey} format
  assert(seenRequests[0].url.includes("/orgs/ORG-KEY-XYZ/"), "org key in URL");
  assertEq(result.events.length, 2, "2 alerts emitted");
}

// ── Elastic / Elasticsearch ─────────────────────────────────────────────────
async function testElastic(): Promise<void> {
  section("Elasticsearch / Elastic");
  resetRoutes();
  route(/^https:\/\/elastic\.test:9200\/logs-\*\/_search/, () =>
    jsonResponse(200, { hits: { hits: [
      { _source: { "@timestamp": "2024-06-04T11:00:00Z", message: "auth failure on db-01",
        "event.category": "authentication", "source.ip": "203.0.113.80", log: { level: "warn" } } },
      { _source: { "@timestamp": "2024-06-04T11:15:00Z", message: "scheduled job ok",
        "event.category": "scheduler", "source.ip": "10.0.0.20", log: { level: "info" } } },
    ] } }));
  const { pollElastic } = await import("../server/edrCollectors");
  const result = await pollElastic(mkCollector({
    platform: "elastic", baseUrl: "https://elastic.test:9200", apiToken: "es-api-key",
    extraConfig: { elasticIndex: "logs-*" },
    lastEventCursor: "2024-06-04T10:00:00Z",
  }));
  assertEq(seenRequests[0].auth, "ApiKey es-api-key", "Elastic ApiKey auth");
  assertEq(result.events.length, 2, "2 hits emitted");
  const warn = result.events.find(e => /auth failure/.test(e.message ?? ""));
  assertEq(warn!.level, "warn", "log.level warn → warn");
  assertEq(warn!.sourceIp, "203.0.113.80", "source.ip → sourceIp");
}

// ── Duo Security ────────────────────────────────────────────────────────────
async function testDuo(): Promise<void> {
  section("Duo Security");
  resetRoutes();
  // Duo uses HMAC-SHA1 signing; we just verify the request shape and
  // that path/host are correct, not the signature itself (the poller
  // computes it internally).
  route(/^https:\/\/api-test\.duosecurity\.com\/admin\/v2\/logs\/authentication/, () =>
    jsonResponse(200, { stat: "OK", response: { authlogs: [
      { isotimestamp: "2024-06-04T12:00:00Z", result: "success", factor: "duo_push",
        user: { name: "alice" }, access_device: { ip: "203.0.113.90" }, reason: "" },
      { isotimestamp: "2024-06-04T12:05:00Z", result: "denied", factor: "duo_push",
        user: { name: "bob" }, access_device: { ip: "203.0.113.91" }, reason: "User denied" },
    ] } }));
  const { pollDuo } = await import("../server/edrCollectors");
  const result = await pollDuo(mkCollector({
    platform: "duo", baseUrl: "https://api-test.duosecurity.com",
    clientId: "DI-IKEY-XXXX", clientSecret: "SKEY-XXXX",
    lastEventCursor: "2024-06-04T11:00:00Z",
  }));
  assert(/\/admin\/v2\/logs\/authentication/.test(seenRequests[0].url), "Duo auth log endpoint hit");
  assertEq(result.events.length, 2, "2 auth events emitted");
  const denied = result.events.find(e => /User denied/.test(e.message ?? "") || e.action === "denied");
  assertEq(denied!.level, "warn", "denied → warn");
}

// ── Run ─────────────────────────────────────────────────────────────────────
async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════");
  console.log("  EDR Collectors — Mock vendor responses");
  console.log("═══════════════════════════════════════════════════");

  await installFetchMock();
  try {
    await testCiscoUmbrella();
    await testM365Audit();
    await testMsSentinel();
    await testCrowdStrike();
    await testSentinelOne();
    await testMsDefender();
    await testOkta();
    await testGithubAudit();
    await testCloudflare();
    await testAzureEntra();
    await testGcpAudit();
    await testPaloAlto();
    await testSplunk();
    await testCarbonBlack();
    await testElastic();
    await testDuo();
    await testConnectivityFailures();
  } finally {
    uninstallFetchMock();
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failures.length > 0) {
    console.log("\nFailures:");
    failures.forEach(f => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ All mock tests passed");
}

main().catch(err => {
  console.error("crash:", err);
  process.exit(2);
});
