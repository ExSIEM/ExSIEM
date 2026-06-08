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

function installFetchMock(): void {
  globalThis.fetch = (async (input: any, init?: RequestInit) => {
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
  }) as typeof fetch;
}
function uninstallFetchMock(): void {
  globalThis.fetch = originalFetch;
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

// ── Run ─────────────────────────────────────────────────────────────────────
async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════");
  console.log("  EDR Collectors — Mock vendor responses");
  console.log("═══════════════════════════════════════════════════");

  installFetchMock();
  try {
    await testCiscoUmbrella();
    await testM365Audit();
    await testMsSentinel();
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
