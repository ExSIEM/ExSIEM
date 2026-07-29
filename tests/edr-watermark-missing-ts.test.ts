/**
 * Regression: three EDR pollers (github_audit, palo_alto, cisco_umbrella) were
 * left on the OLD now()-fallback watermark idiom after the rest of the file was
 * converted to the zero-loss `advanceWatermark`. In each, a single event with a
 * MISSING/invalid timestamp fell back to now() and became the page maximum, so
 * the cursor leapt to wall-clock and every real event between the old cursor and
 * now was silently SKIPPED on the next poll (the vendor filter is `<ts> > cursor`).
 *
 * These tests drive the real pollers with a crafted vendor page that contains one
 * valid-timestamp event and one timestamp-less event, and assert the returned
 * cursor equals the VALID event instant — not wall-clock now.
 *
 * Revert-fails: on the pre-fix code the cursor equals ~now (a 2025+ instant),
 * failing the `cursor === valid event instant` and `cursor < 2025` assertions.
 *
 * Run:  npx tsx tests/edr-watermark-missing-ts.test.ts
 */

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function assert(cond: any, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
function assertEq<T>(actual: T, expected: T, msg: string): void {
  const ok = JSON.stringify(actual) === JSON.stringify(expected);
  if (ok) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(`${msg} (expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)})`); console.log(`  ❌ ${msg} (expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)})`); }
}
function section(n: string): void { console.log(`\n── ${n} ──`); }

// ── fetch seam ────────────────────────────────────────────────────────────────
const routes: Array<{ match: (u: string) => boolean; body: any }> = [];
function route(prefixOrRe: string | RegExp, body: any): void {
  routes.push({ match: (u) => typeof prefixOrRe === "string" ? u.startsWith(prefixOrRe) : prefixOrRe.test(u), body });
}
function resetRoutes(): void { routes.length = 0; }

let mod: typeof import("../server/edrCollectors") | null = null;
async function installFetchMock(): Promise<void> {
  mod = mod ?? await import("../server/edrCollectors");
  mod.__setEdrFetchForTests((async (input: any) => {
    const url = String(input);
    for (const r of routes) {
      if (r.match(url)) {
        const payload = typeof r.body === "string" ? r.body : JSON.stringify(r.body);
        return { ok: true, status: 200, statusText: "OK", json: async () => JSON.parse(payload), text: async () => payload, headers: { get: () => null } };
      }
    }
    throw new Error(`unmocked fetch: ${url}`);
  }) as any);
}

function mkCollector(over: any): any {
  return {
    id: "mt-test", tenantId: "t1", name: "mt", platform: "github_audit", baseUrl: null,
    clientId: "ci", clientSecret: "cs", apiToken: "tok", extraConfig: {}, enabled: true,
    pollInterval: 120, lastPolledAt: null, lastEventCursor: null, lastError: null,
    eventsCollected: 0, createdAt: new Date(), ...over,
  };
}

// A valid instant WELL in the past so "leaped to now" is unambiguous.
const VALID_ISO = "2024-06-04T09:00:00.000Z";
const VALID_MS  = Date.parse(VALID_ISO);
const NOT_LEAPED = (cursorMs: number) => cursorMs < Date.parse("2025-01-01T00:00:00Z");

async function testGithubAudit(): Promise<void> {
  section("GitHub audit — a @timestamp-less entry must not jump the cursor to now");
  resetRoutes();
  // GitHub audit-log returns a bare array; @timestamp is epoch ms.
  route(/\/audit-log/, [
    { action: "repo.create", actor: "alice", actor_ip: "203.0.113.1", "@timestamp": VALID_MS },
    { action: "org.update",  actor: "bob",   actor_ip: "203.0.113.2" }, // NO @timestamp
  ]);
  const { pollGithubAudit } = await import("../server/edrCollectors");
  const result = await pollGithubAudit(mkCollector({
    platform: "github_audit", apiToken: "gh-pat",
    extraConfig: { githubOrg: "acme" }, lastEventCursor: "2024-06-04T07:00:00.000Z",
  }));
  assertEq(result.events.length, 2, "both entries still emitted");
  assertEq(Date.parse(result.cursor), VALID_MS, "cursor = the VALID event instant, not now()");
  assert(NOT_LEAPED(Date.parse(result.cursor)), "cursor did not leap to wall-clock now");
}

async function testPaloAlto(): Promise<void> {
  section("Palo Alto XDR — a creation_time-less alert must not jump the cursor to now");
  resetRoutes();
  route(/\/public_api\/v1\/alerts\/get_alerts_multi_events/, {
    reply: { alerts: [
      { alert_name: "Malware", severity: "high", description: "d1", creation_time: VALID_MS, host_ip: "10.1.1.1" },
      { alert_name: "Recon",   severity: "low",  description: "d2" }, // NO creation_time
    ] },
  });
  const { pollPaloAlto } = await import("../server/edrCollectors");
  const result = await pollPaloAlto(mkCollector({
    platform: "palo_alto", baseUrl: "https://api-fqdn.xdr.us.paloaltonetworks.com",
    apiToken: "k", clientId: "kid", lastEventCursor: "2024-06-04T07:00:00.000Z",
  }));
  assertEq(result.events.length, 2, "both alerts still emitted");
  assertEq(Date.parse(result.cursor), VALID_MS, "cursor = the VALID alert instant, not now()");
  assert(NOT_LEAPED(Date.parse(result.cursor)), "cursor did not leap to wall-clock now");
}

async function testCiscoUmbrella(): Promise<void> {
  section("Cisco Umbrella — a timestamp-less activity record must not jump the cursor to now");
  resetRoutes();
  route("https://api.umbrella.com/auth/v2/token", { access_token: "ut", token_type: "Bearer", expires_in: 3600 });
  route("https://reports.api.umbrella.com/v2/organizations/", {
    data: [
      { timestamp: VALID_MS, verdict: "blocked", domain: "bad.example", internalip: "10.0.0.5", identities: [{ label: "a@corp" }] },
      { verdict: "allowed", domain: "good.example", internalip: "10.0.0.6", identities: [{ label: "b@corp" }] }, // NO timestamp
    ],
  });
  const { pollCiscoUmbrella } = await import("../server/edrCollectors");
  const result = await pollCiscoUmbrella(mkCollector({
    platform: "cisco_umbrella", extraConfig: { umbrella_org_id: "9999" },
    lastEventCursor: "2024-06-04T07:00:00.000Z",
  }));
  assertEq(result.events.length, 2, "both activity records still emitted");
  assertEq(Date.parse(result.cursor), VALID_MS, "cursor = the VALID record instant, not now()");
  assert(NOT_LEAPED(Date.parse(result.cursor)), "cursor did not leap to wall-clock now");
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════");
  console.log("  EDR watermark — missing-timestamp must not skip backlog");
  console.log("═══════════════════════════════════════════════════");
  await installFetchMock();
  try {
    await testGithubAudit();
    await testPaloAlto();
    await testCiscoUmbrella();
  } finally {
    mod?.__setEdrFetchForTests(null);
  }
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failures.length > 0) { console.log("\nFailures:"); failures.forEach(f => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ github_audit / palo_alto / cisco_umbrella hold the watermark on a missing ts.");
}
main().catch(err => { console.error("crash:", err); process.exit(2); });
