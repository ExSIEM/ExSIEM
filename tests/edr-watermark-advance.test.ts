/**
 * Zero-loss watermark advance for the cursor-by-max EDR pollers
 * (server/edrCollectors.ts `advanceWatermark` + its poll call sites).
 *
 * Regression guard for two watermark-loss defects the old
 *   `const t = raw ?? new Date().toISOString(); if (t > cursor) cursor = t`
 * idiom carried — both in the "watermark advances past un-fetched data" class:
 *
 *  1. A MISSING/undefined per-event timestamp fell back to now(), so a
 *     timestamp-less vendor record became the page MAX and the watermark leapt
 *     to ~now — every real event between the old cursor and now was silently
 *     skipped on the next poll (filter is `<field> > cursor`). Verified against
 *     GCP audit (LogEntry.timestamp is optional).
 *  2. String `>` is LEXICOGRAPHIC: a genuinely-newer event whose ISO form differs
 *     from the cursor's (fractional seconds, or a numeric UTC offset vs `Z`) sorts
 *     BELOW the cursor and never advances it. Verified against Duo (isotimestamp
 *     carries microseconds + a "-04:00" offset).
 *
 * Run:  npx tsx tests/edr-watermark-advance.test.ts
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

// ── fetch seam (same approach as edr-collectors-mock.test.ts) ─────────────────
const routes: Array<{ match: (u: string) => boolean; body: any; contentType?: string }> = [];
function route(prefixOrRe: string | RegExp, body: any, contentType = "application/json"): void {
  routes.push({ match: (u) => typeof prefixOrRe === "string" ? u.startsWith(prefixOrRe) : prefixOrRe.test(u), body, contentType });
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
        const res = new Response(payload, { status: 200, headers: { "Content-Type": r.contentType! } });
        return { ok: true, status: 200, statusText: "OK", json: async () => JSON.parse(payload), text: async () => payload, headers: { get: (n: string) => res.headers.get(n) } };
      }
    }
    throw new Error(`unmocked fetch: ${url}`);
  }) as any);
}

function mkCollector(over: any): any {
  return {
    id: "wm-test", tenantId: "t1", name: "wm", platform: "gcp_audit", baseUrl: null,
    clientId: "ci", clientSecret: "cs", apiToken: "tok", extraConfig: {}, enabled: true,
    pollInterval: 120, lastPolledAt: null, lastEventCursor: null, lastError: null,
    eventsCollected: 0, createdAt: new Date(), ...over,
  };
}

// ── 1. Pure helper contract ───────────────────────────────────────────────────
async function testHelper(): Promise<void> {
  section("advanceWatermark() — pure contract");
  const { advanceWatermark } = await import("../server/edrCollectors");
  const CUR = "2024-06-04T07:00:00.000Z";

  // Missing / invalid rawTs must NEVER advance (zero-loss: re-fetch, never skip).
  assertEq(advanceWatermark(CUR, undefined), CUR, "undefined → hold");
  assertEq(advanceWatermark(CUR, null), CUR, "null → hold");
  assertEq(advanceWatermark(CUR, ""), CUR, "empty string → hold");
  assertEq(advanceWatermark(CUR, "not-a-date"), CUR, "unparseable → hold");
  assertEq(advanceWatermark(CUR, 12345 as any), CUR, "non-string → hold (call sites pass strings)");

  // Valid newer advances, storing the vendor string VERBATIM (cursors round-trip).
  assertEq(advanceWatermark(CUR, "2024-06-04T08:00:00.000Z"), "2024-06-04T08:00:00.000Z", "newer → advance verbatim");
  // Valid older / equal holds.
  assertEq(advanceWatermark(CUR, "2024-06-04T06:00:00.000Z"), CUR, "older → hold");
  assertEq(advanceWatermark(CUR, CUR), CUR, "equal → hold");

  // Lexicographic-break: a numeric-offset ISO that is chronologically NEWER but
  // sorts BELOW the `Z` cursor as a string. Must still advance (numeric compare).
  const off = "2024-06-04T04:00:01.000000-04:00"; // = 08:00:01Z, one second after CUR+1h... > CUR
  assert(off < CUR, "sanity: offset form sorts lexicographically below the Z cursor");
  assert(Date.parse(off) > Date.parse(CUR), "sanity: offset form is chronologically newer");
  assertEq(advanceWatermark(CUR, off), off, "offset-form newer event advances despite lexicographic order");

  // Unparseable current → take the valid incoming ts.
  assertEq(advanceWatermark("garbage", "2024-06-04T08:00:00.000Z"), "2024-06-04T08:00:00.000Z", "bad current → adopt valid ts");
}

// ── 2. GCP reachability: a timestamp-less entry must not jump the cursor to now ─
async function testGcpMissingTimestamp(): Promise<void> {
  section("GCP audit — missing LogEntry.timestamp does not skip the backlog");
  resetRoutes();
  route("https://logging.googleapis.com/v2/entries:list", {
    entries: [
      { timestamp: "2024-06-04T08:00:00Z", severity: "INFO", protoPayload: { methodName: "storage.objects.get", authenticationInfo: { principalEmail: "a@corp.com" } } },
      // No `timestamp` — LogEntry.timestamp is optional. Old code → ts=now → watermark leaps to ~now.
      { severity: "INFO", protoPayload: { methodName: "iam.roles.get", authenticationInfo: { principalEmail: "b@corp.com" } } },
    ],
  });
  const { pollGcpAudit } = await import("../server/edrCollectors");
  const result = await pollGcpAudit(mkCollector({
    platform: "gcp_audit", extraConfig: { gcpProjectId: "proj" }, lastEventCursor: "2024-06-04T07:00:00Z",
  }));
  assertEq(result.events.length, 2, "both entries still emitted");
  assertEq(result.cursor, "2024-06-04T08:00:00Z", "cursor = the one VALID timestamp, NOT now()");
  assert(Date.parse(result.cursor) < Date.parse("2025-01-01T00:00:00Z"), "cursor did not leap to wall-clock now");
}

// ── 3. Duo offset-format newer event advances the cursor ──────────────────────
async function testDuoOffsetFormat(): Promise<void> {
  section("Duo — microsecond/offset isotimestamp advances past a Z cursor");
  resetRoutes();
  route(/\/admin\/v2\/logs\/authentication/, {
    stat: "OK",
    response: { authlogs: [
      // 08:00:06 -04:00 == 12:00:06Z, one second AFTER the 12:00:05Z cursor, but
      // lexicographically "…08:00:06…" < "…12:00:05Z".
      { isotimestamp: "2024-06-04T08:00:06.000000-04:00", result: "success", factor: "duo_push", user: { name: "alice" }, access_device: { ip: "203.0.113.9" } },
    ] },
  });
  const { pollDuo } = await import("../server/edrCollectors");
  const cursorIn = "2024-06-04T12:00:05Z";
  const result = await pollDuo(mkCollector({
    platform: "duo", baseUrl: "https://api-x.duosecurity.com", clientId: "ik", clientSecret: "sk", lastEventCursor: cursorIn,
  }));
  assertEq(result.events.length, 1, "1 auth event emitted");
  assert(result.cursor !== cursorIn, "cursor advanced (did not stall on the lexicographically-smaller newer event)");
  assertEq(Date.parse(result.cursor), Date.parse("2024-06-04T08:00:06.000000-04:00"), "cursor = the newer event instant");
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════");
  console.log("  EDR watermark advance — zero-loss regression");
  console.log("═══════════════════════════════════════════════════");
  await installFetchMock();
  try {
    await testHelper();
    await testGcpMissingTimestamp();
    await testDuoOffsetFormat();
  } finally {
    mod?.__setEdrFetchForTests(null);
  }
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failures.length > 0) { console.log("\nFailures:"); failures.forEach(f => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ Watermark never advances on a missing/invalid ts; numeric compare is format-agnostic.");
}
main().catch(err => { console.error("crash:", err); process.exit(2); });
