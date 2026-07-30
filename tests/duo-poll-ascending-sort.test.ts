/**
 * Regression: Duo auth-log poller MUST request ascending (ts:asc) order.
 *
 * Duo's Admin API /admin/v2/logs/authentication DEFAULTS to sort=ts:desc
 * (NEWEST-first) and the poller caps each poll at limit=1000. If the poller
 * does not force ascending order, a window holding >1000 auth events returns
 * only the newest 1000; the watermark (advanceWatermark → max isotimestamp)
 * then leaps to ~now and the next poll's `mintime` skips every older,
 * un-returned event — permanent silent loss of Duo MFA/auth evidence.
 *
 * Every sibling poller with a page cap forces ascending order so the cap
 * drains safely; Duo must too. This test asserts the outgoing Duo request
 * carries sort=ts:asc (percent-encoded ts%3Aasc, matching Duo's signed
 * canonical param encoding) AND that the signed canonical string and the URL
 * agree on the param set (a mismatch would 401 and ingest nothing).
 *
 * Fails-on-revert: drop `&sort=ts%3Aasc` from pollDuo's `params` and the
 * ascending-sort assertion fails.
 *
 * Run:  npx tsx tests/duo-poll-ascending-sort.test.ts
 * No DB / network — uses the module's __setEdrFetchForTests seam.
 */
import crypto from "crypto";

// edrCollectors imports ./db (validates DATABASE_URL) and security (validates
// SESSION_SECRET / FIELD_ENCRYPTION_KEY) at module load. Provide inert but
// HIGH-ENTROPY values (literal "test" is rejected by the secret validator).
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = crypto.randomBytes(32).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = crypto.randomBytes(32).toString("hex");

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: any, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else      { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}

function mkCollector(over: any): any {
  return {
    id: "duo-test", tenantId: "tenant-1", name: "duo", platform: "duo",
    baseUrl: null, clientId: "DI-IKEY", clientSecret: "SKEY", apiToken: null,
    extraConfig: {}, enabled: true, pollInterval: 120, lastPolledAt: null,
    lastEventCursor: null, lastError: null, eventsCollected: 0, createdAt: new Date(),
    ...over,
  };
}

async function main(): Promise<void> {
  console.log("\n── Duo poller: ascending sort (page-cap drain) ──");
  const mod = await import("../server/edrCollectors");

  const seen: Array<{ url: string }> = [];
  mod.__setEdrFetchForTests((async (input: any) => {
    const url = typeof input === "string" ? input : (input?.url ?? String(input));
    seen.push({ url });
    // Canned Duo v2 authentication-log envelope (two events).
    return new Response(JSON.stringify({
      stat: "OK",
      response: {
        authlogs: [
          { isotimestamp: "2024-06-04T12:00:00.000000-00:00", result: "success",
            factor: "duo_push", user: { name: "alice" }, access_device: { ip: "203.0.113.90" } },
          { isotimestamp: "2024-06-04T12:05:00.000000-00:00", result: "denied",
            factor: "duo_push", user: { name: "bob" }, access_device: { ip: "203.0.113.91" } },
        ],
      },
    }), { status: 200, headers: { "Content-Type": "application/json" } }) as any;
  }) as any);

  try {
    const c = mkCollector({
      baseUrl: "https://api-test.duosecurity.com",
      lastEventCursor: "2024-06-04T11:00:00Z",
    });
    const result = await mod.pollDuo(c);

    assert(seen.length === 1, "exactly one Duo request issued");
    const url = seen[0]?.url ?? "";

    // Core assertion: the poll must request ascending order so the limit=1000
    // page cap returns the OLDEST 1000 (drains) instead of Duo's ts:desc default
    // (newest 1000 → watermark leaps past un-returned older events → silent loss).
    const hasAsc = /[?&]sort=ts%3Aasc(?:&|$)/i.test(url) || /[?&]sort=ts:asc(?:&|$)/i.test(url);
    assert(hasAsc, `Duo request forces ascending sort (sort=ts:asc) — got query: ${url.split("?")[1] ?? "(none)"}`);

    // Duo signs the params string and re-derives it server-side; the URL query
    // must be alphabetically ordered by key (limit < mintime < sort) or the HMAC
    // fails (401 → nothing ingested). Verify the ordering the signer relies on.
    const q = url.split("?")[1] ?? "";
    const keys = q.split("&").map((kv) => kv.split("=")[0]);
    const sortedKeys = [...keys].sort();
    assert(JSON.stringify(keys) === JSON.stringify(sortedKeys),
      `signed params are alphabetically ordered (${keys.join(",")})`);

    // Sanity: mapping still works (poll didn't regress otherwise).
    assert(result.events.length === 2, "2 Duo auth events emitted");
    assert(result.events.find((e: any) => e.action === "denied")?.level === "warn",
      "denied → warn (mapping intact)");
    // Cursor advanced to the max isotimestamp of the returned page.
    assert(new Date(result.cursor).getTime() >= new Date("2024-06-04T12:05:00Z").getTime(),
      "cursor advanced to latest event timestamp");
  } finally {
    mod.__setEdrFetchForTests(null);
  }

  console.log(`\n  ${passed} passed, ${failed} failed`);
  if (failed > 0) {
    console.log("\nFailures:");
    failures.forEach((f) => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("✅ Duo ascending-sort regression passed");
}

main().catch((err) => { console.error("crash:", err); process.exit(2); });
