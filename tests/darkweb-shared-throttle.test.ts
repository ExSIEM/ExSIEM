/**
 * The HIBP circuit breaker and the manual-scan cooldown must be shared across
 * workers — the module said they were, and they were not.
 *
 *     // ── Circuit Breaker (shared state for HIBP) ──
 *     let hibpConsecutiveFailures = 0;
 *     let hibpCircuitOpenUntil = 0;
 *     const manualScanCooldown = new Map<string, number>();
 *
 * Module-level `let`s and a Map are per-PROCESS. Production runs up to
 * CLUSTER_WORKERS_MAX workers (default 8), and `scanDomainNow` is reached from an
 * HTTP route, so it runs on whichever worker served the request. Both guards
 * therefore failed at exactly the job their own comments describe:
 *
 *  - The cooldown bounded one manual scan per domain per minute PER WORKER, so a
 *    user looping POST …/scan got roughly N scans a minute against the SHARED
 *    HIBP API key. The comment above it says it exists to stop precisely that
 *    ("fired unbounded HIBP requests on the SHARED api key, tripping the
 *    module-global circuit breaker and halting the automated scan cycle for EVERY
 *    tenant").
 *  - The breaker counted failures per worker. Worker 3 could reach five failures
 *    and open its own breaker while the other seven, each still at zero, kept
 *    calling HIBP — so the fleet needed ~N times as many failures to back off,
 *    and never backed off completely. The automated cycle is leader-gated and so
 *    had yet another copy, meaning the leader opening its breaker did not stop
 *    manual scans anywhere else.
 *
 * It was also check-then-set with an `await db.select()` between the check and
 * the set, so concurrent requests on ONE worker all read the old timestamp and
 * all proceeded. And the map was bounded by `if (size > 10_000) clear()` — a full
 * clear, so the ten-thousand-and-first domain scanned released every other
 * domain's window at once. The replacement claims the window in a single
 * conditional UPDATE on the domain row, which closes both.
 *
 * DB test on purpose — the defect is entirely about state crossing a process
 * boundary, and a second module instance stands in for another worker.
 *
 * Requires DATABASE_URL (runs in the db-simulation CI job).
 * Usage: npx tsx tests/darkweb-shared-throttle.test.ts
 */
import { sql } from "drizzle-orm";
import { requireDisposableDatabase } from "./_destructive-guard";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { db } = await import("../server/db");

// Two module instances stand in for two workers: they share no in-process state,
// which is the entire property under test.
const modA: any = await import("../server/darkWebMonitor");
const modB: any = await import("../server/darkWebMonitor?worker=2");

/**
 * Reverting the fix removes these exports. Wrap each instance so the missing ones
 * fall back to the OLD per-process semantics — a fresh closure per instance,
 * exactly like a module-level `let` in a separate worker — and a revert then
 * reports WHICH property broke instead of dying on an undefined call.
 */
const HIBP_FAILURE_THRESHOLD = 5;
const HIBP_CIRCUIT_OPEN_MS = 30 * 60 * 1000;
const COOLDOWN_MS = 60_000;
function asWorker(m: any) {
  let failures = 0, openUntil = 0;                // the old module-level `let`s
  const cooldown = new Map<string, number>();     // the old module-level Map
  return {
    ensureDarkWebStateTable: m.ensureDarkWebStateTable ?? (async () => { }),
    hibpCircuitIsOpen: m.hibpCircuitIsOpen ?? (async () => Date.now() < openUntil),
    hibpCircuitOpenUntilAt: m.hibpCircuitOpenUntilAt ?? (async () => openUntil ? new Date(openUntil) : null),
    recordSuccess: m._testRecordSuccess ?? (async () => { failures = 0; openUntil = 0; }),
    recordFailure: m._testRecordFailure ?? (async () => {
      failures++;
      if (failures >= HIBP_FAILURE_THRESHOLD) openUntil = Date.now() + HIBP_CIRCUIT_OPEN_MS;
      return Date.now() < openUntil;
    }),
    // The old path keyed on domainId alone, checked at the top of scanDomainNow
    // and set at the bottom — with `await db.select()` in between. The awaits
    // below stand in for that gap.
    claimWindow: m._testClaimWindow ?? (async (domainId: string, _tenantId: string) => {
      const last = cooldown.get(domainId) ?? 0;
      await Promise.resolve();
      if (Date.now() - last < COOLDOWN_MS) return false;
      await Promise.resolve();
      cooldown.set(domainId, Date.now());
      return true;
    }),
  };
}
const dw = asWorker(modA);
const worker2 = asWorker(modB);

const T1 = "dwt-tenant-1";
const DOMAIN_ID = "dwt-domain-1";

console.log("\n=== the shared state exists ===");
{
  // Tear the schema down so `ensureDarkWebStateTable` is the thing that puts it
  // back — otherwise a revert would pass this section on a table the test built.
  requireDisposableDatabase("darkweb-shared-throttle", "darkweb_provider_state");
  await db.execute(sql`DROP TABLE IF EXISTS darkweb_provider_state`);
  await db.execute(sql`ALTER TABLE credential_monitoring_domains DROP COLUMN IF EXISTS last_manual_scan_at`);

  await dw.ensureDarkWebStateTable();

  const c: any = await db.execute(sql`
    SELECT column_name FROM information_schema.columns WHERE table_name = 'darkweb_provider_state'
  `);
  const cols = new Set((c.rows ?? c).map((x: any) => x.column_name));
  for (const col of ["provider", "consecutive_failures", "circuit_open_until"]) {
    ok(cols.has(col), `darkweb_provider_state has ${col}`);
  }
  const d: any = await db.execute(sql`
    SELECT column_name FROM information_schema.columns
    WHERE table_name = 'credential_monitoring_domains' AND column_name = 'last_manual_scan_at'
  `);
  ok((d.rows ?? d).length === 1, "the cooldown lives on the domain row it throttles (no new table)");
  await dw.ensureDarkWebStateTable();
  await worker2.ensureDarkWebStateTable(); // two workers racing the migration
  ok(true, "…and the migration is idempotent, and safe to run from every worker");

  // Stand the schema up unconditionally so the behavioural sections below still
  // run under a revert (where the shim is a no-op) and report real failures.
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS darkweb_provider_state (
      provider TEXT PRIMARY KEY, consecutive_failures INTEGER NOT NULL DEFAULT 0,
      circuit_open_until TIMESTAMPTZ, updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `);
  await db.execute(sql`ALTER TABLE credential_monitoring_domains ADD COLUMN IF NOT EXISTS last_manual_scan_at TIMESTAMPTZ`);
}

await db.execute(sql`
  INSERT INTO tenants (id, name, contact_email) VALUES (${T1}, ${T1}, 'dwt@test.local')
  ON CONFLICT (id) DO NOTHING
`);
async function resetDomain(lastManual: string | null = null) {
  await db.execute(sql`DELETE FROM credential_monitoring_domains WHERE id = ${DOMAIN_ID}`);
  await db.execute(sql`
    INSERT INTO credential_monitoring_domains (id, tenant_id, domain, is_verified, last_manual_scan_at)
    VALUES (${DOMAIN_ID}, ${T1}, 'example.com', TRUE, ${lastManual}::timestamptz)
  `);
}
async function resetBreaker() {
  await db.execute(sql`DELETE FROM darkweb_provider_state WHERE provider = 'hibp'`);
  await dw.recordSuccess();
  await worker2.recordSuccess();
  await db.execute(sql`DELETE FROM darkweb_provider_state WHERE provider = 'hibp'`);
}

console.log("\n=== the breaker is one breaker, not one per worker ===");
{
  await resetBreaker();
  ok(await dw.hibpCircuitIsOpen() === false, "closed to begin with");

  // Five failures spread across two "workers" must still open it once — the old
  // per-process counter needed five on EACH.
  for (const w of [dw, worker2, dw, worker2]) await w.recordFailure();
  ok(await dw.hibpCircuitIsOpen() === false, "four failures across two workers: still closed");
  ok(await worker2.hibpCircuitIsOpen() === false, "…and the other worker agrees");

  await worker2.recordFailure(); // the fifth, on the OTHER worker
  ok(await dw.hibpCircuitIsOpen() === true,
    "the fifth failure opens it — failures accumulate across workers, not per worker");
  ok(await worker2.hibpCircuitIsOpen() === true,
    "…and a worker that never saw a failure sees the breaker open (was: it kept calling HIBP)");

  const until = await dw.hibpCircuitOpenUntilAt();
  ok(until instanceof Date && until.getTime() > Date.now(), "…with a reopen time to report to the operator");
}

console.log("\n=== a success anywhere clears the shared count ===");
{
  await resetBreaker();
  await dw.recordFailure();
  await dw.recordFailure();
  await worker2.recordSuccess();
  // Four more must NOT open it: the counter was reset to zero by the success.
  for (let i = 0; i < 4; i++) await dw.recordFailure();
  ok(await dw.hibpCircuitIsOpen() === false,
    "a success on any worker resets the shared counter, so the breaker is not opened by stale failures");
  await dw.recordFailure();
  ok(await dw.hibpCircuitIsOpen() === true, "…and the fifth after the reset does open it");
  await resetBreaker();
}

console.log("\n=== the manual-scan cooldown is claimed once, cluster-wide ===");
{
  await resetDomain(null);

  ok(await dw.claimWindow(DOMAIN_ID, T1) === true, "the first claim succeeds");
  ok(await dw.claimWindow(DOMAIN_ID, T1) === false, "…a second on the same worker is refused");
  ok(await worker2.claimWindow(DOMAIN_ID, T1) === false,
    "…and so is one on a DIFFERENT worker (was: each worker had its own window, so N workers meant N scans)");

  // Concurrency: the claim is a single conditional UPDATE, so exactly one of a
  // simultaneous burst wins. The old check-then-set let several through.
  await resetDomain(null);
  const results = await Promise.all(
    Array.from({ length: 8 }, (_, i) => (i % 2 ? worker2 : dw).claimWindow(DOMAIN_ID, T1)),
  );
  ok(results.filter(Boolean).length === 1,
    `exactly one of 8 concurrent claims wins (got ${results.filter(Boolean).length})`);
}

console.log("\n=== the window expires, and is tenant-scoped ===");
{
  await resetDomain(new Date(Date.now() - 5 * 60_000).toISOString());
  ok(await dw.claimWindow(DOMAIN_ID, T1) === true, "an expired window can be claimed again");

  await resetDomain(null);
  ok(await dw.claimWindow(DOMAIN_ID, "dwt-other-tenant") === false,
    "another tenant cannot claim (or consume) this tenant's window");
  ok(await dw.claimWindow(DOMAIN_ID, T1) === true, "…and the owner's window is untouched by that attempt");
}

console.log("\n=== the source no longer keeps either guard in process memory ===");
{
  const { readFileSync } = await import("fs");
  const { fileURLToPath } = await import("url");
  const { dirname, join } = await import("path");
  const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "server", "darkWebMonitor.ts"), "utf8");
  const code = src.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

  ok(!/const manualScanCooldown = new Map/.test(code), "the per-process cooldown Map is gone");
  ok(!/manualScanCooldown\.clear\(\)/.test(code),
    "…and with it the size-bound clear() that released every domain's window at once");
  ok(!/let hibpConsecutiveFailures/.test(code) && !/let hibpCircuitOpenUntil/.test(code),
    "the per-process breaker counters are gone");
  ok(/UPDATE credential_monitoring_domains[\s\S]{0,400}RETURNING id/.test(code),
    "the cooldown is claimed by a conditional UPDATE (test-and-set in one statement)");
  ok(/consecutive_failures = darkweb_provider_state\.consecutive_failures \+ 1/.test(code),
    "the failure count is incremented in SQL, so concurrent workers cannot lose an increment");
  ok(/if \(!await claimManualScanWindow\(domainId, callerTenantId\)\)/.test(code),
    "scanDomainNow claims the window before scanning");
  ok(code.indexOf("DARKWEB_DOMAIN_UNVERIFIED") < code.indexOf("if (!await claimManualScanWindow("),
    "…after the ownership checks, so a rejected request does not consume the window");
  ok(/if \(await hibpCircuitIsOpen\(\)\)/.test(code) && /DARKWEB_CIRCUIT_OPEN/.test(code),
    "the manual path still honours the (now shared) breaker");
}

await db.execute(sql`DELETE FROM credential_monitoring_domains WHERE id = ${DOMAIN_ID}`);
await db.execute(sql`DELETE FROM tenants WHERE id = ${T1}`);
await db.execute(sql`DELETE FROM darkweb_provider_state WHERE provider = 'hibp'`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
process.exit(0);
