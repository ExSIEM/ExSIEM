/**
 * Regression: the monitor that exists to catch a dark log source was blind to
 * the most common way one goes dark — never having worked at all — while paging
 * hourly about sources the operator had deliberately paused.
 *
 * DEFECT (server/sourceHealthMonitor.ts), both halves in one 5-line query:
 *
 *     .where(and(
 *       eq(logIngestionSources.isEnabled, true),
 *       isNotNull(logIngestionSources.lastEventAt),   // <-- (A)
 *     ))                                              // <-- (B) status ignored
 *
 * (A) A source that has NEVER delivered an event has `last_event_at = NULL`
 *     (the column is nullable with no default; `batchLogWriter` sets it on the
 *     first event). Requiring IS NOT NULL made such a source **permanently
 *     invisible**: never silent, never dead, never alerted, however long it had
 *     been enabled. That is the single most common real onboarding failure — a
 *     firewall or domain controller pointed at the wrong collector or port, a
 *     forwarder never started, a firewall rule dropping the traffic — and every
 *     detection depending on that source is silently uncovered for its whole life.
 *
 * (B) The query ignored `status` entirely. The Log Sources page has a Pause
 *     button (`statusMutation.mutate({ id, status: 'paused' })`) which leaves
 *     `is_enabled` true, and `batchLogWriter` already honours `status != 'paused'`
 *     — so a deliberately paused source kept raising a CRITICAL "Log Source DEAD"
 *     alert every hour, forever. Alert fatigue on precisely the alert class that
 *     must not be ignored.
 *
 * Measured before the fix, three enabled sources on one tenant:
 *
 *   enabled sources for tenant:      3
 *   sources the health monitor SEES: 2   (DC01-WentDark, Legacy-AIX-PausedByOperator)
 *   CANNOT see:                      1   PaloAlto-FW-NeverWorked
 *                                          (enabled 30 days, zero events, never alerted)
 *   of those it sees, raising a DEAD alert every hour:
 *     DC01-Security-WentDark        status=configuring  -> correct
 *     Legacy-AIX-PausedByOperator   status=paused       -> noise
 *
 * FIX: monitor on `status IS DISTINCT FROM 'paused'` (IS DISTINCT FROM, not `!=`
 * — `status` is nullable and `NULL != 'paused'` is NULL, which would have dropped
 * every null-status source out of monitoring and re-created the blind spot), and
 * fall back to `created_at` as the silence clock when `last_event_at` is NULL.
 * A never-reported source escalates only once it has been enabled longer than the
 * dead threshold, so a freshly added source keeps a natural onboarding grace
 * period, and it gets its OWN alert title — a different failure with a different
 * fix, and the cross-node dedup keys on the title, so conflating them would let
 * one suppress the other.
 *
 * Verified after the fix, six sources through the real checkSourceHealth():
 *   DC01-WentDark          -> Log Source DEAD            (CRITICAL, unchanged)
 *   PaloAlto-NeverWorked   -> Log Source Never Reported  (HIGH, was invisible)
 *   Legacy-AIX-Paused      -> (no alert)                 (was DEAD every hour)
 *   NewToday-Onboarding    -> (no alert)                 (grace period)
 *   Healthy-Firewall       -> (no alert)
 *   NullStatus-WentDark    -> Log Source DEAD            (still monitored)
 *
 * Run:
 *   npx tsx tests/source-health-never-reported.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { sql, eq } from "drizzle-orm";
import { db } from "../server/db";
import { logIngestionSources, tenants, alerts } from "@shared/schema";
import { _checkSourceHealthForTest } from "../server/sourceHealthMonitor";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, "..", p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

// ── 1. Source invariants ────────────────────────────────────────────────────
{
  const mon = strip(read("server/sourceHealthMonitor.ts"));
  const ui = read("client/src/pages/log-sources.tsx");

  ok(!/isNotNull\(logIngestionSources\.lastEventAt\)/.test(mon),
    "the monitor no longer excludes sources that have never delivered an event");
  ok(/source\.lastEventAt \?\? source\.createdAt/.test(mon),
    "…it falls back to created_at as the silence clock");
  ok(/const neverReported = !source\.lastEventAt/.test(mon),
    "…and tracks the never-reported case explicitly");
  ok(/Log Source Never Reported: \$\{source\.name\}/.test(mon),
    "a never-reported source gets its own alert title, so dedup cannot conflate it with DEAD");

  // The pause button is real — this is what makes (B) reachable.
  ok(/statusMutation\.mutate\(\{ id: source\.id, status: 'paused' \}\)/.test(ui),
    "the Log Sources page really does offer an operator Pause");
  ok(/IS DISTINCT FROM 'paused'/.test(mon),
    "the monitor honours that pause instead of paging about it hourly");
  ok(!/ne\(logIngestionSources\.status, ["']paused["']\)/.test(mon),
    "…using IS DISTINCT FROM rather than `!=`, which would drop every null-status source");

  // A never-reported source must not alert the moment it is created.
  ok(/newStatus = silentForMs >= DEAD_THRESHOLD_MS \? "never" : null/.test(mon),
    "a freshly added source keeps an onboarding grace period before it is called out");
  ok(/if \(newStatus === null\) continue/.test(mon),
    "…and 'no opinion yet' neither alerts nor counts as a recovery");
  // The toast and the stored alert must not drift apart.
  ok(/wsManager\.broadcastToTenant\(source\.tenantId, "alert_created", \{ title: alertTitle, severity \}\)/.test(mon),
    "the dashboard toast reuses the alert's own title instead of rebuilding it");
}

// ── 2. Behaviour: run the real health check over the six cases ──────────────
const T = "___source_health_never_reported_probe___";
const DAY = 86400_000, HOUR = 3600_000;

const CASES: Array<{ name: string; lastEventAt: Date | null; status: string | null; createdAt: Date; expect: string | null }> = [
  // Was working, went dark 3h ago — the case that already worked.
  { name: "DC01-WentDark",        lastEventAt: new Date(Date.now() - 3 * HOUR), status: "active",      createdAt: new Date(Date.now() - 30 * DAY), expect: "Log Source DEAD" },
  // Enabled 30 days, zero events ever — was INVISIBLE.
  { name: "PaloAlto-NeverWorked", lastEventAt: null,                            status: "configuring", createdAt: new Date(Date.now() - 30 * DAY), expect: "Log Source Never Reported" },
  // Operator pressed Pause — was raising CRITICAL DEAD every hour.
  { name: "Legacy-AIX-Paused",    lastEventAt: new Date(Date.now() - 5 * DAY),  status: "paused",      createdAt: new Date(Date.now() - 60 * DAY), expect: null },
  // Added 10 minutes ago, still being onboarded — must stay quiet.
  { name: "NewToday-Onboarding",  lastEventAt: null,                            status: "configuring", createdAt: new Date(Date.now() - 10 * 60_000), expect: null },
  // Reporting normally.
  { name: "Healthy-Firewall",     lastEventAt: new Date(Date.now() - 60_000),   status: "active",      createdAt: new Date(Date.now() - 30 * DAY), expect: null },
  // Null status must NOT fall out of monitoring (the `!=` trap).
  { name: "NullStatus-WentDark",  lastEventAt: new Date(Date.now() - 4 * HOUR), status: null,          createdAt: new Date(Date.now() - 30 * DAY), expect: "Log Source DEAD" },
];

async function main() {
  await db.insert(tenants).values({
    id: T, name: T, slug: T, contactEmail: "probe@srchealth.test",
  } as any).onConflictDoNothing();
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM log_ingestion_sources WHERE tenant_id = ${T}`);

  for (const c of CASES) {
    await db.insert(logIngestionSources).values({
      tenantId: T, name: c.name, sourceType: "syslog_tcp", isEnabled: true,
      lastEventAt: c.lastEventAt, status: c.status, createdAt: c.createdAt,
    } as any);
  }

  // One real cycle. (alertedSources is process-level state, so a second call in
  // this process would be cooldown-deduped — assert on the first.)
  await _checkSourceHealthForTest();

  const raised = await db.select({ title: alerts.title, severity: alerts.severity, description: alerts.description })
    .from(alerts).where(eq(alerts.tenantId, T));

  for (const c of CASES) {
    const hit = (raised as any[]).find((a) => String(a.title).endsWith(`: ${c.name}`));
    if (c.expect === null) {
      ok(!hit, `"${c.name}" raises NO alert${c.status === "paused" ? " — the operator paused it; it used to page CRITICAL every hour" : ""}`);
    } else {
      ok(hit && String(hit.title).startsWith(c.expect),
        `"${c.name}" raises "${c.expect}"${c.lastEventAt === null ? " — it was invisible to the monitor before the fix" : ""}`);
    }
  }

  // Exactly the expected set — no extras.
  ok(raised.length === CASES.filter((c) => c.expect !== null).length,
    `exactly ${CASES.filter((c) => c.expect !== null).length} alerts were raised, not one more`);

  // Severity and content must distinguish the two failure modes.
  const never = (raised as any[]).find((a) => a.title.startsWith("Log Source Never Reported"));
  const dead = (raised as any[]).find((a) => a.title.startsWith("Log Source DEAD"));
  ok(never?.severity === "high", "a never-reported source is HIGH, not CRITICAL — it is an onboarding failure, not a live blackout");
  ok(dead?.severity === "critical", "a source that went dark is still CRITICAL");
  ok(/NEVER received a single event/.test(never?.description ?? ""),
    "…and its description says it never received an event, not that it 'has not received any events for N days'");
  ok(/never successfully onboarded/.test(never?.description ?? ""),
    "…naming the actual likely cause so the operator knows where to look");
  ok(/attacker disabled logging on a compromised host/.test(dead?.description ?? ""),
    "the went-dark description is unchanged");
  ok(!/Last event: null|Last event: undefined/.test(never?.description ?? ""),
    "the never-reported alert does not print a null last-event timestamp");

  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM log_ingestion_sources WHERE tenant_id = ${T}`);
  await db.delete(tenants).where(eq(tenants.id, T));

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
