/**
 * Regression: the "SLA Breached" metric was a function of UI browsing history.
 *
 * DEFECT (server/caseRoutes.ts). `cases.sla_breached` is a cached derivation and
 * nothing keeps it in sync — there is no background sweeper. It was flipped in
 * exactly one place, `GET /api/cases/:id`, and **never cleared**. Three
 * consequences, all measured against the live API on a running server:
 *
 * 1. Two byte-identical cases — same past deadline, both then resolved — reported
 *    OPPOSITE SLA status. The only difference was whether an analyst had opened
 *    the detail page:
 *
 *      SLA-probe-VIEWED-then-resolved     slaBreached=True   status=resolved
 *      SLA-probe-UNVIEWED-then-resolved   slaBreached=False  status=resolved
 *
 * 2. Extending a deadline — a routine action when a customer agrees more time, or
 *    when the deadline was entered wrong — left the stale flag latched. PATCH's
 *    SLA branch could only ever SET the flag (`if (breached) slaBreached = true`,
 *    no else):
 *
 *      SLA-probe-deadline-EXTENDED   slaBreached=True  status=open  deadline_future=t
 *
 *    A case with a deadline seven days in the future, permanently red.
 *
 * 3. The stats tile's query OR-ed a bare `sla_breached = true` with NO status
 *    filter against a live branch that HAD one, so the same resolved case counted
 *    or not depending on (1). The tile read **2** across the three probe cases:
 *    one resolved, one with a future deadline, and missing the identical resolved
 *    case that nobody had opened. Wrong three different ways at once.
 *
 * FIX: one shared predicate, `isSlaBreached(deadline, status, now)` — plus its SQL
 * twin `SLA_BREACHED_SQL` so the tile cannot drift from the list — meaning
 * CURRENTLY in breach. Resolving stops the clock. PATCH now ASSIGNS the predicate
 * instead of latching it true, so a deadline extension clears it. The durable
 * record of a breach having happened moves to the case timeline as an `sla_breach`
 * activity — the activity type the schema already declared and nothing ever wrote
 * — including when the breach happened unobserved and is only discovered in the
 * same request that resolves the case.
 *
 * Verified after the fix, same three cases: list, tile and detail all agree
 * (slaBreached=False, tile=0), and all THREE carry an `sla_breach` timeline entry
 * for the breach that genuinely occurred. Positive control: a still-open case past
 * its deadline reads True from the list and the tile with no GET /:id at all.
 *
 * Run:
 *   npx tsx tests/case-sla-breach-derivation.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { sql, eq } from "drizzle-orm";
import { db } from "../server/db";
import { tenants } from "@shared/schema";
import { isSlaBreached, SLA_TERMINAL_STATUSES, SLA_BREACHED_SQL } from "../server/caseRoutes";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, "..", p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

// ── 1. Source: one predicate, used by every reader and writer ────────────────
{
  const cr = strip(read("server/caseRoutes.ts"));

  ok(/export function isSlaBreached\(/.test(cr), "there is one shared breach predicate");
  ok(/const SLA_BREACHED_SQL = sql`\(sla_deadline IS NOT NULL AND sla_deadline < NOW\(\) AND status NOT IN \('resolved', 'closed'\)\)`/.test(cr),
    "…with a SQL twin, so the stats tile cannot drift from the list");

  // The tile's stale-flag branch is gone.
  ok(!/sla_breached = true\s*\n?\s*OR \(sla_deadline/.test(cr),
    "the stats tile no longer ORs a bare `sla_breached = true` with no status filter");
  ok(/AND \$\{SLA_BREACHED_SQL\}/.test(cr), "…it uses the shared SQL predicate");

  // The list no longer ORs the stale cache in.
  ok(/slaBreached: isSlaBreached\(r\.slaDeadline, r\.status, now\)/.test(cr),
    "the list reports the live predicate rather than OR-ing the stale cached flag");
  ok(!/slaBreached: r\.slaBreached \|\|/.test(cr), "…the OR is gone");

  // PATCH assigns rather than latches.
  ok(/updates\.slaBreached = isSlaBreached\(deadlineToCheck, statusToCheck\)/.test(cr),
    "PATCH ASSIGNS the predicate, so extending a deadline can clear the flag");
  ok(!/if \(new Date\(deadlineToCheck\) < new Date\(\)\) \{\s*updates\.slaBreached = true;/.test(cr),
    "…the set-only branch that could never clear is gone");

  // Breach history is durable.
  ok(/"sla_breach"/.test(cr) && /logActivity\(\s*\n?\s*id, tenantId, "sla_breach"|logActivity\(id, tenantId, "sla_breach"/.test(cr),
    "entering breach writes an `sla_breach` activity — the type the schema declared and nothing wrote");
  ok(/const wasBreached = isSlaBreached\(prev\.slaDeadline, prev\.status\)/.test(cr),
    "…including a breach discovered only in the request that resolves the case");
  ok(/reconcileSlaBreached\(/.test(cr) && !/checkAndSetSlaBreached\(/.test(cr),
    "the GET-time helper reconciles the cache in BOTH directions instead of only setting it");
}

// ── 2. The predicate itself ─────────────────────────────────────────────────
{
  const now = Date.parse("2026-08-04T12:00:00Z");
  const past = "2026-08-04T10:00:00Z";
  const future = "2026-08-11T10:00:00Z";

  ok(isSlaBreached(past, "open", now) === true, "an open case past its deadline is in breach");
  ok(isSlaBreached(past, "in_progress", now) === true, "…so is an in-progress one");
  ok(isSlaBreached(past, "pending", now) === true, "…and a pending one");
  ok(isSlaBreached(future, "open", now) === false, "an open case with a future deadline is NOT in breach");
  ok(isSlaBreached(past, "resolved", now) === false, "resolving stops the clock");
  ok(isSlaBreached(past, "closed", now) === false, "…as does closing");
  ok(isSlaBreached(null, "open", now) === false, "a case with no deadline is never in breach");
  ok(isSlaBreached(undefined, "open", now) === false, "…nor one with an undefined deadline");
  ok(isSlaBreached("not-a-date", "open", now) === false,
    "an unparseable deadline does not become NaN-breached");
  ok(isSlaBreached(new Date(now - 1), "open", now) === true, "one millisecond past the deadline is a breach");
  ok(isSlaBreached(new Date(now + 1), "open", now) === false, "one millisecond before it is not");
  ok(isSlaBreached(new Date(now), "open", now) === false, "the deadline instant itself is not yet a breach");
  ok([...SLA_TERMINAL_STATUSES].sort().join(",") === "closed,resolved",
    "the terminal statuses are exactly resolved and closed");

  // The measured defect, expressed as the property that failed: two cases in the
  // same state must agree, whatever a human happened to click.
  const viewed = isSlaBreached(past, "resolved", now);
  const unviewed = isSlaBreached(past, "resolved", now);
  ok(viewed === unviewed && viewed === false,
    "two identical resolved cases agree — they reported True vs False before the fix, purely on browsing history");
  ok(isSlaBreached(future, "open", now) === false,
    "a case whose deadline was extended into the future is no longer red");
}

// ── 3. The tile's SQL and the list's JS must decide alike ───────────────────
// Both are pinned above by shape; this asserts they encode the SAME rule, which
// is the invariant that broke (one had a status filter, the other did not).
{
  const cr = read("server/caseRoutes.ts");
  const sqlPred = (cr.match(/const SLA_BREACHED_SQL = sql`([^`]+)`/) ?? [])[1] ?? "";
  ok(/sla_deadline IS NOT NULL/.test(sqlPred), "the SQL predicate requires a deadline, as the JS one does");
  ok(/sla_deadline < NOW\(\)/.test(sqlPred), "…requires the deadline to have passed");
  ok(/status NOT IN \('resolved', 'closed'\)/.test(sqlPred),
    "…and excludes BOTH terminal statuses — the stale branch excluded neither");
  for (const s of SLA_TERMINAL_STATUSES) {
    ok(sqlPred.includes(`'${s}'`), `…naming '${s}' exactly as the JS predicate does`);
  }
}

// ── 4. Behaviour: EXECUTE both predicates over the same rows ────────────────
// The invariant that broke was the tile's SQL and the list's JS disagreeing about
// the same case. Seed every relevant combination — including the stale
// `sla_breached = true` on a resolved case, which is exactly what the removed OR
// branch counted — run the real SQL predicate against them, and require it to
// match isSlaBreached() row for row.
const T = "___case_sla_predicate_probe___";
const HOUR = 3600_000;

const ROWS: Array<{ name: string; deadline: Date | null; status: string; storedFlag: boolean; expect: boolean }> = [
  { name: "open-past-unflagged",     deadline: new Date(Date.now() - 2 * HOUR), status: "open",        storedFlag: false, expect: true  },
  { name: "open-past-flagged",       deadline: new Date(Date.now() - 2 * HOUR), status: "open",        storedFlag: true,  expect: true  },
  { name: "open-future",             deadline: new Date(Date.now() + 7 * 24 * HOUR), status: "open",   storedFlag: false, expect: false },
  // The deadline-extension case: stale flag latched true, deadline now in the future.
  { name: "extended-still-flagged",  deadline: new Date(Date.now() + 7 * 24 * HOUR), status: "open",   storedFlag: true,  expect: false },
  // The two identical resolved cases that reported opposite status before the fix.
  { name: "resolved-past-flagged",   deadline: new Date(Date.now() - 2 * HOUR), status: "resolved",    storedFlag: true,  expect: false },
  { name: "resolved-past-unflagged", deadline: new Date(Date.now() - 2 * HOUR), status: "resolved",    storedFlag: false, expect: false },
  { name: "closed-past-flagged",     deadline: new Date(Date.now() - 2 * HOUR), status: "closed",      storedFlag: true,  expect: false },
  { name: "no-deadline",             deadline: null,                            status: "open",        storedFlag: false, expect: false },
  { name: "in-progress-past",        deadline: new Date(Date.now() - 2 * HOUR), status: "in_progress", storedFlag: false, expect: true  },
];

async function main() {
  await db.insert(tenants).values({
    id: T, name: T, slug: T, contactEmail: "probe@casesla.test",
  } as any).onConflictDoNothing();
  await db.execute(sql`DELETE FROM cases WHERE tenant_id = ${T}`);
  // cases.created_by is a foreign key into users. The probe rows below name a
  // 'probe' author, so that user has to exist or every insert dies on
  // cases_created_by_fkey before a single assertion runs. Seeded here rather
  // than dropping created_by from the insert, because the column is NOT NULL in
  // the shipped schema and a test that sidesteps the real shape stops testing
  // the real table.
  await db.execute(sql`
    INSERT INTO users (id, email, tenant_id)
    VALUES ('probe', 'probe@casesla.test', ${T})
    ON CONFLICT (id) DO NOTHING
  `);

  for (const r of ROWS) {
    await db.execute(sql`
      INSERT INTO cases (id, tenant_id, title, status, priority, severity, sla_deadline, sla_breached, created_by)
      VALUES (gen_random_uuid(), ${T}, ${r.name}, ${r.status}, 'high', 'high',
              ${r.deadline}, ${r.storedFlag}, 'probe')
    `);
  }

  // What the tile's predicate says.
  const sqlRows: any = await db.execute(sql`
    SELECT title, ${SLA_BREACHED_SQL} AS breached FROM cases WHERE tenant_id = ${T}
  `);
  const bySql = new Map<string, boolean>(
    (sqlRows.rows as any[]).map((r) => [String(r.title), r.breached === true]),
  );

  ok(bySql.size === ROWS.length, `all ${ROWS.length} probe cases were seeded and read back`);

  for (const r of ROWS) {
    const fromSql = bySql.get(r.name);
    const fromJs = isSlaBreached(r.deadline, r.status);
    ok(fromSql === r.expect, `SQL predicate: "${r.name}" -> ${r.expect}`);
    ok(fromJs === r.expect, `JS predicate: "${r.name}" -> ${r.expect}`);
    ok(fromSql === fromJs, `tile and list AGREE on "${r.name}" — they disagreed before the fix`);
  }

  // The headline: the stored flag must no longer change the answer.
  ok(bySql.get("resolved-past-flagged") === bySql.get("resolved-past-unflagged"),
    "two identical resolved cases give the same answer whether or not the flag was cached — " +
    "the SLA metric no longer depends on whether an analyst opened the case");
  ok(bySql.get("extended-still-flagged") === false,
    "a case whose deadline was extended into the future is NOT counted, despite a stale cached flag");

  // And the tile's total over these rows.
  const tile: any = await db.execute(sql`
    SELECT COUNT(*)::int AS cnt FROM cases WHERE tenant_id = ${T} AND ${SLA_BREACHED_SQL}
  `);
  const expected = ROWS.filter((r) => r.expect).length;
  ok((tile.rows[0] as any).cnt === expected,
    `the tile counts exactly the ${expected} genuinely-breached cases (it over-counted stale flags before)`);

  await db.execute(sql`DELETE FROM cases WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM users WHERE id = 'probe'`);
  // The tenant row is deliberately LEFT BEHIND. Creating a tenant auto-seeds the
  // default playbook set (52 rows here) and a good many other per-tenant tables,
  // none of which cascade — so `DELETE FROM tenants` fails on the first foreign
  // key it meets and takes the whole run down at the very end, after every
  // assertion has already passed. Chasing every dependent table in a test that
  // is about an SQL predicate is the wrong trade; the tenant is uniquely named
  // and the insert above is onConflictDoNothing, so leaving it is idempotent.

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
