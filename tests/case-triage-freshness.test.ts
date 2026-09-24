/**
 * A case's score reflects what was just done to it.
 *
 * WHAT THIS REPRODUCES. The case queue orders by the STORED `triage_score`
 * column, and that column is only written by `rescoreCases`. Five routes called
 * it — create, edit, assign, status, take-next — and `rescoreCases`' own
 * docstring named exactly those. But `SCORE_SOURCE_SQL` reads more than those
 * routes write:
 *
 *     c.evidence_count                                   → evidence_volume, ≤ 9 pts
 *     (SELECT MAX(created_at) FROM case_activities …)    → staleness,       ≤ 6 pts
 *     LEFT JOIN offenses o ON o.id = c.offense_id
 *       → o.risk_score, o.ioc_count                      → offense risk,    ≤ 21 pts
 *
 * so four routes changed the score's inputs and left the number alone:
 * POST /:id/evidence, DELETE /:id/evidence/:evidenceId, POST /:id/activities
 * and POST /:id/link-offense. Measured on a live database before the fix —
 * linking a risk-95, 12-IOC offense moved a case from 20 to 49, most of a
 * priority band, while the queue kept sorting it as the unlinked stub it was.
 * The staleness one is worse than a stale number: an analyst comments on a
 * twenty-day-old case, its "nobody has touched this" bonus stays, and the queue
 * keeps recommending the one case that has just been worked.
 *
 * THE RULE IS DERIVED, NOT LISTED. Section 3 reads the scorer's own input
 * columns out of SCORE_SOURCE_SQL and requires that any case route writing one
 * of them rescores. A gate that instead pinned "these nine routes call
 * rescoreCases" would pass forever while a tenth route went in without it —
 * which is precisely how these four came to exist.
 *
 * Run: DATABASE_URL=… npx tsx tests/case-triage-freshness.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

if (!requireLiveDb("case triage freshness")) process.exit(0);

const TENANT = "triage-fresh-" + randomUUID().slice(0, 8);

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { rescoreCases } = await import("../server/caseTriage");
  // `cases` and `case_activities` are boot DDL, not schema push, so a fresh CI
  // database has neither until this runs. Every other case gate in this lane
  // calls it first; forgetting it is a green laptop and a red pipeline.
  const { ensureCaseTables } = await import("../server/caseRoutes");
  await ensureCaseTables();

  const routes = stripComments(read("server/caseRoutes.ts"));
  const triage = read("server/caseTriage.ts");

  // ── the corpus of case routes, split into handlers ────────────────────────
  const handlers: Array<{ method: string; path: string; body: string }> = (() => {
    const lines = routes.split("\n");
    const marks: Array<{ i: number; method: string; path: string }> = [];
    lines.forEach((l, i) => {
      const m = /app\.(get|post|patch|put|delete)\("([^"]+)"/.exec(l);
      if (m) marks.push({ i, method: m[1].toUpperCase(), path: m[2] });
    });
    return marks.map((m, n) => ({
      method: m.method,
      path: m.path,
      body: lines.slice(m.i, n + 1 < marks.length ? marks[n + 1].i : lines.length).join("\n"),
    }));
  })();

  console.log("\n=== 1. the inputs really are worth points (live scorer) ===");
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'triage-fresh', 'tf@test') ON CONFLICT (id) DO NOTHING`);
  const caseId = randomUUID(), offenseId = randomUUID();
  const scoreOf = async (): Promise<number> =>
    Number(((await db.execute(sql`SELECT triage_score FROM cases WHERE id = ${caseId}`)).rows[0] as any)?.triage_score ?? -1);
  {
    await db.execute(sql`INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, ioc_count, log_count)
      VALUES (${offenseId}, ${TENANT}, 'triage-fresh offense', 'd', 'critical', 'open', 'malware', 'gate', 95, 12, 400)`);
    await db.execute(sql`INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, evidence_count)
      VALUES (${caseId}, ${TENANT}, 'triage-fresh case', 'd', 'open', 'medium', 'medium', 'malware', 0)`);

    await rescoreCases([caseId]);
    const base = await scoreOf();
    ok(base > 0, `a bare case scores  [${base}]`);

    // What POST /:id/evidence writes.
    await db.execute(sql`UPDATE cases SET evidence_count = 25 WHERE id = ${caseId}`);
    const staleAfterEvidence = await scoreOf();
    await rescoreCases([caseId]);
    const freshAfterEvidence = await scoreOf();
    ok(staleAfterEvidence === base, "attaching evidence does not move the stored score on its own");
    ok(freshAfterEvidence > base,
      `…but it IS worth points once rescored  [${base} → ${freshAfterEvidence}, +${freshAfterEvidence - base}]`);

    // What POST /:id/link-offense writes.
    await db.execute(sql`UPDATE cases SET offense_id = ${offenseId} WHERE id = ${caseId}`);
    const staleAfterLink = await scoreOf();
    await rescoreCases([caseId]);
    const freshAfterLink = await scoreOf();
    ok(staleAfterLink === freshAfterEvidence, "linking an offense does not move the stored score on its own");
    ok(freshAfterLink - freshAfterEvidence >= 10,
      `…and it is the biggest single jump the score can take  [${freshAfterEvidence} → ${freshAfterLink}, +${freshAfterLink - freshAfterEvidence}]`);

    // What POST /:id/activities writes — the one that moves the score DOWN.
    await db.execute(sql`UPDATE cases SET created_at = NOW() - INTERVAL '20 days' WHERE id = ${caseId}`);
    await rescoreCases([caseId]);
    const idle = await scoreOf();
    await db.execute(sql`INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, created_at)
      VALUES (${randomUUID()}, ${caseId}, ${TENANT}, 'comment', 'worked it', NOW())`);
    const staleAfterComment = await scoreOf();
    await rescoreCases([caseId]);
    const freshAfterComment = await scoreOf();
    ok(staleAfterComment === idle, "a comment does not move the stored score on its own");
    ok(freshAfterComment < idle,
      `…but working a case LOWERS it, so the queue stops recommending the case you just touched  [${idle} → ${freshAfterComment}]`);
  }

  console.log("\n=== 2. the four routes that used to leave it stale ===");
  {
    const mustRescore = [
      ["POST", "/api/cases/:id/evidence"],
      ["DELETE", "/api/cases/:id/evidence/:evidenceId"],
      ["POST", "/api/cases/:id/activities"],
      ["POST", "/api/cases/:id/link-offense"],
    ];
    for (const [method, path] of mustRescore) {
      const h = handlers.find((x) => x.method === method && x.path === path);
      ok(h !== undefined && /rescoreCases\(\[/.test(h.body), `${method} ${path} rescores`);
    }
  }

  console.log("\n=== 3. the rule, derived from the scorer's own inputs ===");
  {
    // The columns the score reads, straight out of SCORE_SOURCE_SQL.
    const src = /const SCORE_SOURCE_SQL = sql`([\s\S]*?)`;/.exec(triage)?.[1] ?? "";
    ok(src.length > 100, `SCORE_SOURCE_SQL was located  [${src.length} chars]`);
    const readsEvidence = /c\.evidence_count/.test(src);
    const readsActivity = /FROM case_activities/.test(src);
    const readsOffense = /LEFT JOIN offenses/.test(src);
    ok(readsEvidence && readsActivity && readsOffense,
      "…and it reads evidence_count, the activity timeline and the linked offense");

    /**
     * What counts as WRITING a scoring input. Detected from the write itself,
     * never from a field name appearing anywhere in the handler: the first
     * draft matched `severity:` and flagged /ai-summary, whose only `severity:`
     * is in the JSON payload it hands the model. A gate that cries wolf gets
     * edited until it stops, and what it stops doing is failing.
     */
    const SCORING_COLUMNS = /evidenceCount|evidence_count|severity|assignedTo|assigned_to|slaDeadline|sla_deadline|offenseId|offense_id|priority|status|createdAt|created_at/;
    const writesScoringInput = (body: string): string[] => {
      const hits: string[] = [];
      // Any timeline row moves last_activity_at, whoever writes it.
      if (readsActivity && /logActivity\(|db\.insert\(caseActivities\)|INSERT INTO case_activities/.test(body)) {
        hits.push("case_activities");
      }
      // A write to `cases` counts only when the SET body names a scored column.
      const sets = [
        ...body.matchAll(/\.set\(\{([\s\S]*?)\}\)/g),
        ...body.matchAll(/UPDATE cases\s+SET([\s\S]*?)(?:WHERE|RETURNING|`)/gi),
      ].map((m) => m[1]);
      for (const set of sets) {
        const m = SCORING_COLUMNS.exec(set);
        if (m) { hits.push(m[0]); break; }
      }
      return hits;
    };

    const offenders: string[] = [];
    let checked = 0;
    for (const h of handlers) {
      if (h.method === "GET") continue;            // a read cannot change a score
      const writes = writesScoringInput(h.body);
      if (writes.length === 0) continue;
      checked++;
      if (!/rescoreCases\(\[/.test(h.body)) offenders.push(`${h.method} ${h.path} (writes ${writes.join(", ")})`);
    }
    ok(checked >= 9, `every case route that writes a scoring input was examined  [${checked} routes]`);
    ok(offenders.length === 0,
      `each one rescores${offenders.length ? ":\n    " + offenders.join("\n    ") : ""}`);

    // The detector must not fire on a field name that is merely mentioned.
    ok(writesScoringInput(`const payload = { title: c.title, severity: c.severity, slaDeadline: c.slaDeadline };`).length === 0,
      "…and a scored column named in a payload, not written, is NOT counted");
    ok(writesScoringInput(`await db.update(cases).set({ evidenceCount: sql\`x + 1\` }).where(y);`).length === 1,
      "…while a real write to one IS");

    // The docstring that named four paths and stopped is what let the gap open.
    ok(!/Used by the write paths — create, edit, assign, status change —/.test(triage)
       || /evidence|activity|offense/i.test(/\/\*\*[\s\S]*?\*\/\s*export async function rescoreCases/.exec(triage)?.[0] ?? ""),
      "rescoreCases' own docstring lists the paths that call it, including the four added here");
  }

  console.log("\n=== 4. the sweeper is still the backstop, and is wired ===");
  {
    const sweeper = stripComments(read("server/caseSlaSweeper.ts"));
    ok(/rescoreStaleBatch\(\)/.test(sweeper), "the SLA sweeper rescores the stalest batch each pass");
    const index = stripComments(read("server/index.ts"));
    ok(/startCaseSlaSweeper\(\)/.test(index), "…and the sweeper is actually started");
    // Per-route rescoring is the fast path, not a replacement: a case whose
    // SLA lapses while nobody touches it has no write to hang a rescore on.
    ok(/ORDER BY c\.triage_scored_at ASC NULLS FIRST/.test(triage),
      "…picking the stalest scores first, which is what covers a case nobody touches");
  }

  console.log("\n=== 5. nothing leaked ===");
  await db.execute(sql`DELETE FROM case_activities WHERE tenant_id = ${TENANT}`);
  await db.execute(sql`DELETE FROM cases WHERE tenant_id = ${TENANT}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${TENANT}`);
  await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
  {
    const left = await db.execute(sql`SELECT
      (SELECT count(*)::int FROM cases WHERE tenant_id = ${TENANT}) AS c,
      (SELECT count(*)::int FROM case_activities WHERE tenant_id = ${TENANT}) AS a,
      (SELECT count(*)::int FROM offenses WHERE tenant_id = ${TENANT}) AS o`);
    const r = left.rows[0] as any;
    ok(r.c === 0 && r.a === 0 && r.o === 0, `the scratch tenant is gone  [cases ${r.c}, activities ${r.a}, offenses ${r.o}]`);
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} case-triage-freshness: ${passed} passed, ${failed} failed`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch(async (e) => {
  console.error(e);
  try {
    const { db } = await import("../server/db");
    const { sql } = await import("drizzle-orm");
    await db.execute(sql`DELETE FROM case_activities WHERE tenant_id = ${TENANT}`);
    await db.execute(sql`DELETE FROM cases WHERE tenant_id = ${TENANT}`);
    await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${TENANT}`);
    await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
  } catch { /* best effort */ }
  process.exit(1);
});
