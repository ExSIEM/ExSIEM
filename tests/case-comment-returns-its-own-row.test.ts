/**
 * Posting a comment on a case returns THE COMMENT YOU POSTED — not whichever
 * row happens to be newest on the case — and reads one row to do it.
 *
 * WHAT THIS REPRODUCES. POST /api/cases/:id/activities inserted the comment,
 * then selected EVERY activity on the case ordered by created_at DESC and
 * answered with activities[0]. Two defects in one line:
 *
 *   1. Wrong row under concurrency. "Newest on the case" is whichever analyst
 *      posted last. Two analysts commenting on the same hot case a few
 *      milliseconds apart — the normal shape of an incident — meant the first
 *      one's 201 carried the SECOND one's comment as if it were their own.
 *      The client uses that body as the created record.
 *   2. Unbounded read. No LIMIT: every comment read and transferred the whole
 *      timeline to return one row. Invisible on a fresh case, O(timeline) on a
 *      long-lived one, on every comment, from every analyst. The concurrent-
 *      analyst bench's wait-event sampler (tools/bench-case-analysts.ts) is
 *      what pointed at it.
 *
 * WHAT IT IS NOW. logActivity returns the id it generated; the route selects
 * that one row by id (LIMIT 1) and returns it.
 *
 * HOW IT IS CHECKED. Over HTTP against the real route on a real database:
 * a NEWER activity is planted on the case before the POST (created_at an hour
 * in the future), so any "newest by created_at" logic deterministically
 * answers with the planted row instead of the posted one; two analysts then
 * post at the same instant and each must get back exactly their own content;
 * the counter still moves by one per comment; another tenant's case still
 * 404s. Source pins hold the by-id LIMIT 1 shape and the id return.
 *
 * Run: DATABASE_URL=… npx tsx tests/case-comment-returns-its-own-row.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 4 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const ada = randomUUID();
const bo = randomUUID();
const hot = randomUUID();
const foreign = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  // Session keyed by a header so two analysts can post in the same instant.
  app.use((req: any, _res, next) => {
    const who = req.headers["x-analyst"];
    req.session = { ...(who ? { nativeUserId: String(who), loginAt: Date.now() } : {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  await ensureCaseTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;

  const post = async (who: string, caseId: string, content: string) => {
    const res = await fetch(`${base}/api/cases/${caseId}/activities`, {
      method: "POST", headers: { "content-type": "application/json", "x-analyst": who },
      body: JSON.stringify({ content, activityType: "comment" }),
    });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = text; }
    return { status: res.status, json };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `comment-A-${S}`, `a-${S}@example.test`, tenantB, `comment-B-${S}`, `b-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst'), ($4,$5,'Bo','Diddley',$3,'analyst')`,
      [ada, `ada-${S}@example.test`, tenantA, bo, `bo-${S}@example.test`]);
    await pool.query(`INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, activity_count) VALUES ($1,$2,'Beaconing from finance','d','open','high','high','misc',0), ($3,$4,'Another tenant''s','d','open','high','high','misc',0)`,
      [hot, tenantA, foreign, tenantB]);

    console.log("\n=== 1. the response is the comment you posted, even when a newer row exists ===");
    {
      // Planted: newer than anything this request will insert. "Newest by created_at" logic returns THIS.
      await pool.query(`INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, performed_by, created_at) VALUES ($1,$2,$3,'comment','PLANTED — somebody else''s comment from the future',$4, NOW() + INTERVAL '1 hour')`,
        [randomUUID(), hot, tenantA, bo]);
      await pool.query(`UPDATE cases SET activity_count = 1 WHERE id = $1`, [hot]);

      const r = await post(ada, hot, "mine: pivoting to proxy logs");
      ok(r.status === 201, `POST returns 201  [got ${r.status}]`);
      ok(r.json?.content === "mine: pivoting to proxy logs", `…and the body is the comment Ada posted  [got ${JSON.stringify(r.json?.content)}]`);
      ok(r.json?.performedBy === ada, "…attributed to Ada, not to whoever planted the newer row");
      const row = await pool.query(`SELECT content FROM case_activities WHERE id = $1`, [r.json?.id]);
      ok(row.rows[0]?.content === "mine: pivoting to proxy logs", "…and its id is the id of the stored row");
      const cnt = await pool.query(`SELECT activity_count FROM cases WHERE id = $1`, [hot]);
      ok(Number(cnt.rows[0]?.activity_count) === 2, `activity_count moved by exactly one  [got ${cnt.rows[0]?.activity_count}]`);
    }

    console.log("\n=== 2. two analysts post at the same instant and each gets their own ===");
    {
      const [a, b] = await Promise.all([post(ada, hot, "ada: host isolated"), post(bo, hot, "bo: user disabled")]);
      ok(a.status === 201 && b.status === 201, "both 201");
      ok(a.json?.content === "ada: host isolated", `Ada's response carries Ada's comment  [got ${JSON.stringify(a.json?.content)}]`);
      ok(b.json?.content === "bo: user disabled", `Bo's response carries Bo's comment  [got ${JSON.stringify(b.json?.content)}]`);
      ok(a.json?.id !== b.json?.id, "…and they are different rows");
      const cnt = await pool.query(`SELECT activity_count FROM cases WHERE id = $1`, [hot]);
      ok(Number(cnt.rows[0]?.activity_count) === 4, `activity_count is exact after concurrent comments  [got ${cnt.rows[0]?.activity_count}]`);
    }

    console.log("\n=== 3. another tenant's case is still not found ===");
    {
      const r = await post(ada, foreign, "should not land");
      ok(r.status === 404, `tenant B's case answers 404 to tenant A  [got ${r.status}]`);
      const n = await pool.query(`SELECT count(*)::int AS n FROM case_activities WHERE case_id = $1`, [foreign]);
      ok(n.rows[0].n === 0, "…and nothing was written to it");
    }

    console.log("\n=== 4. the route reads one row by id, and the writer hands the id back ===");
    {
      const src = read("server/caseRoutes.ts");
      ok(/const activityId = await logActivity\(id, tenantId, resolvedType, cappedContent, userId\);/.test(src),
        "the comment route keeps the id logActivity generated");
      ok(/\.where\(and\(eq\(caseActivities\.id, activityId\), eq\(caseActivities\.tenantId, tenantId\)\)\)\s*\.limit\(1\);/.test(src),
        "…and selects exactly that row, LIMIT 1");
      ok(!/\.orderBy\(desc\(caseActivities\.createdAt\)\);\s*emitCaseEvent\("updated", tenantId, \{ id, activity: true \}\);\s*res\.status\(201\)\.json\(activities\[0\]\);/.test(src),
        "…the old newest-by-created_at, whole-timeline read is gone");
      ok(/\): Promise<string> \{\s*const id = randomUUID\(\);\s*await db\.insert\(caseActivities\)/.test(src) && /return id;\s*\}\s*export \{ logActivity as logCaseActivity \};/.test(src),
        "logActivity generates the id up front and returns it");
    }
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    await purgeTenant(pool, tenantB);
    const resA = await tenantResidue(pool, tenantA);
    const resB = await tenantResidue(pool, tenantB);
    console.log("\n=== 5. nothing leaked ===");
    ok(resA.total === 0 && resB.total === 0, `the scratch tenants are gone  [residue ${resA.total}, ${resB.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  case-comment-returns-its-own-row: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error(e);
  try { await purgeTenant(pool, tenantA); await purgeTenant(pool, tenantB); } catch { /* best effort */ }
  process.exit(1);
});
