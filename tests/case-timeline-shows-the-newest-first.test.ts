/**
 * The case Activity Timeline shows the newest activity first.
 *
 * WHAT WAS WRONG. GET /api/cases/:id answers activities newest-first (up to
 * 200). case-detail.tsx reversed that list before slicing the first 50, so
 * the OLDEST 50 rendered, "Show more (N older)" revealed NEWER entries, and
 * a comment just toasted as "Comment added" was nowhere on screen on any
 * case with more than 50 activities.
 *
 * WHAT THIS PINS, live: a case with 60 seeded activities plus a comment
 * posted through the real route answers that comment FIRST and the oldest
 * seeded activity last. Source: the page slices the list as it arrives.
 *
 * Run: DATABASE_URL=… npx tsx tests/case-timeline-shows-the-newest-first.test.ts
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
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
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
const ada = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  // The case routes live in their own module and are registered beside the
  // main route table (server/index.ts does the same).
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  await ensureCaseTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const H = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `timeline-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const caseId = randomUUID();
    await pool.query(
      `INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, assigned_to, triage_score, evidence_count, activity_count)
       VALUES ($1,$2,$3,'d','open','high','high','misc',$4,50,0,0)`, [caseId, tenantA, `Timeline ${S}`, ada]);
    const N = 60;
    for (let i = 1; i <= N; i++) {
      await pool.query(`INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, performed_by, created_at) VALUES ($1,$2,$3,'note',$4,$5, now() - ($6 || ' minutes')::interval)`,
        [randomUUID(), caseId, tenantA, `Activity ${i} ${S}`, ada, String(N + 1 - i)]);
    }

    console.log("\n=== 1. a comment posted through the route lands at the top of the timeline ===");
    const posted = await fetch(`${base}/api/cases/${caseId}/activities`, { method: "POST", headers: H, body: JSON.stringify({ content: `Needle comment ${S}` }) });
    ok(posted.status === 201 || posted.status === 200, `the comment is accepted  [got ${posted.status}]`);
    const res = await fetch(`${base}/api/cases/${caseId}`, { headers: H });
    const json: any = await res.json().catch(() => null);
    const activities: any[] = Array.isArray(json?.activities) ? json.activities : [];
    ok(res.status === 200 && activities.length === N + 1, `the case answers all ${N + 1} activities  [got ${res.status}, ${activities.length}]`);
    ok(String(activities[0]?.content ?? "").startsWith("Needle comment"), `…newest first: the comment is activities[0]  [got "${String(activities[0]?.content ?? "").slice(0, 30)}"]`);
    ok(String(activities[activities.length - 1]?.content ?? "") === `Activity 1 ${S}`, `…and the oldest seeded activity is last  [got "${String(activities[activities.length - 1]?.content ?? "").slice(0, 30)}"]`);
    const first50 = activities.slice(0, 50);
    ok(first50.some((a) => String(a.content).startsWith("Needle comment")) && !first50.some((a) => String(a.content) === `Activity 1 ${S}`), "…so the first 50 the page renders carry the comment, not the oldest entry");

    console.log("\n=== 2. source ===");
    // The timeline is the case's history: the activities minus the Comments
    // thread (caseHistory filters, it never reorders — see
    // tests/notes-and-comments-are-one-thread.test.ts), still newest first.
    const page = read("client/src/pages/case-detail.tsx");
    ok(/const history = caseHistory\(activities, comments\);/.test(page) && /\{history\.slice\(0, activitiesShown\)\.map\(\(a\) => \(/.test(page),
      "the page slices the list as it arrives (newest first), less the comments");
    ok(!/\[\.\.\.activities\]\.reverse\(\)/.test(page) && !/\[\.\.\.history\]\.reverse\(\)/.test(page), "…and no longer reverses it");
    ok(/Show more \(\{history\.length - activitiesShown\} older\)/.test(page), "…so \"Show more (N older)\" is true to what it reveals");
    ok(/Activity Timeline shows the newest activity first/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 3. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  case-timeline-shows-the-newest-first: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
