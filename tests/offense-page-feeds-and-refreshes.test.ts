/**
 * The offense page refreshes itself, and its feed carries the offense's own history.
 *
 * WHAT WAS WRONG. PATCH /api/offenses/:id wrote the audit log and nothing
 * else: offense_activities (declared in the schema, served by
 * GET /api/offenses/:id/activities) stayed empty, and that route had no
 * caller. The page's "Case Activity Feed" rendered notes only, so a status
 * change, a severity change or a reassignment left no trace where the
 * offense is read. And none of the page's queries had a refetchInterval
 * under a five-minute global staleTime with refetchOnWindowFocus off — a
 * colleague's change, or a new alert rolling in, stayed invisible until a
 * reload.
 *
 * WHAT THIS PINS. Section 1 exercises server/offenseActivityLog.ts's pure
 * half. Sections 2-3 drive the REAL PATCH over HTTP against a real database
 * and read offense_activities back (one row per change, none for a no-op),
 * then GET /activities as the page does. Section 4 exercises the page's
 * History list (the activities, newest first, beside the Comments thread the
 * notes became) and pins the polling and the activities query.
 *
 * Run: DATABASE_URL=… npx tsx tests/offense-page-feeds-and-refreshes.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { offenseChangeRows } from "../server/offenseActivityLog";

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

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const analystA = randomUUID();
const offenseId = randomUUID();

async function cleanup() {
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
}

async function main() {
  console.log("\n=== 1. the pure half: which changes get a row ===");
  {
    const before = { status: "open", severity: "high", assignedTo: null };
    const rows = offenseChangeRows(before, { status: "investigating", severity: "high", assignedTo: "u-1", riskScore: 9 }, "patch");
    ok(rows.length === 2, `status and owner changed, severity did not: two rows  [${rows.length}]`);
    ok(rows[0].activityType === "status_changed" && rows[0].description === "Status changed from open to investigating" && rows[0].metadata.to === "investigating",
      "the status row says from and to");
    ok(rows[1].activityType === "assigned" && rows[1].description === "Assigned to u-1", "the owner row names the assignee");
    ok(offenseChangeRows(before, { assignedTo: null }, "patch").length === 0, "unassigning an unassigned offense is not a change");
    ok(offenseChangeRows({ ...before, assignedTo: "u-1" }, { assignedTo: null }, "patch")[0]?.description === "Unassigned", "…but clearing a real owner is");
    ok(offenseChangeRows(before, { severity: "critical" }, "patch")[0]?.activityType === "updated", "a severity change is an `updated` row");
  }

  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  await ensureCaseTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `feed-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,'Worked on the page','d','medium','open','authentication','sshd',40)`, [offenseId, tenantA]);
    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    async function patch(body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}/api/offenses/${offenseId}`, {
        method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      return { status: res.status, body: await res.json().catch(() => ({})) };
    }
    const rows = async () =>
      (await pool.query(`SELECT activity_type, description, user_id, metadata FROM offense_activities WHERE offense_id = $1 ORDER BY created_at`, [offenseId])).rows as
        Array<{ activity_type: string; description: string; user_id: string | null; metadata: any }>;

    console.log("\n=== 2. the real PATCH writes the offense's history ===");
    {
      const r1 = await patch({ status: "investigating" });
      ok(r1.status === 200, `status PATCH lands  [${r1.status}]`);
      let all = await rows();
      ok(all.length === 1 && all[0].activity_type === "status_changed" && all[0].metadata?.from === "open" && all[0].metadata?.to === "investigating",
        `one status_changed row, open → investigating  [${all[0]?.description}]`);
      ok(all[0]?.user_id === analystA, "…attributed to the analyst who made it");
      const r2 = await patch({ severity: "critical" });
      all = await rows();
      ok(r2.status === 200 && all.length === 2 && all[1].activity_type === "updated" && /Severity changed from medium to critical/.test(all[1].description),
        `a severity change writes an updated row  [${all[1]?.description}]`);
      const r3 = await patch({ assignedTo: analystA });
      all = await rows();
      ok(r3.status === 200 && all.length === 3 && all[2].activity_type === "assigned" && all[2].metadata?.to === analystA,
        `an assignment writes an assigned row  [${all[2]?.description}]`);
      const r4 = await patch({ status: "investigating", riskScore: 55 });
      all = await rows();
      ok(r4.status === 200 && all.length === 3, "a PATCH that changes none of the three writes no row");
    }

    console.log("\n=== 3. the page's route returns them, newest first ===");
    {
      const res = await fetch(`http://127.0.0.1:${port}/api/offenses/${offenseId}/activities`);
      const list: any[] = await res.json();
      ok(res.status === 200 && list.length === 3, `GET /activities answers the three rows  [${res.status} / ${list.length}]`);
      ok(list[0]?.activityType === "assigned" && list[2]?.activityType === "status_changed", "…newest first");
    }

    console.log("\n=== 4. the page lists them as the offense's History, beside its Comments, and polls ===");
    {
      // The history used to be interleaved with the notes in one "Case Activity
      // Feed". Notes are the offense's Comments now (one thread, every analyst
      // page — tests/notes-and-comments-are-one-thread.test.ts); the history
      // rows are listed beside it, newest first, and still name who did what.
      const { offenseHistory } = await import("../client/src/lib/commentThread");
      const history = offenseHistory(
        [
          { id: "a1", activityType: "status_changed", description: "Status changed from open to investigating", userId: "u1", createdAt: "2026-10-06T10:05:00Z" },
          { id: "a2", activityType: "assigned", description: "Assigned to u1", userId: null, createdAt: "2026-10-06T09:00:00Z" },
          { id: "a3", activityType: "updated", description: "Severity changed from medium to critical", userId: "u1", createdAt: "2026-10-06T10:00:00Z" },
        ],
        (uid) => (uid === "u1" ? "Grace Hopper" : "?"),
      );
      ok(history.map((e) => e.id).join(",") === "a1,a3,a2", `the history reads newest first  [${history.map((e) => e.id).join(",")}]`);
      ok(history[0].author === "Grace Hopper" && history[0].type === "status_changed", "an activity names its analyst through the directory and carries its type");
      ok(history[2].author === "ExSIEM", "…and a system-written row says so");

      const page = read("client/src/pages/offense-detail.tsx");
      ok(/const OFFENSE_PAGE_POLL_MS = 30_000;/.test(page), "the page declares a 30s poll");
      const polls = page.match(/refetchInterval: OFFENSE_PAGE_POLL_MS,/g) ?? [];
      ok(polls.length >= 5, `…applied to the offense, artifacts, logs, notes and activities queries  [${polls.length}]`);
      ok(/queryKey: \[`\/api\/offenses\/\$\{id\}\/activities`\],/.test(page), "the page reads GET /activities");
      ok(/<OffenseHistory activities=\{offenseActivities\} userLabel=\{userLabel\} \/>/.test(page),
        "…and hands them to the History beside the Comments");
      ok(/`\/api\/offenses\/\$\{id\}\/activities`, "\/api\/offenses"/.test(page), "a change made on the page refreshes the history at once");
      ok(/const history = offenseHistory\(activities, userLabel\);/.test(page) && /\{history\.map\(\(entry\) => \(/.test(page),
        "the History renders that list");
      const routes = read("server/routes.ts");
      ok(/const offense = await storage\.updateOffense\(id, updateData\);\s*await recordOffenseChanges\(id, req\.user\?\.id \?\? req\.user\?\.claims\?\.sub \?\? null, existingOffense as any, updateData, "patch"\);/.test(routes),
        "the PATCH records the change right after the row lands");
      const readme = read("README.md");
      ok(/\*\*The offense page refreshes itself\*\*/.test(readme) && /\*\*History carries the offense's own record\*\*/.test(readme),
        "README's Offenses row says the page refreshes and the History carries the record");
    }
  } finally {
    server.close();
    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `no residue for ${tenantA.slice(0, 8)}  ${JSON.stringify(residue.byTable)}`);
    await pool.end();
  }

  console.log(`\n=== offense-page-feeds-and-refreshes: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
