/**
 * Every edit to a case is on its timeline, and assignment rows name the analyst.
 *
 * WHAT WAS WRONG. PATCH /api/cases/:id wrote a timeline row for three things
 * — status_change, assignment, sla_breach (caseRoutes.ts) — and nothing
 * else. Priority, severity, SLA deadline, tags, title, category and the
 * linked offense changed silently; the page's Escalate button (a priority
 * write to critical) left no row although the `escalation` type existed in
 * the schema. Assignment rows rendered oldValue → newValue as raw user ids
 * on a page that had userLabel() in scope.
 *
 * WHAT THIS PINS. Section 1 exercises server/caseFieldChanges.ts directly
 * (which edits get a row, what it says, no row for a no-op). Sections 2-3
 * drive the REAL route over HTTP against a real database and read
 * case_activities back: one field_change row per changed field with old
 * and new values; an escalation row for the Escalate button; nothing for an
 * unchanged value; the analyst-facing activity POST still rejects the new
 * type. Section 4 pins the page: the Escalate button marks itself, the new
 * type has an icon, and assignment rows go through userLabel.
 *
 * Run: DATABASE_URL=… npx tsx tests/case-timeline-records-every-edit.test.ts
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
import { caseFieldChangeRows } from "../server/caseFieldChanges";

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
const caseId = randomUUID();
const offenseId = randomUUID();

async function cleanup() {
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
}

async function main() {
  console.log("\n=== 1. the pure half: which edits get a row ===");
  {
    const prev = { title: "Old", priority: "medium", severity: "medium", category: null, tags: ["a"], slaDeadline: null, offenseId: null };
    const rows = caseFieldChangeRows(prev, { priority: "high", tags: ["a", "b"], title: "Old", updatedAt: new Date() }, {});
    ok(rows.length === 2, `two changed fields, two rows (title unchanged, updatedAt untracked)  [${rows.length}]`);
    ok(rows.some((r) => r.activityType === "field_change" && r.content === "Priority changed from medium to high" && r.oldValue === "medium" && r.newValue === "high"),
      "a priority edit says what it was and what it is");
    ok(rows.some((r) => r.content === "Tags changed from a to a, b"), "tags are rendered as a list");
    const esc = caseFieldChangeRows(prev, { priority: "critical", status: "in_progress" }, { escalation: true });
    ok(esc.length === 1 && esc[0].activityType === "escalation" && /Escalated: priority medium → critical/.test(esc[0].content),
      "the Escalate button's priority write becomes an escalation row, not a plain edit");
    const noop = caseFieldChangeRows(prev, { priority: "medium", tags: ["a"] }, {});
    ok(noop.length === 0, "writing the same value is not an edit");
    const sla = caseFieldChangeRows(prev, { slaDeadline: new Date("2026-10-07T12:00:00Z") }, {});
    ok(sla.length === 1 && sla[0].newValue === "2026-10-07T12:00:00.000Z" && sla[0].oldValue === "—", "an SLA deadline is rendered as ISO, and an empty one as a dash");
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
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `tl-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,'Linked later','d','high','open','authentication','sshd',70)`, [offenseId, tenantA]);
    await pool.query(
      `INSERT INTO cases (id, tenant_id, title, status, priority, severity, created_by) VALUES ($1,$2,'Original title','open','medium','medium',$3)`,
      [caseId, tenantA, analystA]);

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    async function patch(body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}/api/cases/${caseId}`, {
        method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      return { status: res.status, body: await res.json().catch(() => ({})) };
    }
    const rows = async () =>
      (await pool.query(`SELECT activity_type, content, old_value, new_value FROM case_activities WHERE case_id = $1 ORDER BY created_at, content`, [caseId])).rows as
        Array<{ activity_type: string; content: string; old_value: string | null; new_value: string | null }>;

    console.log("\n=== 2. each changed field writes its row through the real route ===");
    {
      const deadline = "2026-10-07T12:00:00.000Z";
      const r = await patch({ priority: "high", severity: "critical", title: "Renamed", tags: ["phishing", "vip"], slaDeadline: deadline, category: "intrusion", offenseId });
      ok(r.status === 200, `the PATCH lands  [${r.status}]`);
      const all = await rows();
      const fc = all.filter((a) => a.activity_type === "field_change");
      ok(fc.length === 7, `seven field_change rows for seven changed fields  [${fc.length}: ${fc.map((a) => a.content.split(" changed")[0]).join(", ")}]`);
      const by = (prefix: string) => fc.find((a) => a.content.startsWith(prefix));
      ok(by("Priority")?.old_value === "medium" && by("Priority")?.new_value === "high", "priority: medium → high");
      ok(by("Severity")?.old_value === "medium" && by("Severity")?.new_value === "critical", "severity: medium → critical");
      ok(by("Title")?.old_value === "Original title" && by("Title")?.new_value === "Renamed", "title: old → new");
      ok(by("Tags")?.new_value === "phishing, vip", "tags: the new list");
      ok(by("SLA deadline")?.new_value === deadline && by("SLA deadline")?.old_value === "—", "SLA deadline: none → the ISO deadline");
      ok(by("Category")?.new_value === "intrusion", "category: set");
      ok(by("Linked offense")?.new_value === offenseId, "linked offense: the id");
      const again = await patch({ priority: "high", title: "Renamed" });
      ok(again.status === 200 && (await rows()).filter((a) => a.activity_type === "field_change").length === 7,
        "re-sending the same values writes no row");
    }

    console.log("\n=== 3. the Escalate button writes the escalation row; the analyst-facing POST cannot forge the new type ===");
    {
      const r = await patch({ priority: "critical", status: "in_progress", escalation: true });
      const all = await rows();
      const esc = all.filter((a) => a.activity_type === "escalation");
      ok(r.status === 200 && esc.length === 1 && esc[0].old_value === "high" && esc[0].new_value === "critical",
        `one escalation row, high → critical  [${esc.length}: ${esc[0]?.content}]`);
      ok(all.some((a) => a.activity_type === "status_change" && a.new_value === "in_progress"), "…beside the status row it always wrote");
      ok(!all.some((a) => a.activity_type === "field_change" && a.content.startsWith("Priority changed from high to critical")),
        "…and not ALSO a plain priority row for the same write");
      const forge = await fetch(`http://127.0.0.1:${port}/api/cases/${caseId}/activities`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ activityType: "field_change", content: "forged" }),
      });
      ok(forge.status === 400, `POST /activities rejects field_change — only the route writes it  [${forge.status}]`);
    }

    console.log("\n=== 4. the page ===");
    {
      const page = read("client/src/pages/case-detail.tsx");
      ok(/priority: "critical",\s*status: "in_progress",\s*escalation: true,/.test(page), "the Escalate button marks itself as an escalation");
      ok(/case "field_change":\s*return <Pencil/.test(page), "the timeline has an icon for the new type");
      ok(/a\.activityType === "assignment" && \(a\.oldValue \|\| a\.newValue\) \? \(/.test(page)
         && /\{userLabel\(a\.oldValue \|\| undefined\)\} → \{userLabel\(a\.newValue \|\| undefined\)\}/.test(page),
        "assignment rows render both sides through userLabel, not as raw ids");
      const routes = read("server/caseRoutes.ts");
      ok(/for \(const row of caseFieldChangeRows\(prev, updates, req\.body\)\) \{\s*await logActivity\(id, tenantId, row\.activityType, row\.content, userId, row\.oldValue, row\.newValue\);/.test(routes),
        "the route writes the rows after the case row changes, through the same logActivity");
      ok(/"field_change"[,\]]/.test(routes.slice(routes.indexOf("caseActivities = pgTable"), routes.indexOf("caseEvidence = pgTable"))),
        "field_change is a declared activity type");
      const allow = /const VALID_ACTIVITY_TYPES = new Set\(\[[^\]]*\]\)/.exec(routes)?.[0] ?? "";
      ok(allow.length > 0 && !/field_change/.test(allow), "…that the analyst-facing allowlist does not accept");
      const readme = read("README.md");
      ok(/\*\*Every edit is on the timeline\*\*/.test(readme), "README's Cases row says every edit is on the timeline");
    }
  } finally {
    server.close();
    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `no residue for ${tenantA.slice(0, 8)}  ${JSON.stringify(residue.byTable)}`);
    await pool.end();
  }

  console.log(`\n=== case-timeline-records-every-edit: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
