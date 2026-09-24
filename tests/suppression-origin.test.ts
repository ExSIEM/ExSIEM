/**
 * Silencing a pattern from an investigation is recorded on the investigation.
 *
 * WHAT THIS REPRODUCES. The tuning dialog creates its rule through
 * POST /api/siem/suppression-rules, and nothing was written back to the object
 * it was tuned FROM. The rule carried the origin in prose — "Proposed from case
 * 4f21c8a3…" — which is a sentence, not a record: you could not ask a case what
 * had been silenced while working it, and the case timeline, which is the
 * investigation's memory, showed nothing at all. Six weeks later an alert that
 * stopped arriving reads as an environment that went quiet.
 *
 * WHAT IT CHECKS, against the REAL registered route and a real database
 * (express + a stand-in session + registerRoutes, the harness from
 * tests/tenant-patch-honest-result.test.ts):
 *
 *   1. Creating a rule with originCaseId writes a `suppression_created` row on
 *      that case, naming the rule and its conditions, and bumps activity_count.
 *   2. It RESCORES the case. case_activities.created_at feeds last_activity_at
 *      in caseTriage's SCORE_SOURCE_SQL, so a timeline row written without a
 *      rescore leaves the queue sorting on a number that is no longer true.
 *   3. An originCaseId belonging to ANOTHER tenant writes nothing — and the
 *      rule is still created, because annotation is not authorization and the
 *      operator asked for a rule.
 *   4. The offense path writes an `action_taken` note on the offense.
 *   5. The analyst-facing POST /api/cases/:id/activities REFUSES
 *      `suppression_created`, so an entry of that kind on a timeline always
 *      corresponds to a rule that really exists — the same guarantee
 *      playbook_run, ai_summary and info_request already have.
 *
 * Run: DATABASE_URL=… npx tsx tests/suppression-origin.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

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
const tenantB = randomUUID();
const devA = randomUUID();
const caseA = randomUUID();
const caseB = randomUUID();
const offenseA = randomUUID();

const COND = [{ field: "sourceIp", operator: "equals", value: "192.0.2.45" }];

async function cleanup() {
  try {
    await pool.query(`DELETE FROM suppression_rules WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM case_activities WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM cases WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM offense_notes WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM offenses WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM users WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [tenantA, tenantB]);
  } catch { /* best effort */ }
}

async function main() {
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  await ensureCaseTables();

  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  // server/index.ts registers the case surface separately from registerRoutes;
  // without this the /api/cases/* paths 404 here and section 5 would be
  // asserting on a route that is not mounted rather than on its allow-list.
  registerCaseRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `sup-A-${S}`, `a-${S}@example.test`, tenantB, `sup-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Dev','Eloper',$3,'content_developer')`,
      [devA, `dev-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,'Nightly noise','d','high','open','authentication','sshd',70)`, [offenseA, tenantA]);
    await pool.query(
      `INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, offense_id)
       VALUES ($1,$2,'Backup logon noise','d','open','medium','medium','authentication',$3),
              ($4,$5,'Their case','d','open','high','high','authentication',NULL)`,
      [caseA, tenantA, offenseA, caseB, tenantB]);

    SESSION = { nativeUserId: devA, loginAt: Date.now() };
    const post = async (path: string, body: unknown) => {
      const res = await fetch(`http://127.0.0.1:${port}${path}`, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    };
    const activities = async (cid: string) =>
      (await pool.query(
        `SELECT activity_type, content, new_value, performed_by FROM case_activities WHERE case_id = $1 ORDER BY created_at`, [cid])).rows;
    const caseRow = async (cid: string) =>
      (await pool.query(`SELECT activity_count, triage_score, triage_scored_at FROM cases WHERE id = $1`, [cid])).rows[0];

    console.log("\n=== 1. tuning from a case lands on that case's timeline ===");
    const before = await caseRow(caseA);
    {
      const r = await post("/api/siem/suppression-rules", {
        name: `svc_backup from one host — ${S}`, description: "d", conditions: COND,
        suppressDurationMinutes: 0, reason: "backup service account", originCaseId: caseA,
      });
      ok(r.status === 201, `the rule is created  [${r.status}]`);
      const rows = await activities(caseA);
      const entry = rows.find((x: any) => x.activity_type === "suppression_created");
      ok(entry !== undefined, `…and a suppression_created row is on the case  [${rows.length} activit(ies)]`);
      ok(/sourceIp equals "192\.0\.2\.45"/.test(entry?.content ?? ""),
        `…naming what was silenced, not just that something was  [${(entry?.content ?? "").slice(0, 70)}…]`);
      ok(entry?.new_value === r.body?.id,
        "…and carrying the rule's id, so the entry can be traced to the rule that exists");
      ok(entry?.performed_by === devA, "…attributed to the person who created it");
      const after = await caseRow(caseA);
      ok(Number(after.activity_count) === Number(before.activity_count ?? 0) + 1,
        `…and the case's activity count moves with it  [${before.activity_count} → ${after.activity_count}]`);
    }

    console.log("\n=== 2. …and the queue's ordering is refreshed, because a timeline row is a score input ===");
    {
      const after = await caseRow(caseA);
      ok(after.triage_scored_at !== null,
        `the case was rescored when the row was written  [scored_at ${after.triage_scored_at ? "set" : "null"}]`);
      const triage = stripComments(read("server/caseTriage.ts"));
      ok(/MAX\(a\.created_at\) FROM case_activities/.test(triage),
        "…and last_activity_at really is read from case_activities, so that is not a coincidence");
      const origin = stripComments(read("server/suppressionOrigin.ts"));
      ok(/await rescoreCases\(\[caseId\]\)/.test(origin),
        "…by this module itself, which is the rule tests/case-triage-freshness.test.ts derives");
    }

    console.log("\n=== 3. another tenant's case is not annotated, and the rule is still created ===");
    {
      const r = await post("/api/siem/suppression-rules", {
        name: `cross-tenant attempt — ${S}`, description: "d", conditions: COND,
        suppressDurationMinutes: 0, reason: "r", originCaseId: caseB,
      });
      ok(r.status === 201, `the rule the operator asked for is still created  [${r.status}]`);
      ok((await activities(caseB)).length === 0,
        "…and nothing is written onto the other tenant's case");
    }

    console.log("\n=== 4. tuning from an offense lands on the offense ===");
    {
      await post("/api/siem/suppression-rules", {
        name: `from the issue — ${S}`, description: "d", conditions: COND,
        suppressDurationMinutes: 0, reason: "r", originOffenseId: offenseA,
      });
      const notes = (await pool.query(
        `SELECT title, content, note_type, author_id FROM offense_notes WHERE offense_id = $1`, [offenseA])).rows;
      ok(notes.length === 1, `one note on the offense  [${notes.length}]`);
      ok(notes[0]?.note_type === "action_taken" && /sourceIp equals/.test(notes[0]?.content ?? ""),
        `…recorded as an action taken, naming the conditions  [${notes[0]?.note_type}]`);
      ok(notes[0]?.author_id === devA, "…attributed to whoever created the rule");
    }

    console.log("\n=== 5. the timeline type cannot be forged by hand ===");
    {
      const r = await post(`/api/cases/${caseA}/activities`, {
        content: "we definitely suppressed this", activityType: "suppression_created",
      });
      ok(r.status === 400,
        `the analyst-facing activities route refuses suppression_created  [${r.status}]`);
      const rows = await activities(caseA);
      ok(rows.filter((x: any) => x.activity_type === "suppression_created").length === 1,
        `…so the only such row is the one the rule wrote  [${rows.filter((x: any) => x.activity_type === "suppression_created").length}]`);
      const cr = stripComments(read("server/caseRoutes.ts"));
      ok(/VALID_ACTIVITY_TYPES = new Set\(\[[^\]]*\]\)/.test(cr)
         && !/VALID_ACTIVITY_TYPES = new Set\(\[[^\]]*suppression_created/.test(cr),
        "…and it is absent from that route's allow-list at source, beside playbook_run and ai_summary");
    }

    console.log("\n=== 6. the dialog sends the object it was opened on ===");
    {
      const dlg = stripComments(read("client/src/components/TuneDialog.tsx"));
      // Scoped to the CREATE CALL's own object literal. A file-wide match found
      // the two names in the component's props list instead, and stayed green
      // with both deleted from the request body — the props are what the page
      // passes IN, not what the server is told.
      const createBody = /apiJson\("\/api\/siem\/suppression-rules", "POST", \{([\s\S]*?)\n\s*\}\)/.exec(dlg)?.[1] ?? "";
      ok(/\boriginCaseId\b/.test(createBody) && /\boriginOffenseId\b/.test(createBody),
        `the create body itself carries the origin ids  [${createBody ? "body found" : "no create call found"}]`);
      const cd = stripComments(read("client/src/pages/case-detail.tsx"));
      const od = stripComments(read("client/src/pages/offense-detail.tsx"));
      ok(/originCaseId=\{caseData\?\.id\}/.test(cd), "the case page passes its case");
      ok(/originOffenseId=\{offense\.id\}/.test(od), "the offense page passes its offense");
    }
  } finally {
    await cleanup();
    server.close();
    await pool.end();
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} suppression-origin: ${passed} passed, ${failed} failed`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch(async (e) => { console.error(e); await cleanup(); process.exit(1); });
