/**
 * Settling a case can settle its offense in the same request; offense `r` asks which conclusion.
 *
 * WHAT WAS WRONG. PATCH /api/cases/:id never touched the linked offense
 * (caseRoutes.ts) and PATCH /api/offenses/:id only auto-created cases
 * (routes.ts), so a case resolved as a false positive left its offense open
 * in the queue and the analyst went to the offense page to say the same
 * thing again. The case page's Linked Offense card was a badge with no
 * control. And `r` meant two things: on the offense page it resolved
 * immediately with no choice (offense-detail.tsx), on the case page it
 * opened the disposition dialog.
 *
 * WHAT THIS PINS. Sections 1-3 drive the REAL case PATCH over HTTP against a
 * real database with `settleOffense: true` and read the offense back: a
 * true-positive resolution resolves the offense (resolvedAt stamped, feed row
 * attributed to the case, case timeline row), a false-positive disposition
 * marks it a false positive, no flag leaves it alone, an already-closed
 * offense is left alone without failing the case, and the response says
 * what it did. Section 4 pins both pages: the dialog's option and what it
 * sends, and offense `r` opening the three-way picker behind the same guard
 * as the other dialogs.
 *
 * Run: DATABASE_URL=… npx tsx tests/case-settles-its-offense.test.ts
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
import { offenseStatusForDisposition } from "../server/caseSettlesOffense";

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
// Four offenses, four cases: resolved-TP, closed-FP, resolved with no flag, settled against a closed offense.
const O = { tp: randomUUID(), fp: randomUUID(), noflag: randomUUID(), closed: randomUUID() };
const C = { tp: randomUUID(), fp: randomUUID(), noflag: randomUUID(), closed: randomUUID() };

async function cleanup() {
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
}

async function main() {
  console.log("\n=== 0. the mapping ===");
  ok(offenseStatusForDisposition("false_positive") === "false_positive", "a false-positive case marks the offense a false positive");
  for (const d of ["true_positive", "benign", "duplicate", null]) ok(offenseStatusForDisposition(d) === "resolved", `${d ?? "no disposition"} resolves it`);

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
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `settle-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    for (const [k, id] of Object.entries(O)) {
      await pool.query(
        `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
         VALUES ($1,$2,$3,'d','high',$4,'authentication','sshd',70)`,
        [id, tenantA, `offense ${k} ${S}`, k === "closed" ? "closed" : "investigating"]);
    }
    for (const [k, id] of Object.entries(C)) {
      await pool.query(
        `INSERT INTO cases (id, tenant_id, title, status, priority, severity, offense_id, created_by) VALUES ($1,$2,$3,'in_progress','high','high',$4,$5)`,
        [id, tenantA, `case ${k} ${S}`, (O as any)[k], analystA]);
    }
    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    async function patch(caseId: string, body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}/api/cases/${caseId}`, {
        method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      return { status: res.status, body: await res.json().catch(() => ({})) };
    }
    const offense = async (id: string) =>
      (await pool.query(`SELECT status, resolved_at FROM offenses WHERE id = $1`, [id])).rows[0] as { status: string; resolved_at: string | null };
    const feed = async (id: string) =>
      (await pool.query(`SELECT activity_type, description, metadata FROM offense_activities WHERE offense_id = $1`, [id])).rows as any[];
    const timeline = async (id: string) =>
      (await pool.query(`SELECT activity_type, content, old_value, new_value FROM case_activities WHERE case_id = $1`, [id])).rows as any[];

    console.log("\n=== 1. a true-positive resolution resolves the offense, in the same request ===");
    {
      const r = await patch(C.tp, { status: "resolved", disposition: "true_positive", settleOffense: true });
      const o = await offense(O.tp);
      ok(r.status === 200 && r.body?.status === "resolved", `the case resolves  [${r.status}]`);
      ok(o.status === "resolved" && o.resolved_at !== null, `…and the offense IS resolved, with resolvedAt stamped  [${o.status} / ${o.resolved_at}]`);
      ok(r.body?.offenseSettled?.to === "resolved" && r.body?.offenseSettled?.from === "investigating",
        `…and the response says so  [${JSON.stringify(r.body?.offenseSettled)}]`);
      const f = await feed(O.tp);
      ok(f.length === 1 && f[0].activity_type === "status_changed" && f[0].metadata?.source === "case",
        `the offense's own feed records it as coming from the case  [${f[0]?.description}]`);
      const t = await timeline(C.tp);
      ok(t.some((a) => a.activity_type === "linked_offense" && /marked resolved with the case/.test(a.content) && a.new_value === "resolved"),
        "…and the case timeline records what it did to the offense");
    }

    console.log("\n=== 2. a false-positive disposition marks the offense a false positive ===");
    {
      const r = await patch(C.fp, { status: "closed", disposition: "false_positive", settleOffense: true });
      const o = await offense(O.fp);
      ok(r.status === 200 && o.status === "false_positive", `closed as a false positive → offense false_positive  [${r.status} / ${o.status}]`);
      ok(r.body?.offenseSettled?.to === "false_positive", "…and the response says so");
    }

    console.log("\n=== 3. no flag leaves the offense alone; an already-closed offense is nothing to do ===");
    {
      const r = await patch(C.noflag, { status: "resolved", disposition: "benign" });
      const o = await offense(O.noflag);
      ok(r.status === 200 && o.status === "investigating", `without settleOffense the offense is untouched  [${o.status}]`);
      ok(!("offenseSettled" in (r.body ?? {})), "…and the response does not claim otherwise");
      const c = await patch(C.closed, { status: "resolved", disposition: "true_positive", settleOffense: true });
      const oc = await offense(O.closed);
      ok(c.status === 200 && c.body?.status === "resolved", `the case against a closed offense still resolves  [${c.status}]`);
      ok(oc.status === "closed" && !("offenseSettled" in (c.body ?? {})), "…the closed offense stays closed and the response does not claim a change");
      ok((await feed(O.closed)).length === 0, "…with nothing written to its feed");
      const stale = await patch(C.noflag, { settleOffense: true, title: "renamed" });
      ok(stale.status === 200 && (await offense(O.noflag)).status === "investigating",
        "settleOffense on a request that does not settle the case does nothing");
    }

    console.log("\n=== 4. both pages ===");
    {
      const detail = read("client/src/pages/case-detail.tsx");
      ok(/data-testid="checkbox-settle-offense"/.test(detail) && /const offenseSettleable = !!linkedOffense && linkedOffense\.status !== "closed" && linkedOffense\.status !== "false_positive";/.test(detail),
        "the Resolve dialog offers to settle the linked offense when there is one that can be");
      ok(/onClick=\{\(\) => onResolve\(disposition, notes, offenseSettleable && settleOffense\)\}/.test(detail)
         && /\{ status: settleStatus, disposition, resolutionNotes, settleOffense \}/.test(detail),
        "…and sends settleOffense with the verdict");
      ok(/const offenseTarget = disposition === "false_positive" \? "false positive" : "resolved";/.test(detail),
        "…saying what the offense will become for the chosen disposition");
      ok(/queryKey: \[`\/api\/offenses\/\$\{caseData\?\.offenseId\}`\],/.test(detail), "the page reads the linked offense (the card's own cached key) for the option");

      const od = read("client/src/pages/offense-detail.tsx");
      ok(/case "r":\s*e\.preventDefault\(\);\s*if \(frozen\) \{ refuse\(\); return; \}\s*setSettleOpen\(true\);/.test(od),
        "offense `r` opens the settle picker (still refusing on a frozen offense)");
      ok(!/case "r":[\s\S]{0,200}?setStatus\.mutate\("resolved"\)/.test(od), "…and no longer resolves blind");
      for (const v of ["resolved", "false_positive", "closed"]) ok(new RegExp(`\\{ value: "${v}", label: "`).test(od), `the picker offers ${v}`);
      ok(/data-testid="dialog-settle-offense"/.test(od) && /onClick=\{\(\) => setStatus\.mutate\(opt\.value, \{ onSettled: \(\) => setSettleOpen\(false\) \}\)\}/.test(od),
        "…each through the same status mutation the action row uses");
      ok(/if \(tuneOpen \|\| shortcutsOpen \|\| isArtifactDialogOpen \|\| settleOpen\) return;/.test(od), "…and the picker silences the page's keys while open");
      ok(/\["r", "Settle: resolve, mark a false positive or close \(opens a picker\)"\]/.test(od), "the help row says so");

      const routes = read("server/caseRoutes.ts");
      ok(/if \(statusChanged && TERMINAL_CASE_STATUSES\.has\(status\) && settleOffense === true && linkedOffenseId\) \{/.test(routes),
        "the route settles only when the case settles in this request and was asked to");
      const readme = read("README.md");
      ok(/\*\*Settling a case can settle its offense\*\*/.test(readme) && /`r` opens a settle picker/.test(readme),
        "README says the dialog offers it and that offense `r` asks which conclusion");
    }
  } finally {
    server.close();
    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `no residue for ${tenantA.slice(0, 8)}  ${JSON.stringify(residue.byTable)}`);
    await pool.end();
  }

  console.log(`\n=== case-settles-its-offense: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
