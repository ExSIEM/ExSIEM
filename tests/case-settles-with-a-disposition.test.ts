/**
 * A case cannot be resolved or closed without a disposition — on any path.
 *
 * WHAT WAS WRONG. Two controls settled a case with `{ status }` alone: the
 * case page's Change Status select offered Resolved and Closed and PATCHed
 * the status (case-detail.tsx), and the queue's bulk Close sent
 * `{ status: "closed" }` for every selected case (cases.tsx). The server
 * validated a disposition only when one was supplied (caseRoutes.ts). So the
 * fastest ways to settle recorded no verdict, and everything downstream that
 * reads the disposition — the precision figure, the tuning proposals — lost
 * those cases.
 *
 * WHAT THIS PINS. Sections 1-3 drive the REAL route over HTTP against a real
 * database: a terminal status without a disposition is refused with 400 and
 * the row is untouched; with one it lands; a case that already has one may
 * move resolved → closed on `{ status }` alone (the verdict is kept); a
 * reopened case is undecided again and refuses again; non-terminal statuses
 * are unaffected. Section 4 pins both pages to that contract: the select's
 * terminal choices open the disposition dialog, the dialog settles into the
 * chosen state, and bulk Close carries one disposition for the batch.
 *
 * Run: DATABASE_URL=… npx tsx tests/case-settles-with-a-disposition.test.ts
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

async function cleanup() {
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
}

async function main() {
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
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`,
      [tenantA, `disp-A-${S}`, `a-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO cases (id, tenant_id, title, status, priority, severity, created_by) VALUES ($1,$2,'Needs a verdict','open','medium','medium',$3)`,
      [caseId, tenantA, analystA]);

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    async function patch(body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}/api/cases/${caseId}`, {
        method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }
    const row = async () =>
      (await pool.query(`SELECT status, disposition, closed_at FROM cases WHERE id = $1`, [caseId])).rows[0] as
        { status: string; disposition: string | null; closed_at: string | null };

    console.log("\n=== 1. a terminal status without a disposition is refused, and the row is untouched ===");
    {
      for (const status of ["resolved", "closed"]) {
        const r = await patch({ status });
        const after = await row();
        ok(r.status === 400 && /needs a disposition/i.test(String(r.body?.error)),
          `{ status: "${status}" } alone is a 400 that names the missing disposition  [${r.status} ${JSON.stringify(r.body).slice(0, 70)}]`);
        ok(after.status === "open" && after.disposition === null && after.closed_at === null,
          `…and the case is still open, undecided  [${after.status} / ${after.disposition}]`);
      }
      const n = await patch({ status: "closed", disposition: null });
      ok(n.status === 400, `an explicit null disposition is refused the same way  [${n.status}]`);
    }

    console.log("\n=== 2. non-terminal statuses are unaffected ===");
    {
      const r = await patch({ status: "in_progress" });
      ok(r.status === 200 && (await row()).status === "in_progress", `in_progress needs no verdict  [${r.status}]`);
    }

    console.log("\n=== 3. with a disposition it lands; the verdict carries resolved → closed; reopening clears it ===");
    {
      const r = await patch({ status: "resolved", disposition: "benign", resolutionNotes: "Scheduled maintenance" });
      const after = await row();
      ok(r.status === 200 && after.status === "resolved" && after.disposition === "benign" && after.closed_at !== null,
        `resolved with benign is stored and stamped  [${r.status} / ${after.status} / ${after.disposition}]`);
      const c = await patch({ status: "closed" });
      const closed = await row();
      ok(c.status === 200 && closed.status === "closed" && closed.disposition === "benign",
        `a resolved case with a verdict may be closed on { status } alone — the verdict is kept  [${c.status} / ${closed.disposition}]`);
      const o = await patch({ status: "open" });
      const reopened = await row();
      ok(o.status === 200 && reopened.status === "open" && reopened.disposition === null,
        `reopening clears the disposition — the case is undecided again  [${reopened.disposition}]`);
      const again = await patch({ status: "closed" });
      ok(again.status === 400, `…so closing it again without a verdict is refused again  [${again.status}]`);
      const b = await patch({ status: "closed", disposition: "bogus" });
      ok(b.status === 400 && /Invalid disposition/.test(String(b.body?.error)), `a value outside the list is still refused  [${b.status}]`);
    }

    console.log("\n=== 4. both pages are bound to that contract ===");
    {
      const detail = read("client/src/pages/case-detail.tsx");
      ok(/if \(\(v === "resolved" \|\| v === "closed"\) && !caseData\.disposition\) \{\s*setSettleStatus\(v\);\s*setResolveOpen\(true\);\s*return;\s*\}\s*updateMutation\.mutate\(\{ status: v \}\);/.test(detail),
        "the Change Status select's terminal choices open the disposition dialog (unless a verdict already exists)");
      ok(!/onValueChange=\{\(v\) => updateMutation\.mutate\(\{ status: v \}\)\}/.test(detail),
        "…the bare { status: v } write from the select is gone");
      // The body also carries settleOffense since tests/case-settles-its-offense.test.ts.
      ok(/targetStatus=\{settleStatus\}/.test(detail) && /\{ status: settleStatus, disposition, resolutionNotes, settleOffense \}/.test(detail),
        "the dialog settles into the chosen state with the disposition");
      ok(/case "r":[\s\S]{0,400}?setSettleStatus\("resolved"\);\s*setResolveOpen\(true\);/.test(detail),
        "`r` still opens the dialog, as a resolve");
      ok(/const verb = targetStatus === "closed" \? "Close" : "Resolve";/.test(detail) && /\{verb\} Case/.test(detail),
        "…and the dialog names the state it settles into");

      const queue = read("client/src/pages/cases.tsx");
      ok(/\? \{ status: "closed", disposition \}/.test(queue), "bulk Close sends one disposition for the batch");
      ok(!/\? \{ status: "closed" \}\s*:/.test(queue), "…the bare { status: \"closed\" } is gone");
      ok(/data-testid="select-bulk-disposition"/.test(queue), "…chosen in the bulk dialog");

      const routes = read("server/caseRoutes.ts");
      ok(/if \(status !== undefined && TERMINAL_CASE_STATUSES\.has\(status\) && !prev\.disposition\s*&& \(disposition === undefined \|\| disposition === null\)\) \{/.test(routes),
        "the route's refusal reads the shared terminal set and the case's existing verdict");
    }
  } finally {
    server.close();
    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `no residue for ${tenantA.slice(0, 8)}  ${JSON.stringify(residue.byTable)}`);
    await pool.end();
  }

  console.log(`\n=== case-settles-with-a-disposition: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
