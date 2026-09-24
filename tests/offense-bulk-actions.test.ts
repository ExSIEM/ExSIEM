/**
 * The offense queue can be worked more than one row at a time.
 *
 * WHAT THIS REPRODUCES. Three bulk routes have existed for a long time —
 * POST /api/offenses/bulk/acknowledge, /bulk/close and
 * POST /api/siem/offenses/bulk/update — tenant-scoped, terminal-state guarded,
 * MTTR-correct, reporting the rows they actually changed. NOTHING in the client
 * called any of them. The alerts page got its bulk bar; the offenses list never
 * did. So a night of the same noisy detector had to be worked one row at a
 * time, or not at all — which is how a queue stops being a queue.
 *
 * WHAT IS CHECKED, against the REAL registered routes and a real database
 * (express + a stand-in session + registerRoutes):
 *
 *   1. Acknowledge moves open → investigating and reports the count it changed.
 *   2. Close sets closed AND preserves each row's FIRST resolution time, so a
 *      bulk close does not inflate MTTR — the subtlety a hand-rolled bulk
 *      update gets wrong, and the reason these routes are worth reaching.
 *   3. A closed offense in the selection is NOT reopened, and `updated` says so
 *      rather than echoing the number of ids sent.
 *   4. Another tenant's offense id in the same list is untouched.
 *   5. Bulk assign works, and refuses an assignee outside the tenant.
 *   6. The list page carries the selection UI and calls all three routes — and
 *      the row checkbox does not open the row it sits on.
 *
 * Run: DATABASE_URL=… npx tsx tests/offense-bulk-actions.test.ts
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
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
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
const analystA = randomUUID();
const strangerB = randomUUID();
const openOne = randomUUID(), openTwo = randomUUID(), alreadyClosed = randomUUID(), resolvedEarlier = randomUUID();
const theirs = randomUUID();

async function cleanup() {
  try {
    await pool.query(`DELETE FROM offenses WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM users WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [tenantA, tenantB]);
  } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `bulk-A-${S}`, `a-${S}@example.test`, tenantB, `bulk-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Ada','Lovelace',$3,'analyst'), ($4,$5,'Other','Tenant',$6,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA, strangerB, `stranger-${S}@example.test`, tenantB]);
    const mk = (id: string, tenant: string, status: string, resolvedAt: string | null) =>
      pool.query(
        `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, resolved_at)
         VALUES ($1,$2,$3,'d','high',$4,'authentication','sshd',70,$5)`,
        [id, tenant, `bulk ${id.slice(0, 4)}`, status, resolvedAt]);
    await mk(openOne, tenantA, "open", null);
    await mk(openTwo, tenantA, "open", null);
    await mk(alreadyClosed, tenantA, "closed", null);
    // Resolved two hours ago: the close below must NOT overwrite that stamp.
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, resolved_at)
       VALUES ($1,$2,'resolved earlier','d','high','resolved','authentication','sshd',70, NOW() - INTERVAL '2 hours')`,
      [resolvedEarlier, tenantA]);
    await mk(theirs, tenantB, "open", null);

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };
    const post = async (path: string, body: unknown) => {
      const res = await fetch(`http://127.0.0.1:${port}${path}`, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    };
    const row = async (id: string) =>
      (await pool.query(`SELECT status, assigned_to, resolved_at FROM offenses WHERE id = $1`, [id])).rows[0];

    console.log("\n=== 1. acknowledge takes a page of offenses at once ===");
    {
      const r = await post("/api/offenses/bulk/acknowledge", { offenseIds: [openOne, openTwo] });
      ok(r.status === 200, `the route answers  [${r.status}]`);
      ok((await row(openOne)).status === "investigating" && (await row(openTwo)).status === "investigating",
        "both offenses are now investigating — the state that says somebody has them");
      ok(r.body?.updated === 2, `…and it reports what it changed  [${r.body?.updated}]`);
    }

    console.log("\n=== 2. closing in bulk keeps each offense's FIRST resolution time ===");
    {
      const before = (await row(resolvedEarlier)).resolved_at;
      const r = await post("/api/offenses/bulk/close", { offenseIds: [openOne, resolvedEarlier] });
      ok(r.status === 200 && (await row(openOne)).status === "closed", `the open one closes  [${r.status}]`);
      ok((await row(openOne)).resolved_at !== null, "…and gets a resolution time, so it counts toward MTTR");
      const after = (await row(resolvedEarlier)).resolved_at;
      ok(new Date(after).getTime() === new Date(before).getTime(),
        "…while one resolved two hours ago KEEPS that stamp — a bulk close must not inflate MTTR");
    }

    console.log("\n=== 3. what is already closed is not quietly reopened ===");
    {
      const r = await post("/api/offenses/bulk/acknowledge", { offenseIds: [alreadyClosed, openTwo] });
      ok((await row(alreadyClosed)).status === "closed", "a closed offense stays closed");
      ok(r.body?.updated === 1,
        `…and the count is the rows it really changed, not the ids it was sent  [${r.body?.updated} of 2]`);
    }

    console.log("\n=== 4. another tenant's offense cannot be swept up in the list ===");
    {
      await post("/api/offenses/bulk/close", { offenseIds: [theirs] });
      ok((await row(theirs)).status === "open", "it is untouched, even though its id was in the body");
    }

    console.log("\n=== 5. bulk assign, and only to somebody in this tenant ===");
    {
      const r = await post("/api/siem/offenses/bulk/update", { offenseIds: [openTwo], assignedTo: analystA });
      ok(r.status === 200 && (await row(openTwo)).assigned_to === analystA,
        `the selection is assigned  [${r.status}]`);
      const bad = await post("/api/siem/offenses/bulk/update", { offenseIds: [openTwo], assignedTo: strangerB });
      ok(bad.status === 400 && (await row(openTwo)).assigned_to === analystA,
        `…and an assignee from another tenant is refused, leaving the owner alone  [${bad.status}]`);
    }

    console.log("\n=== 6. the list page can actually reach all three ===");
    {
      const src = stripComments(read("client/src/pages/offenses.tsx"));
      for (const [url, what] of [
        ["/api/offenses/bulk/acknowledge", "acknowledge"],
        ["/api/offenses/bulk/close", "close"],
        ["/api/offenses/bulk/update", "assign"],
      ] as Array<[string, string]>) {
        ok(new RegExp(`apiJson<any>\\("${url.replace(/\//g, "\\/")}", "POST"`).test(src),
          `the page calls the bulk ${what} route`);
      }
      ok(/data-testid="bar-offense-bulk-actions"/.test(src) && /data-testid="checkbox-select-all-offenses"/.test(src),
        "…from a selection bar with a select-all for the page");
      ok(/data-testid=\{`checkbox-offense-\$\{offense\.id\}`\}/.test(src),
        "…and a checkbox on every row");
      // The row is a click target that opens the offense. A checkbox inside it
      // that does not stop the event selects AND navigates away in one click.
      const rowBox = /<div className="pr-3 pt-1" onClick=\{\(e\) => e\.stopPropagation\(\)\}>[\s\S]{0,400}?<\/div>/.exec(src)?.[0] ?? "";
      ok(/<Checkbox/.test(rowBox),
        "…whose click does not also open the row it is sitting on");
      // Section 3 proves the server can change fewer rows than you selected.
      // The page has to SAY so, or a silent no-op reads as success.
      ok(/\(data\?\.updated \?\? 0\) < selectedOffenseIds\.size/.test(src)
         && /already in a state this does not reopen/.test(src),
        "…and the toast says so when fewer rows changed than were selected");
    }
  } finally {
    await cleanup();
    server.close();
    await pool.end();
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} offense-bulk-actions: ${passed} passed, ${failed} failed`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch(async (e) => { console.error(e); await cleanup(); process.exit(1); });
