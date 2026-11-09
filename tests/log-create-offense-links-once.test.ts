/**
 * Creating an offense from a log links the log, and the panel stops offering
 * "Create Offense" for it.
 *
 * WHAT THIS REPRODUCES. Log Search's detail panel renders `selectedLog`, a
 * snapshot taken when the row was opened. After POST /api/offenses (with
 * logIds) answered 201, onSuccess toasted, refreshed the offense list and
 * re-ran the search — but never told the snapshot its offenseId, so
 * `!selectedLog.offenseId` kept "Create Offense" live and the natural second
 * click created a SECOND offense for the same log (the route does not dedupe
 * by log, and should not: a log can legitimately relate to several offenses).
 * The 201 body carries the offense, yet the toast offered no way to open it;
 * and a button labelled "Link to Existing Offense" only navigated to the
 * queue — no route links a log to an existing offense (task #129).
 *
 * WHAT IT IS NOW. onSuccess applies { offenseId, offenseTitle } from the 201
 * body to the selected log and to the matching result rows, so the panel
 * shows the linked offense at once; the toast carries an "Open offense"
 * action to /offenses/:id; the button reads "Browse Offenses" and says what
 * it does.
 *
 * HOW IT IS CHECKED. Over HTTP against the real route: POST /api/offenses
 * with logIds answers 201 with id and title, the log↔offense mapping row
 * exists, and GET /api/offenses/:id/logs returns the log — the contract the
 * client now applies. Source pins hold the snapshot/row application, the
 * toast action, and the honest label.
 *
 * Run: DATABASE_URL=… npx tsx tests/log-create-offense-links-once.test.ts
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
const ada = randomUUID();
const logId = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;

  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, {
      method, headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = text; }
    return { status: res.status, json };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `logoff-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category) VALUES ($1,$2,NOW(),'edr','error','Beacon to 203.0.113.9 every 60s','malware')`, [logId, tenantA]);

    console.log("\n=== 1. POST /api/offenses with logIds: the 201 body is the offense, and the log is linked ===");
    let offenseId = "";
    {
      const r = await call("POST", `/api/offenses`, {
        // medium: high/critical would also auto-create a case, which is #125's gate, not this one's.
        title: "Security Incident - malware", description: "Automated offense created from log: Beacon", severity: "medium",
        category: "malware", source: "edr", riskScore: 50, logIds: [logId],
      });
      ok(r.status === 201, `POST answers 201  [got ${r.status}]`);
      ok(typeof r.json?.id === "string" && r.json.id.length > 0, "…the body carries the offense id the panel now applies");
      ok(r.json?.title === "Security Incident - malware", "…and its title, which the panel shows as the linked offense");
      offenseId = r.json?.id ?? "";
      const m = await pool.query(`SELECT count(*)::int AS n FROM log_offense_mapping WHERE log_id = $1 AND offense_id = $2`, [logId, offenseId]);
      ok(m.rows[0].n === 1, "the log↔offense mapping row exists");
      const g = await call("GET", `/api/offenses/${offenseId}/logs`);
      ok(g.status === 200 && Array.isArray(g.json) && g.json.some((l: any) => l.id === logId), "GET /api/offenses/:id/logs returns the linked log");
    }

    console.log("\n=== 2. source: the panel learns the offense on the click, the toast opens it, the other button is honest ===");
    {
      const src = read("client/src/pages/log-search.tsx");
      ok(/onSuccess: \(data: any, vars: any\) => \{[\s\S]*?const linkedIds: string\[\] = Array\.isArray\(vars\?\.logIds\) \? vars\.logIds : \[\];/.test(src),
        "onSuccess reads which logs the request linked");
      ok(/setSelectedLog\(\(prev\) => \(prev && linkedIds\.includes\(prev\.id\) \? \{ \.\.\.prev, \.\.\.patch \} : prev\)\);/.test(src),
        "…and applies { offenseId, offenseTitle } to the selected log (only if it was one of them)");
      ok(/setSearchResults\(\(prev\) => \(prev \? \{ \.\.\.prev, logs: prev\.logs\.map\(\(l\) => \(linkedIds\.includes\(l\.id\) \? \{ \.\.\.l, \.\.\.patch \} : l\)\) \} : prev\)\);/.test(src),
        "…and to the matching result rows");
      ok(/const patch = \{ offenseId: data\.id as string, offenseTitle: \(data\.title as string\) \?\? "Offense" \};/.test(src),
        "the patch comes from the 201 body, not from a guess");
      ok(/<ToastAction altText="Open offense" onClick=\{\(\) => setLocation\(`\/offenses\/\$\{data\.id\}`\)\}>Open offense<\/ToastAction>/.test(src),
        "the toast carries an Open offense action to /offenses/:id");
      ok(/\{!selectedLog\.offenseId && \(/.test(src) && /\{selectedLog\.offenseId && \(/.test(src),
        "the panel still branches on selectedLog.offenseId — which is why the snapshot had to learn it");
      ok(!/Link to Existing Offense/.test(src) && /Browse Offenses/.test(src), "the button no longer promises a link it cannot make");
    }
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 3. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  log-create-offense-links-once: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error(e);
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
  process.exit(1);
});
