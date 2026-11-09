/**
 * A log row can be linked to an EXISTING offense — tenant-checked, bad ids refused.
 *
 * WHAT WAS WRONG (#129). storage.linkLogsToOffense() was called from exactly
 * one place, POST /api/offenses at creation. A row found in Log Search could
 * start a new offense but could not be added to the one already open for
 * the same campaign; the detail dialog's "Browse Offenses" opened the queue
 * and said linking was not available.
 *
 * WHAT IS TRUE NOW. POST /api/offenses/:id/logs { logIds } — a bounded
 * module (server/offenseLogLinkRoutes.ts) registered beside the other route
 * modules — links through the same storage method offense creation uses.
 * The offense must be the caller's tenant's (404 otherwise), every id must
 * be a log in that tenant (400 with the ids named otherwise — refused, not
 * silently dropped), a repeat dedupes, and the answer says how many were
 * newly linked. The dialog offers a picker over the tenant's active offenses.
 *
 * HOW IT IS CHECKED. The REAL route over HTTP against a real database, with
 * two tenants, rows read back with SQL.
 *
 * Run: DATABASE_URL=… npx tsx tests/offense-log-link.test.ts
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
const tenantA = randomUUID(), tenantB = randomUUID();
const analystA = randomUUID();
const a1 = randomUUID(), a2 = randomUUID(), b1 = randomUUID();
const oA = randomUUID(), oB = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { registerOffenseLogLinkRoutes } = await import("../server/offenseLogLinkRoutes");
  await registerRoutes(app as any);
  registerOffenseLogLinkRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const link = async (offenseId: string, body: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}/api/offenses/${offenseId}/logs`, {
      method: "POST", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: JSON.stringify(body),
    });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = { raw: text }; }
    return { status: res.status, json };
  };
  const mappings = async (offenseId: string) =>
    (await pool.query(`SELECT log_id FROM log_offense_mapping WHERE offense_id = $1 ORDER BY log_id`, [offenseId])).rows.map((r: any) => r.log_id as string);
  const logCount = async (offenseId: string) =>
    (await pool.query(`SELECT log_count FROM offenses WHERE id = $1`, [offenseId])).rows[0]?.log_count as number | null;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `link-A-${S}`, `a-${S}@example.test`, tenantB, `link-B-${S}`, `b-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'Ada','L',$3,'analyst',true)`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category)
       VALUES ($1,$4,NOW(),'sshd','info','a1 ${S}','authentication'),
              ($2,$4,NOW(),'sshd','info','a2 ${S}','authentication'),
              ($3,$5,NOW(),'sshd','info','b1 ${S}','authentication')`,
      [a1, a2, b1, tenantA, tenantB]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, log_count)
       VALUES ($1,$3,'Campaign A','d','high','open','authentication','sshd',70,0),
              ($2,$4,'Campaign B','d','high','open','authentication','sshd',70,0)`,
      [oA, oB, tenantA, tenantB]);
    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    console.log("\n=== 1. the link is stored, counted and deduped ===");
    {
      const r = await link(oA, { logIds: [a1, a2] });
      ok(r.status === 200, `POST /api/offenses/:id/logs is accepted  [${r.status}: ${JSON.stringify(r.json).slice(0, 160)}]`);
      ok(r.json.linked === 2 && r.json.alreadyLinked === 0 && r.json.logCount === 2, `…two newly linked  [${JSON.stringify(r.json)}]`);
      ok(r.json.offenseTitle === "Campaign A", "…and the answer names the offense");
      const rows = await mappings(oA);
      ok(rows.length === 2 && rows.includes(a1) && rows.includes(a2), `log_offense_mapping holds both rows  [${rows.length}]`);
      ok((await logCount(oA)) === 2, `offenses.log_count is 2  [${await logCount(oA)}]`);
      const again = await link(oA, { logIds: [a1, a2] });
      ok(again.status === 200 && again.json.linked === 0 && again.json.alreadyLinked === 2, `a repeat links nothing new and says so  [${JSON.stringify(again.json)}]`);
      ok((await mappings(oA)).length === 2 && (await logCount(oA)) === 2, "…and neither the mappings nor log_count doubled");
    }

    console.log("\n=== 2. cross-tenant is refused, not silently dropped ===");
    {
      const r = await link(oA, { logIds: [a1, b1] });
      ok(r.status === 400, `a log id from another tenant is refused  [${r.status}: ${JSON.stringify(r.json).slice(0, 160)}]`);
      ok(Array.isArray(r.json.unknownLogIds) && r.json.unknownLogIds.length === 1 && r.json.unknownLogIds[0] === b1, "…with the offending id named");
      ok(!(await mappings(oA)).includes(b1), "…and nothing was linked — not even the valid id in the same request");
      const foreign = await link(oB, { logIds: [a1] });
      ok(foreign.status === 404, `another tenant's offense is not found  [${foreign.status}]`);
      ok((await mappings(oB)).length === 0 && (await logCount(oB)) === 0, "…and it gained no link and no count");
    }

    console.log("\n=== 3. bad bodies are refused ===");
    {
      ok((await link(oA, { logIds: [] })).status === 400, "an empty list");
      ok((await link(oA, { logIds: "a1" })).status === 400, "a non-array");
      ok((await link(oA, {})).status === 400, "no logIds at all");
      ok((await link(oA, { logIds: [a1, 42] })).status === 400, "a non-string id");
      ok((await link(oA, { logIds: [randomUUID()] })).status === 400, "an id that is no log");
      ok((await link(randomUUID(), { logIds: [a1] })).status === 404, "an offense that does not exist");
      ok((await mappings(oA)).length === 2, "…none of which changed the stored links");
    }

    console.log("\n=== 4. the page offers the picker and the route is registered where its siblings are ===");
    {
      const page = read("client/src/pages/log-search.tsx");
      ok(/function LinkToOffense\(/.test(page) && /<LinkToOffense log=\{selectedLog\} onLinked=\{applyOffenseLink\} \/>/.test(page),
        "the log detail dialog offers Link to offense…");
      ok(/apiJson<\{ linked: number; alreadyLinked: number; logCount: number \}>\(`\/api\/offenses\/\$\{target\.id\}\/logs`, "POST", \{ logIds: \[log\.id\] \}\)/.test(page),
        "…which posts the row's id to the route");
      ok(/\/api\/offenses\?status=active&sort=risk&limit=50/.test(page), "…over the tenant's active offenses, highest risk first");
      ok(!/Linking this log to an existing offense from here is not available yet/.test(page), "the old 'not available yet' wording is gone");
      const index = read("server/index.ts");
      ok(/registerThreatHuntingRoutes\(app\);\s*registerOffenseLogLinkRoutes\(app\);/.test(index), "the module is registered beside the other route modules in server/index.ts");
      const inv = read("tools/route-inventory.ts");
      ok(/\["registerOffenseLogLinkRoutes", "\.\.\/server\/offenseLogLinkRoutes"\],/.test(inv), "…and the route inventory replays it");
    }

    console.log("\n=== 5. README ===");
    ok(/\*\*Link to offense…\*\* adds the row to an offense that already exists/.test(read("README.md")), "README's Log Search row describes the link");

    console.log("\n=== cleanup ===");
    await purgeTenant(pool as any, tenantA);
    await purgeTenant(pool as any, tenantB);
    const resA = await tenantResidue(pool as any, tenantA), resB = await tenantResidue(pool as any, tenantB);
    ok(resA.total === 0 && resB.total === 0, `no residue  [${resA.total} / ${resB.total}]`);
  } finally {
    await purgeTenant(pool as any, tenantA).catch(() => {});
    await purgeTenant(pool as any, tenantB).catch(() => {});
    server.close();
    await pool.end();
  }

  console.log(`\n=== offense-log-link: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
