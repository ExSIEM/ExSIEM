/**
 * A sub-technique the coverage grid does not list counts under its parent,
 * an id nothing can place is reported, and a malformed id is refused at save.
 *
 * WHAT WAS WRONG. server/mitreCoverageRoutes.ts:546-553 looked a rule's
 * technique id up EXACTLY in the heatmap grid (stats.get(key)), so a rule
 * mapped to T1027.002 — a real sub-technique the grid lists only as T1027 —
 * counted toward nothing; server/detectionCoverage.ts:1257-1258 skipped an id
 * outside its grid and counted the rule as neither covered nor unmapped. The
 * ids are free text on both the API (productionSiem.ts:269-270) and the page
 * (correlation-rules.tsx:375), so a typo stored with a 201 and vanished from
 * every coverage view.
 *
 * WHAT THIS PINS. Over the real routes: a rule on T1027.002 counts under
 * T1027 in GET /api/mitre-coverage and in the data-source coverage report; an
 * exact grid id still counts under itself alone; an id neither the grid nor a
 * parent covers appears in summary.unknownTechniqueIds (and the report's
 * caveats) instead of being dropped; POST/PATCH refuse a malformed id with a
 * 400, accept a well-formed unknown one with a `warnings` entry, and accept a
 * sub-technique of a known parent with none. The page shows the warning, and
 * the coverage page shows the unknown ids.
 *
 * Run: DATABASE_URL=… npx tsx tests/mitre-coverage-rolls-up-subtechniques.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import pg from "pg";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
  process.exit(1);
}
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, "");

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
const devA = randomUUID();
const subRule = randomUUID(), exactRule = randomUUID(), unknownRule = randomUUID();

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
  await registerRoutes(app as any);
  // The heatmap route is registered by index.ts's own registrar, not registerRoutes.
  const { registerMitreCoverageRoutes, MITRE_FRAMEWORK } = await import("../server/mitreCoverageRoutes");
  registerMitreCoverageRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
    return { status: res.status, body: parsed };
  };

  try {
    const gridIds = new Set(MITRE_FRAMEWORK.flatMap((t) => t.techniques.map((x) => x.id)));
    ok(gridIds.has("T1027") && !gridIds.has("T1027.002") && gridIds.has("T1566.001"),
      "the grid lists T1027 but not T1027.002, and lists T1566.001 exactly (the premise, read from the grid itself)");

    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `mitre-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'content_developer')`,
      [devA, `ada-${S}@example.test`, tenantA]);
    const conds = JSON.stringify([{ field: "message", operator: "contains", value: "x" }]);
    await pool.query(
      `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, is_enabled, conditions, rule_logic, output_severity, mitre_technique_ids)
       VALUES ($1,$2,'Sub-technique rule','threshold',true,$3::jsonb,'{"threshold":1}'::jsonb,'high',ARRAY['T1027.002']),
              ($4,$2,'Exact grid rule','threshold',true,$3::jsonb,'{"threshold":1}'::jsonb,'high',ARRAY['T1566.001']),
              ($5,$2,'Unknown id rule','threshold',true,$3::jsonb,'{"threshold":1}'::jsonb,'low',ARRAY['T9999'])`,
      [subRule, tenantA, conds, exactRule, unknownRule]);
    SESSION = { nativeUserId: devA, loginAt: Date.now() };

    console.log("\n=== 1. the heatmap rolls a sub-technique up to its parent and reports what it cannot place ===");
    {
      const r = await api("GET", "/api/mitre-coverage");
      const cells = new Map<string, any>();
      for (const t of r.body?.tactics ?? []) for (const x of t.techniques ?? []) if (!cells.has(x.id)) cells.set(x.id, x);
      ok(r.status === 200 && cells.size > 100, `the heatmap answers  [${r.status} ${cells.size} cells]`);
      ok(cells.get("T1027")?.ruleCount === 1, `T1027 counts the T1027.002 rule  [ruleCount=${cells.get("T1027")?.ruleCount}]`);
      ok(cells.get("T1566.001")?.ruleCount === 1 && cells.get("T1566")?.ruleCount === 0,
        `an exact grid id counts under itself alone  [T1566.001=${cells.get("T1566.001")?.ruleCount} T1566=${cells.get("T1566")?.ruleCount}]`);
      ok(Array.isArray(r.body?.summary?.unknownTechniqueIds) && r.body.summary.unknownTechniqueIds.includes("T9999") && r.body.summary.unknownTechniqueIdCount >= 1,
        `T9999 is reported as unplaceable  [${JSON.stringify(r.body?.summary?.unknownTechniqueIds)}]`);
    }

    console.log("\n=== 2. the data-source coverage report does the same ===");
    {
      const r = await api("GET", "/api/detection-coverage/data-source");
      const t1027 = (r.body?.techniques ?? []).find((t: any) => t.id === "T1027");
      ok(r.status === 200 && t1027 && (t1027.enabledRules ?? t1027.rules?.enabled ?? t1027.enabledRuleCount ?? t1027.ruleCount ?? 0) >= 1 || (t1027 && JSON.stringify(t1027).includes("Sub-technique rule")),
        `T1027 carries the T1027.002 rule in the report  [${r.status} ${t1027 ? JSON.stringify(t1027).slice(0, 160) : "no T1027 cell"}]`);
      ok(Array.isArray(r.body?.summary?.unknownTechniqueIds) && r.body.summary.unknownTechniqueIds.includes("T9999"),
        `…and reports T9999 in summary.unknownTechniqueIds  [${JSON.stringify(r.body?.summary?.unknownTechniqueIds)}]`);
      ok((r.body?.caveats ?? []).some((c: string) => /could not be placed on the grid/.test(c) && /T9999/.test(c)), "…with a caveat naming it");
    }

    console.log("\n=== 3. the save path validates the id's shape, and warns about an unknown one ===");
    {
      const mk = (ids: string[]) => ({ name: `rule ${S} ${randomUUID().slice(0, 4)}`, severity: "low", mitreAttackIds: ids,
        conditions: [{ field: "message", operator: "contains", value: "x" }], ruleLogic: { threshold: 1, timeWindow: 5, customExpression: "" } });
      const bad = await api("POST", "/api/siem/correlation-rules", mk(["banana"]));
      ok(bad.status === 400 && /T#### or T####\.###/.test(JSON.stringify(bad.body)), `"banana" is refused with the expected shape  [${bad.status}]`);
      const sub = await api("POST", "/api/siem/correlation-rules", mk(["T1027.002"]));
      ok(sub.status === 201 && sub.body?.warnings === undefined, `T1027.002 (known parent) is saved with no warning  [${sub.status}]`);
      const unknown = await api("POST", "/api/siem/correlation-rules", mk(["T9999.001"]));
      ok(unknown.status === 201 && Array.isArray(unknown.body?.warnings) && /T9999\.001 is not in the shipped MITRE library/.test(unknown.body.warnings[0]),
        `T9999.001 is saved, with a warning naming it  [${unknown.status} ${JSON.stringify(unknown.body?.warnings)}]`);
      const patchBad = await api("PATCH", `/api/siem/correlation-rules/${sub.body.id}`, { mitreAttackIds: ["t1059.1"] });
      ok(patchBad.status === 400, `PATCH refuses a malformed id (t1059.1)  [${patchBad.status}]`);
      const patchWarn = await api("PATCH", `/api/siem/correlation-rules/${sub.body.id}`, { mitreAttackIds: ["T8888"] });
      ok(patchWarn.status === 200 && Array.isArray(patchWarn.body?.warnings), `PATCH with an unknown id saves and warns  [${patchWarn.status}]`);
    }

    console.log("\n=== 4. the pages are bound to that contract ===");
    {
      const rules = stripComments(read("client/src/pages/correlation-rules.tsx"));
      ok((rules.match(/if \(Array\.isArray\(data\?\.warnings\) && data\.warnings\.length\) toast\(\{ title: "Saved with a warning"/g) ?? []).length === 2,
        "the rules page shows the server's warning after create and after update");
      const cov = stripComments(read("client/src/pages/mitre-coverage.tsx"));
      ok(/unknownTechniqueIds\?: string\[\];/.test(cov) && /data-testid="text-coverage-unknown-ids"/.test(cov),
        "the coverage page declares and shows the unplaceable ids");
      const mc = stripComments(read("server/mitreCoverageRoutes.ts"));
      ok(/const cellFor = \(id: string\): string \| null => rollUpToGrid\(id, \(c\) => stats\.has\(c\)\);/.test(mc), "the heatmap resolves a cell through rollUpToGrid");
      const dc = stripComments(read("server/detectionCoverage.ts"));
      ok(/const tid = rollUpToGrid\(raw, \(c\) => gridIds\.has\(c\)\);/.test(dc), "…and so does the data-source report");
    }

    // The create/PATCH audit rows are written fire-and-forget; let them land before the purge.
    await new Promise((r) => setTimeout(r, 600));
    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `cleanup left no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  mitre-coverage-rolls-up-subtechniques: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
}).finally(() => {
  setTimeout(() => process.exit(process.exitCode ?? 0), 200).unref();
});
