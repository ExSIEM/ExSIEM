/**
 * The rules list ranks and filters every rule by its efficacy, on the server.
 *
 * WHAT WAS WRONG. GET /api/siem/correlation-rules ordered by created_at
 * (productionSiem.ts:2423) and searched name + description only (:2391-2399),
 * so "T1110" found nothing; the page fetched /efficacy separately with no
 * limit (correlation-rules.tsx:324-327) against the server's default of 100
 * (:6299, alertFeedback.ts:180), so on an install with more rules than that
 * most rows showed no verdicts; and nothing could sort by fired / last fired /
 * precision or filter by severity, enabled state or technique.
 *
 * WHY SERVER-SIDE. The list is paginated on the server (100 rows a page over
 * thousands of shipped rules), so a client-side merge would need every
 * efficacy row on every visit and still could not order the page it was
 * handed. One query (server/correlationRuleList.ts) joins the per-rule verdict
 * aggregate onto the rules table and sorts there, with the SAME verdict
 * expression the Noisiest card ranks by (alertFeedback.alertVerdictSql).
 *
 * WHAT THIS PINS. Over the real route: every row carries fired / openAlerts /
 * falsePositives / truePositives / precision / lastFired; sort=fired,
 * lastFired, precision and falsePositives order the whole set; severity,
 * enabled and mitre filter it (a base technique matches its sub-techniques);
 * search finds a rule by technique id; the counts agree with /efficacy for the
 * same rule; total reflects the filter. The page sends those parameters and
 * reads the verdicts off the row.
 *
 * Run: DATABASE_URL=… npx tsx tests/rules-list-ranks-and-filters.test.ts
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
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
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
const analystA = randomUUID();
// noisy: 4 alerts (2 FP, 1 TP, 1 open) → precision 0.33; clean: 2 alerts, both TP; quiet: none; old: fired long ago.
const noisy = randomUUID(), clean = randomUUID(), quiet = randomUUID(), old = randomUUID();
const offenseFp = randomUUID();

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
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const list = async (qs: string) => {
    const res = await fetch(`http://127.0.0.1:${port}/api/siem/correlation-rules?limit=50&${qs}`);
    const body: any = await res.json().catch(() => ({}));
    return { status: res.status, body, ids: (body?.rules ?? []).map((r: any) => r.id) as string[], rows: (body?.rules ?? []) as any[] };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `rank-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    const conds = JSON.stringify([{ field: "message", operator: "contains", value: "x" }]);
    await pool.query(
      `INSERT INTO correlation_rules (id, tenant_id, name, description, rule_type, is_enabled, conditions, rule_logic, output_severity, mitre_technique_ids, created_at)
       VALUES ($1,$2,'Noisy brute force','d','threshold',true,$3::jsonb,'{"threshold":1}'::jsonb,'high',ARRAY['T1110.001'],NOW() - interval '4 days'),
              ($4,$2,'Clean lateral movement','d','threshold',true,$3::jsonb,'{"threshold":1}'::jsonb,'critical',ARRAY['T1021'],NOW() - interval '3 days'),
              ($5,$2,'Quiet disabled rule','d','threshold',false,$3::jsonb,'{"threshold":1}'::jsonb,'low',ARRAY['T1110'],NOW() - interval '2 days'),
              ($6,$2,'Old faithful','d','threshold',true,$3::jsonb,'{"threshold":1}'::jsonb,'medium',ARRAY['T1059.001'],NOW() - interval '1 day')`,
      [noisy, tenantA, conds, clean, quiet, old]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,'FP offense','d','high','false_positive','authentication','correlation_engine',60)`, [offenseFp, tenantA]);
    await pool.query(
      `INSERT INTO alerts (id, tenant_id, title, severity, category, status, correlation_rule_id, offense_id, created_at)
       VALUES ($1,$2,'n1','high','intrusion','false_positive',$3,NULL,NOW() - interval '1 hour'),
              ($4,$2,'n2','high','intrusion','new',$3,$5,NOW() - interval '2 hours'),
              ($6,$2,'n3','high','intrusion','resolved',$3,NULL,NOW() - interval '3 hours'),
              ($7,$2,'n4','high','intrusion','acknowledged',$3,NULL,NOW() - interval '30 minutes'),
              ($8,$2,'c1','critical','intrusion','resolved',$9,NULL,NOW() - interval '2 days'),
              ($10,$2,'c2','critical','intrusion','closed',$9,NULL,NOW() - interval '1 day'),
              ($11,$2,'o1','medium','intrusion','closed',$12,NULL,NOW() - interval '40 days')`,
      [randomUUID(), tenantA, noisy, randomUUID(), offenseFp, randomUUID(), randomUUID(), randomUUID(), clean, randomUUID(), randomUUID(), old]);
    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    console.log("\n=== 1. every row carries its verdicts, and they agree with /efficacy ===");
    {
      const r = await list("sort=created");
      ok(r.status === 200 && r.ids.length === 4, `the four rules are listed  [${r.status} ${r.ids.length}]`);
      const n = r.rows.find((x) => x.id === noisy);
      ok(n?.fired === 4 && n?.falsePositives === 2 && n?.truePositives === 1 && n?.untriaged === 1 && n?.openAlerts === 2,
        `noisy: fired 4, 2 false positives (one via its offense), 1 true, 1 untriaged, 2 open  [${JSON.stringify({ fired: n?.fired, fp: n?.falsePositives, tp: n?.truePositives, un: n?.untriaged, open: n?.openAlerts })}]`);
      ok(typeof n?.precision === "number" && Math.abs(n.precision - 1 / 3) < 0.01 && typeof n?.lastFired === "string",
        `…precision 1/3 and a lastFired timestamp  [${n?.precision} ${n?.lastFired}]`);
      const q = r.rows.find((x) => x.id === quiet);
      ok(q?.fired === 0 && q?.precision === null && q?.lastFired === null, "a rule that never fired reads zeros and null precision");
      const effRes = await fetch(`http://127.0.0.1:${port}/api/siem/correlation-rules/efficacy?limit=500`);
      const eff: any = await effRes.json();
      const en = (eff?.rules ?? []).find((x: any) => x.ruleId === noisy);
      ok(en && en.fired === n?.fired && en.falsePositives === n?.falsePositives && en.truePositives === n?.truePositives && en.precision === n?.precision,
        "…and the list's numbers are the Noisiest card's numbers (one verdict definition)");
    }

    console.log("\n=== 2. sort orders the whole set ===");
    {
      const byFired = await list("sort=fired");
      ok(byFired.ids[0] === noisy && byFired.ids[1] === clean && byFired.ids[3] === quiet, `sort=fired: noisy, clean, …, quiet last  [${byFired.ids.map((i) => i.slice(0, 4)).join(",")}]`);
      const byLast = await list("sort=lastFired");
      ok(byLast.ids[0] === noisy && byLast.ids[3] === quiet, `sort=lastFired: the most recently fired first, never-fired last  [${byLast.ids.map((i) => i.slice(0, 4)).join(",")}]`);
      const byPrecision = await list("sort=precision");
      ok(byPrecision.ids[0] === noisy && byPrecision.ids[3] === quiet, `sort=precision: lowest precision first, no-verdict last`);
      const byFp = await list("sort=falsePositives");
      ok(byFp.ids[0] === noisy, "sort=falsePositives: the noisiest first");
      const byName = await list("sort=name");
      ok(byName.ids[0] === clean && byName.ids[1] === noisy, "sort=name: alphabetical");
      const desc = await list("sort=name&order=desc");
      ok(desc.ids[0] === quiet, "…and order=desc reverses it");
      const created = await list("sort=created");
      ok(created.ids[0] === old && created.body?.sort === "created", "sort=created (the default): newest first, echoed in the response");
    }

    console.log("\n=== 3. filters narrow the set and the total ===");
    {
      const sev = await list("severity=critical");
      ok(sev.ids.length === 1 && sev.ids[0] === clean && sev.body?.total === 1, `severity=critical → the one critical rule, total 1  [${sev.ids.length}/${sev.body?.total}]`);
      const en = await list("enabled=false");
      ok(en.ids.length === 1 && en.ids[0] === quiet, "enabled=false → the disabled rule only");
      const on = await list("enabled=true");
      ok(on.ids.length === 3 && !on.ids.includes(quiet), "enabled=true → the three enabled rules");
      const m = await list("mitre=T1110");
      ok(m.ids.length === 2 && m.ids.includes(noisy) && m.ids.includes(quiet), `mitre=T1110 matches T1110 AND its sub-technique T1110.001  [${m.ids.length}]`);
      const sub = await list("mitre=T1110.001");
      ok(sub.ids.length === 1 && sub.ids[0] === noisy, "mitre=T1110.001 matches the sub-technique alone");
      const search = await list("search=T1059");
      ok(search.ids.length === 1 && search.ids[0] === old, `search=T1059 finds the rule by technique id  [${search.ids.length}]`);
      const both = await list("severity=high&sort=fired&mitre=T1110");
      ok(both.ids.length === 1 && both.ids[0] === noisy, "filters combine");
    }

    console.log("\n=== 4. the page is bound to that contract ===");
    {
      const page = stripComments(read("client/src/pages/correlation-rules.tsx"));
      ok(/queryKey: \['\/api\/siem\/correlation-rules', page, debouncedSearch, sortBy, severityFilter, enabledFilter, mitreFilter\]/.test(page),
        "the list query is keyed on sort and every filter");
      ok(/qs\.set\('sort'|sort: sortBy/.test(page) && /qs\.set\('severity', severityFilter\)/.test(page) && /qs\.set\('enabled', enabledFilter\)/.test(page) && /qs\.set\('mitre', mitreFilter\.trim\(\)\)/.test(page),
        "…and sends them to the server rather than filtering the page in hand");
      ok(/data-testid="select-rules-sort"/.test(page) && /data-testid="select-rules-severity"/.test(page) && /data-testid="select-rules-enabled"/.test(page) && /data-testid="input-rules-mitre"/.test(page),
        "…with a control for each");
      ok(/Fired: \{rule\.fired \?\? 0\} · False positives: \{rule\.falsePositives \?\? 0\} · Precision: \{pct\(rule\.precision\)\}/.test(page) && !/efficacyById/.test(page),
        "…and each row reads its verdicts off the row the list returned, not a separate capped fetch");
      const af = stripComments(read("server/alertFeedback.ts"));
      const cl = stripComments(read("server/correlationRuleList.ts"));
      ok(/export function alertVerdictSql\(\)/.test(af) && /const \{ isFp, isTp \} = alertVerdictSql\(\);/.test(af) && /const \{ isFp, isTp \} = alertVerdictSql\(\);/.test(cl),
        "the Noisiest card and the list share one verdict expression");
    }

    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `cleanup left no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  rules-list-ranks-and-filters: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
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
