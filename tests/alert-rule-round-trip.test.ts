/**
 * An alert names the rule that produced it, and a rule links to its alerts.
 *
 * WHAT WAS WRONG. GET /api/siem/alerts answered ruleName as "Rule <uuid>"
 * (productionSiem.ts:1499) — the id dressed as a name — and had no rule
 * filter (:1464-1473); the rules page read only ?mitre= (correlation-rules.tsx
 * :283). So nothing on the alerts page could say which rule fired, nothing
 * linked an alert to its rule's editor, and nothing linked a rule to the alerts
 * it produced. The efficacy row (fired / false positives / precision) was on
 * the list but not where the rule is edited.
 *
 * WHAT THIS PINS. Over the real routes: every /alerts row carries the rule's
 * real name (resolved with one IN query for the page, never one per row),
 * ruleId, and ruleDeleted; /alerts/:id does the same; ?ruleId= filters the
 * list to that rule's alerts and its X-Total-Count. The rules page honours
 * ?rule=<id> (fetches that rule, opens its editor, highlights and scrolls to
 * its row), every row links to /siem-alerts?ruleId=<id>, and the editor
 * carries the efficacy row with the same link. The alerts page's rendering of
 * ruleName / ruleId belongs to another change.
 *
 * Run: DATABASE_URL=… npx tsx tests/alert-rule-round-trip.test.ts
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
const analystA = randomUUID();
const ruleA = randomUUID(), ruleB = randomUUID();
const a1 = randomUUID(), a2 = randomUUID(), b1 = randomUUID(), none = randomUUID();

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
  const api = async (path: string) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`);
    const body: any = await res.json().catch(() => ({}));
    return { status: res.status, body, total: res.headers.get("x-total-count") };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `rt-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    const conds = JSON.stringify([{ field: "message", operator: "contains", value: "x" }]);
    await pool.query(
      `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, is_enabled, conditions, rule_logic, output_severity)
       VALUES ($1,$2,$3,'threshold',true,$4::jsonb,'{"threshold":1}'::jsonb,'high'),
              ($5,$2,$6,'threshold',true,$4::jsonb,'{"threshold":1}'::jsonb,'low')`,
      [ruleA, tenantA, `SSH brute force ${S}`, conds, ruleB, `Port scan ${S}`]);
    await pool.query(
      `INSERT INTO alerts (id, tenant_id, title, severity, category, status, correlation_rule_id)
       VALUES ($1,$2,'a1','high','intrusion','new',$3), ($4,$2,'a2','high','intrusion','resolved',$3),
              ($5,$2,'b1','low','reconnaissance','new',$6), ($7,$2,'manual','low','other','new',NULL)`,
      [a1, tenantA, ruleA, a2, b1, ruleB, none]);
    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    console.log("\n=== 1. every alert row names its rule ===");
    {
      const r = await api(`/api/siem/alerts?limit=50`);
      const rows: any[] = Array.isArray(r.body) ? r.body : [];
      const ra1 = rows.find((x) => x.id === a1), rb1 = rows.find((x) => x.id === b1), rn = rows.find((x) => x.id === none);
      ok(r.status === 200 && rows.length === 4, `four alerts listed  [${r.status} ${rows.length}]`);
      ok(ra1?.ruleName === `SSH brute force ${S}` && ra1?.ruleId === ruleA && ra1?.ruleDeleted === false,
        `a1 names "SSH brute force", carries ruleId and ruleDeleted=false  [${ra1?.ruleName}]`);
      ok(rb1?.ruleName === `Port scan ${S}` && rb1?.ruleId === ruleB, "b1 names its own rule");
      ok(rn?.ruleName === null && rn?.ruleId === null && rn?.ruleDeleted === false, "an alert with no rule has null name and id, not a fake one");
      ok(!rows.some((x) => /^Rule [0-9a-f-]{36}$/.test(String(x.ruleName))), "…and no row carries the old 'Rule <uuid>' placeholder");
      const one = await api(`/api/siem/alerts/${a2}`);
      ok(one.status === 200 && one.body?.ruleName === `SSH brute force ${S}` && one.body?.ruleId === ruleA, "GET /alerts/:id names the rule too");
    }

    console.log("\n=== 2. ?ruleId= filters the alerts to that rule ===");
    {
      const r = await api(`/api/siem/alerts?ruleId=${ruleA}&limit=50`);
      const rows: any[] = Array.isArray(r.body) ? r.body : [];
      ok(r.status === 200 && rows.length === 2 && rows.every((x) => x.ruleId === ruleA) && r.total === "2",
        `ruleId=A → the two alerts rule A produced, X-Total-Count 2  [${rows.length} / ${r.total}]`);
      const other = await api(`/api/siem/alerts?ruleId=${ruleB}&status=new&limit=50`);
      ok(other.status === 200 && Array.isArray(other.body) && other.body.length === 1 && other.body[0].id === b1, "…and it composes with the other filters");
      const nothing = await api(`/api/siem/alerts?ruleId=${randomUUID()}&limit=50`);
      ok(nothing.status === 200 && Array.isArray(nothing.body) && nothing.body.length === 0, "an unknown rule id lists nothing (not everything)");
    }

    console.log("\n=== 3. the names come from one query per page, and the rules page closes the loop ===");
    {
      const ps = stripComments(read("server/routes/productionSiem.ts"));
      // GET /alerts lives in server/routes/alertListRoutes.ts since the aggregated
      // tenant view (phase 3); it is registered on productionSiem's router.
      const al = stripComments(read("server/routes/alertListRoutes.ts"));
      const listAt = al.indexOf('router.get("/alerts", isAuthenticated');
      const listSrc = listAt >= 0 ? al.slice(listAt, al.indexOf('router.get("/alerts/stats/summary"', listAt)) : "";
      ok(listAt >= 0 && (listSrc.match(/ruleNameMap\(/g) ?? []).length === 1 && /\.\.\.ruleFieldsFor\(alert, ruleNames\),/.test(listSrc),
        "GET /alerts resolves the page's rule names with ONE ruleNameMap call before the row map (server/alertRuleNames.ts), never per row");
      ok(/if \(ruleId\) conditions\.push\(eq\(alerts\.correlationRuleId, ruleId\)\);/.test(listSrc), "…and ?ruleId= is a predicate on the same query the count uses");
      ok(!/ruleName: alert\.correlationRuleId \? `Rule \$\{alert\.correlationRuleId\}` : null/.test(ps), "the 'Rule <uuid>' placeholder is gone from both alert routes");
      const page = stripComments(read("client/src/pages/correlation-rules.tsx"));
      ok(/const initialRuleId = new URLSearchParams\(searchString\)\.get\("rule"\) \?\? "";/.test(page), "the rules page reads ?rule=<id>");
      ok(/queryFn: \(\) => apiJson\(`\/api\/siem\/correlation-rules\/\$\{initialRuleId\}`\),\s*enabled: !!initialRuleId,/.test(page),
        "…fetches that rule on its own (it need not be on the current page)");
      ok(/if \(!linkedRule\) return;\s*openEditor\(linkedRule\);\s*setHighlightedRuleId\(linkedRule\.id\);/.test(page) && /scrollIntoView\(\{ block: "center" \}\)/.test(page),
        "…opens its editor, highlights its row and scrolls to it");
      ok(/onClick=\{\(\) => openEditor\(rule\)\}/.test(page), "…and the row's Edit button opens the editor the same way");
      ok(/href=\{`\/siem-alerts\?ruleId=\$\{rule\.id\}`\}/.test(page) && /data-testid=\{`link-rule-alerts-\$\{rule\.id\}`\}/.test(page),
        "every row links to that rule's alerts on the SIEM Alerts page");
      ok(/data-testid="editor-efficacy-row"/.test(page) && /selectedRule\.falsePositives/.test(page) && /pct\(selectedRule\.precision\)/.test(page) && /data-testid="link-editor-rule-alerts"/.test(page),
        "the editor carries the efficacy row — fired, false positives, precision, untriaged — with the same link");
    }

    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `cleanup left no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  alert-rule-round-trip: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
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
