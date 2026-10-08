/**
 * Deleting a rule keeps its alerts' link to it; restoring the rule reattaches them.
 *
 * WHAT WAS WRONG. DELETE /api/siem/correlation-rules/:id (productionSiem.ts
 * :2816) and DELETE /api/siem/sigma/rules/:id (:6141) nulled
 * alerts.correlation_rule_id before deleting the rule, and the column's foreign
 * key (shared/schema.ts) was ON DELETE SET NULL besides. The restore route's
 * note (:2990-2991) said "alerts, offenses and the rest of the history still
 * point at the same rule" — true of the history, false of the alerts. A
 * restored rule's efficacy (alertFeedback.ts joins alerts on
 * correlation_rule_id) read 0 fired, and the alerts page could no longer say
 * which rule produced an alert. The delete confirmation on the page did not
 * say how many alerts were about to be detached (correlation-rules.tsx:873).
 *
 * WHAT THIS PINS. Over the real routes: a rule with three alerts (one open) is
 * deleted; the alerts still carry its id; GET /alerts?ruleId= still finds them
 * and names the rule as deleted; restoring the rule from its version history
 * brings the efficacy back to 3 fired; the same holds for the Sigma delete
 * route. The live database has no foreign key on the column (so no engine
 * path can null it either), the migration that drops it exists, the schema no
 * longer declares it, and the page's confirmation states the alert counts.
 *
 * Run: DATABASE_URL=… npx tsx tests/rule-delete-keeps-alert-link.test.ts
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
const ruleA = randomUUID();   // deleted through /correlation-rules, restored from history
const ruleS = randomUUID();   // a Sigma-imported rule deleted through /sigma/rules
const alertIds = [randomUUID(), randomUUID(), randomUUID()];
const sigmaAlert = randomUUID();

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
  const api = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
    return { status: res.status, body: parsed, headers: res.headers };
  };
  const linked = async (ids: string[]) =>
    (await pool.query(`SELECT count(*)::int AS n FROM alerts WHERE id = ANY($1::text[]) AND correlation_rule_id IS NOT NULL`, [ids])).rows[0].n as number;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `del-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'content_developer')`,
      [devA, `ada-${S}@example.test`, tenantA]);
    const conditions = JSON.stringify([{ field: "message", operator: "contains", value: "mimikatz" }]);
    await pool.query(
      `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, is_enabled, conditions, rule_logic, time_window_minutes, output_severity)
       VALUES ($1,$2,$3,'threshold',true,$4::jsonb,$5::jsonb,5,'high'),
              ($6,$2,$7,'pattern_match',true,$4::jsonb,$8::jsonb,5,'medium')`,
      [ruleA, tenantA, `Deleted then restored ${S}`, conditions, JSON.stringify({ threshold: 1, conditions: JSON.parse(conditions) }),
       ruleS, `Sigma ${S}`, JSON.stringify({ threshold: 1, conditions: JSON.parse(conditions), sigmaId: `sig-${S}` })]);
    await pool.query(
      `INSERT INTO alerts (id, tenant_id, title, severity, category, status, correlation_rule_id)
       VALUES ($1,$2,'a1','high','intrusion','new',$3), ($4,$2,'a2','high','intrusion','resolved',$3),
              ($5,$2,'a3','high','intrusion','false_positive',$3), ($6,$2,'s1','medium','intrusion','new',$7)`,
      [alertIds[0], tenantA, ruleA, alertIds[1], alertIds[2], sigmaAlert, ruleS]);
    SESSION = { nativeUserId: devA, loginAt: Date.now() };

    console.log("\n=== 0. the live schema has no foreign key that could null the link ===");
    {
      const fk = await pool.query(
        `SELECT conname FROM pg_constraint WHERE conrelid = 'alerts'::regclass AND contype = 'f'
            AND pg_get_constraintdef(oid) LIKE '%(correlation_rule_id)%'`);
      ok(fk.rows.length === 0, `alerts.correlation_rule_id carries no foreign key  [${fk.rows.map((r) => r.conname).join(", ") || "none"}]`);
    }

    console.log("\n=== 1. the rules list says how many alerts a rule has, so the page can say it before deleting ===");
    {
      const r = await api("GET", `/api/siem/correlation-rules?limit=50`);
      const row = (r.body?.rules ?? []).find((x: any) => x.id === ruleA);
      ok(r.status === 200 && row?.fired === 3 && row?.openAlerts === 1, `the row carries fired=3 and openAlerts=1  [${r.status} fired=${row?.fired} open=${row?.openAlerts}]`);
    }

    console.log("\n=== 2. DELETE keeps the alerts' link ===");
    {
      const before = await api("GET", `/api/siem/correlation-rules/efficacy?limit=500`);
      const effBefore = (before.body?.rules ?? []).find((x: any) => x.ruleId === ruleA);
      ok(effBefore?.fired === 3, `efficacy reads 3 fired before the delete  [${effBefore?.fired}]`);
      const d = await api("DELETE", `/api/siem/correlation-rules/${ruleA}`);
      ok(d.status === 204, `the rule is deleted  [${d.status}]`);
      ok(await linked(alertIds) === 3, "…and all three alerts still carry its id");
      const list = await api("GET", `/api/siem/alerts?ruleId=${ruleA}&limit=50`);
      ok(list.status === 200 && Array.isArray(list.body) && list.body.length === 3, `GET /alerts?ruleId= still finds the three  [${list.status} ${Array.isArray(list.body) ? list.body.length : "?"}]`);
      ok(list.body?.[0]?.ruleDeleted === true && list.body?.[0]?.ruleName === null && list.body?.[0]?.ruleId === ruleA,
        `…each naming the rule id and saying the rule is deleted  [ruleDeleted=${list.body?.[0]?.ruleDeleted} ruleName=${list.body?.[0]?.ruleName}]`);
    }

    console.log("\n=== 3. restoring the rule from its history reattaches them: fired is 3 again ===");
    {
      const versions = await api("GET", `/api/siem/correlation-rules/${ruleA}/versions?limit=10`);
      const deletedVersion = (versions.body?.versions ?? []).find((v: any) => v.action === "deleted")?.version;
      ok(versions.status === 200 && typeof deletedVersion === "number", `the delete recorded a restorable version  [${versions.status} v${deletedVersion}]`);
      const r = await api("POST", `/api/siem/correlation-rules/${ruleA}/versions/${deletedVersion}/restore`, {});
      ok(r.status === 200 && r.body?.recreated === true && r.body?.id === ruleA, `restore recreates the rule under its original id  [${r.status} recreated=${r.body?.recreated}]`);
      const eff = await api("GET", `/api/siem/correlation-rules/efficacy?limit=500`);
      const row = (eff.body?.rules ?? []).find((x: any) => x.ruleId === ruleA);
      ok(row?.fired === 3 && row?.falsePositives === 1, `efficacy reads 3 fired / 1 false positive for the restored rule  [fired=${row?.fired} fp=${row?.falsePositives}]`);
      const list = await api("GET", `/api/siem/alerts?ruleId=${ruleA}&limit=50`);
      ok(list.body?.[0]?.ruleDeleted === false && list.body?.[0]?.ruleName === `Deleted then restored ${S}`,
        `…and the alerts name the rule again  [${list.body?.[0]?.ruleName}]`);
    }

    console.log("\n=== 4. the Sigma delete route keeps the link too ===");
    {
      const d = await api("DELETE", `/api/siem/sigma/rules/${ruleS}`);
      ok(d.status === 204 && await linked([sigmaAlert]) === 1, `the Sigma-imported rule is deleted and its alert still carries the id  [${d.status}]`);
    }

    console.log("\n=== 5. the schema, the migration and the page are bound to that contract ===");
    {
      const schema = stripComments(read("shared/schema.ts"));
      ok(/correlationRuleId: varchar\("correlation_rule_id"\),/.test(schema) && !/correlationRuleId: varchar\("correlation_rule_id"\)\.references\(/.test(schema),
        "shared/schema.ts declares alerts.correlationRuleId with no foreign key");
      const mig = read("migrations/0036_alerts_keep_rule_link.sql");
      ok(/ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_correlation_rule_id_correlation_rules_id_fk;/.test(mig),
        "migrations/0036 drops the constraint on an existing install, re-runnably");
      const ps = stripComments(read("server/routes/productionSiem.ts"));
      ok(!/UPDATE alerts SET correlation_rule_id = NULL/.test(ps), "neither delete route nulls the link any more");
      const page = stripComments(read("client/src/pages/correlation-rules.tsx"));
      ok(/data-testid="dialog-delete-rule"/.test(page) && /stay linked to it/.test(page) && /openAlerts/.test(page),
        "the page's delete confirmation states the alert counts and that they stay linked");
    }

    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `cleanup left no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  rule-delete-keeps-alert-link: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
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
