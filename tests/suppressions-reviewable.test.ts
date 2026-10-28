/**
 * A suppression can be reviewed: when it expires, who made it, what it has
 * hit, and it can be edited — and a rule-level snooze counts what it swallows.
 *
 * WHAT WAS WRONG. client/src/pages/suppression-rules.tsx:302-306 read isActive
 * alone, so an expired suppression showed green "Active" and "Expired" could
 * never appear; expiresAt, lastHitAt and createdBy were declared (:43-44) and
 * never rendered; the create form defaulted the duration to 0 = permanent
 * (:67, :365) and client/src/components/TuneDialog.tsx:151 hard-coded
 * suppressDurationMinutes: 0, so every rule tuned from a case or an offense
 * was permanent; no PATCH route existed (only delete), so an expiry could not
 * be extended or a rule paused; and POST /correlation-rules/:id/suppress had
 * no UI caller and the pipeline's rule-level branch
 * (realtimePipeline.ts:3936-3943) only logged, unlike recordSuppressionHit.
 *
 * WHAT THIS PINS. Over the real routes: a create with a duration gets an
 * expiry; PATCH changes the expiry (and null clears it), disables and
 * re-enables, refuses a past expiry, an unknown key and an unknown id, and a
 * disabled or expired rule no longer suppresses (the engine's own matcher
 * says so); DELETE still works. The rule-level counter: after
 * POST /:id/suppress, recordRuleSuppressionHit bumps suppressedHits and stamps
 * lastSuppressedAt on the rule, and the pipeline's suppressedUntil branch
 * calls it. Source pins: the page's status is computed from expiresAt, it
 * renders expiry / owner / last hit and the edit controls, defaults to 30
 * days; TuneDialog defaults to 30 days with permanent an explicit option; the
 * rules page shows the snooze and offers it.
 *
 * Run: DATABASE_URL=… npx tsx tests/suppressions-reviewable.test.ts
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
const ruleA = randomUUID();

async function cleanup() {
  try { await pool.query(`DELETE FROM suppression_rules WHERE tenant_id = $1`, [tenantA]); } catch { /* table may not exist yet */ }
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
    return { status: res.status, body: parsed };
  };
  const listed = async (id: string) => ((await api("GET", "/api/siem/suppression-rules")).body?.rules ?? []).find((r: any) => r.id === id);

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `sup-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'content_developer')`,
      [devA, `ada-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, is_enabled, conditions, rule_logic, output_severity)
       VALUES ($1,$2,$3,'threshold',true,'[{"field":"message","operator":"contains","value":"x"}]'::jsonb,'{"threshold":1}'::jsonb,'high')`,
      [ruleA, tenantA, `Snoozed ${S}`]);
    SESSION = { nativeUserId: devA, loginAt: Date.now() };

    console.log("\n=== 1. a created rule carries its expiry and its owner ===");
    const create = await api("POST", "/api/siem/suppression-rules", {
      name: `scanner noise ${S}`, description: "d", reason: "known scanner",
      conditions: [{ field: "sourceIp", operator: "equals", value: "10.0.0.5" }], suppressDurationMinutes: 30 * 24 * 60,
    });
    const id = create.body?.id;
    ok(create.status === 201 && typeof id === "string", `created  [${create.status}]`);
    const row0 = await listed(id);
    const exp0 = row0?.expiresAt ? new Date(row0.expiresAt).getTime() : NaN;
    ok(Number.isFinite(exp0) && Math.abs(exp0 - (Date.now() + 30 * 86_400_000)) < 120_000, `expiresAt is ~30 days out  [${row0?.expiresAt}]`);
    ok(row0?.createdBy === devA && row0?.isActive === true && row0?.hitCount === 0, `…with createdBy, isActive and hitCount on the row  [${row0?.createdBy === devA}]`);

    console.log("\n=== 2. PATCH changes the expiry, disables and re-enables ===");
    {
      const until = new Date(Date.now() + 7 * 86_400_000).toISOString();
      const r = await api("PATCH", `/api/siem/suppression-rules/${id}`, { expiresAt: until });
      ok(r.status === 200 && r.body?.id === id && new Date(r.body?.expiresAt).toISOString() === until, `expiresAt moved to 7 days  [${r.status} ${r.body?.expiresAt}]`);
      ok(new Date((await listed(id))?.expiresAt).toISOString() === until, "…and the list shows it");
      const never = await api("PATCH", `/api/siem/suppression-rules/${id}`, { expiresAt: null });
      ok(never.status === 200 && !(await listed(id))?.expiresAt, `expiresAt: null makes it permanent  [${never.status}]`);
      const off = await api("PATCH", `/api/siem/suppression-rules/${id}`, { isActive: false });
      ok(off.status === 200 && (await listed(id))?.isActive === false, `isActive: false disables it  [${off.status}]`);
      const { shouldSuppress, getSuppressionRules } = await import("../server/suppressionEngine");
      const rulesOff = await getSuppressionRules(tenantA);
      ok(shouldSuppress({ sourceIp: "10.0.0.5", message: "m", category: "c" }, rulesOff).suppressed === false,
        "…and the engine's matcher no longer suppresses a matching alert");
      const on = await api("PATCH", `/api/siem/suppression-rules/${id}`, { isActive: true, reason: "still a scanner" });
      ok(on.status === 200 && (await listed(id))?.isActive === true && (await listed(id))?.reason === "still a scanner", "isActive: true re-enables it, with a new reason");
      ok(shouldSuppress({ sourceIp: "10.0.0.5", message: "m", category: "c" }, await getSuppressionRules(tenantA)).suppressed === true,
        "…and the matcher suppresses again");
      const expired = await api("PATCH", `/api/siem/suppression-rules/${id}`, { expiresAt: new Date(Date.now() - 60_000).toISOString() });
      ok(expired.status === 400 && /in the future/.test(JSON.stringify(expired.body)), `a past expiry is refused (disable instead)  [${expired.status}]`);
      await pool.query(`UPDATE suppression_rules SET expires_at = NOW() - interval '1 minute' WHERE id = $1`, [id]);
      const { getSuppressionRules: fresh } = await import("../server/suppressionEngine");
      await api("PATCH", `/api/siem/suppression-rules/${id}`, { description: "poke the cache" });
      ok(shouldSuppress({ sourceIp: "10.0.0.5", message: "m", category: "c" }, await fresh(tenantA)).suppressed === false,
        "an EXPIRED rule (expires_at in the past) does not suppress — which is what the page's status must say");
      const junk = await api("PATCH", `/api/siem/suppression-rules/${id}`, { hitCount: 99 });
      ok(junk.status === 400, `an unknown key (hitCount) is refused — counters are the engine's  [${junk.status}]`);
      const empty = await api("PATCH", `/api/siem/suppression-rules/${id}`, {});
      ok(empty.status === 400, `an empty PATCH is refused  [${empty.status}]`);
      const missing = await api("PATCH", `/api/siem/suppression-rules/${randomUUID()}`, { isActive: false });
      ok(missing.status === 404, `an unknown rule is 404  [${missing.status}]`);
    }

    console.log("\n=== 3. DELETE still works ===");
    {
      const d = await api("DELETE", `/api/siem/suppression-rules/${id}`);
      ok(d.status === 204 && !(await listed(id)), `deleted  [${d.status}]`);
    }

    console.log("\n=== 4. a rule-level snooze counts what it swallows ===");
    {
      const s = await api("POST", `/api/siem/correlation-rules/${ruleA}/suppress`, { hours: 2, reason: "scan window" });
      ok(s.status === 200, `the rule is snoozed  [${s.status}]`);
      const { recordRuleSuppressionHit } = await import("../server/suppressionEngine");
      recordRuleSuppressionHit(ruleA, tenantA);
      recordRuleSuppressionHit(ruleA, tenantA);
      await new Promise((r) => setTimeout(r, 400));
      const rl = (await pool.query(`SELECT rule_logic FROM correlation_rules WHERE id = $1`, [ruleA])).rows[0]?.rule_logic ?? {};
      ok(rl.suppressedHits === 2 && typeof rl.lastSuppressedAt === "string" && rl.suppressedUntil && rl.suppressReason === "scan window",
        `two swallowed alerts are counted beside the snooze  [hits=${rl.suppressedHits} last=${rl.lastSuppressedAt}]`);
      const pipeline = stripComments(read("server/realtimePipeline.ts"));
      // The hit is counted on the rule's OWN row (rule.tenantId): since the
      // tenant hierarchy's phase 2 a rule may fire in a child tenant it is
      // propagated to, and the child's id would match no rule row.
      ok(/if \(suppressedUntil > new Date\(\)\) \{\s*recordRuleSuppressionHit\(rule\.id, rule\.tenantId \|\| tenantId\);\s*return;\s*\}/.test(pipeline),
        "the pipeline's rule-level branch counts the hit (on the rule's own row) before skipping the alert");
      const rowAfter = ((await api("GET", `/api/siem/correlation-rules?limit=50`)).body?.rules ?? []).find((r: any) => r.id === ruleA);
      ok(rowAfter?.ruleLogic?.suppressedHits === 2 && rowAfter?.ruleLogic?.suppressedUntil, "…and the rules list carries the snooze and the count for the page");
    }

    console.log("\n=== 5. the pages are bound to that contract ===");
    {
      const page = stripComments(read("client/src/pages/suppression-rules.tsx"));
      ok(/export function suppressionStatus\(/.test(page) && /if \(!rule\.isActive\) return \{ kind: "disabled"/.test(page) && /if \(t <= now\) return \{ kind: "expired", label: "Expired" \};/.test(page) && /Expires in/.test(page),
        "the status is computed from isActive AND expiresAt: Disabled / Expired / Expires in … / permanent");
      ok(!/rule\.isActive \? \(\s*<Badge className="bg-green-500 text-zinc-50">Active<\/Badge>/.test(page), "…the isActive-only badge is gone");
      ok(/data-testid=\{`suppression-expires-\$\{rule\.id\}`\}/.test(page) && /data-testid=\{`suppression-last-hit-\$\{rule\.id\}`\}/.test(page) && /data-testid=\{`suppression-owner-\$\{rule\.id\}`\}/.test(page),
        "…and the table shows expiry, last hit and owner");
      ok(/data-testid=\{`select-suppression-expiry-\$\{rule\.id\}`\}/.test(page) && /data-testid=\{`btn-suppression-toggle-\$\{rule\.id\}`\}/.test(page) && /"PATCH", body\)/.test(page),
        "…with per-row expiry and enable/disable controls that PATCH");
      ok(/const DEFAULT_SUPPRESSION_MINUTES = 30 \* 24 \* 60;/.test(page) && /suppressDurationMinutes: DEFAULT_SUPPRESSION_MINUTES,/.test(page),
        "a new rule defaults to 30 days, not permanent");
      const tune = stripComments(read("client/src/components/TuneDialog.tsx"));
      ok(/export const TUNE_DEFAULT_DURATION_MINUTES = 30 \* 24 \* 60;/.test(tune) && /suppressDurationMinutes: durationMinutes,/.test(tune) && !/suppressDurationMinutes: 0,/.test(tune),
        "TuneDialog sends the chosen duration, defaulting to 30 days, never a hard-coded 0");
      ok(/\{ minutes: 0, label: "Permanent \(never expires\)" \}/.test(tune) && /data-testid="select-tune-duration"/.test(tune), "…with permanent an explicit choice in the dialog");
      const rules = stripComments(read("client/src/pages/correlation-rules.tsx"));
      ok(/apiJson\(`\/api\/siem\/correlation-rules\/\$\{id\}\/suppress`, "POST", \{ hours, reason \}\)/.test(rules) && /data-testid="dialog-snooze-rule"/.test(rules),
        "the rules page is the UI caller of POST /:id/suppress (a Snooze dialog with hours and reason)");
      ok(/data-testid=\{`badge-snoozed-\$\{rule\.id\}`\}/.test(rules) && /rule\.ruleLogic\?\.suppressedHits \?\? 0/.test(rules), "…and shows a snoozed rule with the alerts it has swallowed");
    }

    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `cleanup left no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  suppressions-reviewable: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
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
