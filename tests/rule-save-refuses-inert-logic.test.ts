/**
 * A rule that the engine would never evaluate is refused at save, and the form
 * can say what the engine can do.
 *
 * WHAT WAS WRONG. `ruleLogic.customExpression` was stored (productionSiem.ts
 * :299) and read by no engine code; the editor's "Custom Logic" tab wrote it
 * and left the default `message contains ""` condition in place
 * (correlation-rules.tsx:240), which compiles to never-match — so a
 * custom-mode rule listed as enabled and fired nothing, while the old client
 * tester said MATCH. groupBy / uniqueField are accepted by the API and used by
 * the engine (per-entity thresholds, distinct counts) but the visual form had
 * no way to set them (only the meta display at :142-143). An operator the
 * engine does not know, or a value-taking operator with an empty value, stored
 * with a 201 and a compile-time warning nobody reads.
 *
 * WHAT THIS PINS. Over the real routes: a non-empty customExpression is a 400
 * on create and on edit; `contains ""`, `starts_with ""` and an unknown
 * operator are 400s that name the condition; `equals ""` is still accepted (an
 * explicit empty compare); a nested groupBy / uniqueField round-trips and null
 * clears it. The module's operator list is the engine's own compileRule switch,
 * read from source. The page has no Custom Logic tab, carries Group-by and
 * Distinct-field pickers bound to ruleLogic, and always sends customExpression
 * as "" so a legacy rule that carried one can still be saved (clearing it).
 *
 * Run: DATABASE_URL=… npx tsx tests/rule-save-refuses-inert-logic.test.ts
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
    return { status: res.status, body: parsed };
  };
  const good = [{ field: "message", operator: "contains", value: "mimikatz" }];
  const create = (extra: Record<string, unknown>, conditions: any[] = good) => api("POST", "/api/siem/correlation-rules", {
    name: `rule ${S} ${randomUUID().slice(0, 4)}`, severity: "low", conditions,
    ruleLogic: { conditions, timeWindow: 5, threshold: 1, customExpression: "", ...extra },
  });
  // The zod issues as plain text (JSON.stringify would escape the quotes the assertions look for).
  const messages = (r: { body: any }) =>
    Array.isArray(r.body?.details) ? r.body.details.map((d: any) => String(d.message ?? d)).join(" | ") : JSON.stringify(r.body);

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `inert-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'content_developer')`,
      [devA, `ada-${S}@example.test`, tenantA]);
    SESSION = { nativeUserId: devA, loginAt: Date.now() };

    console.log("\n=== 0. the module's operator list is the engine's own switch ===");
    {
      const pipeline = stripComments(read("server/realtimePipeline.ts"));
      const at = pipeline.indexOf("export function compileRule(");
      const end = pipeline.indexOf("export const SEARCHABLE_KEY", at);
      const engineOps = [...new Set([...pipeline.slice(at, end).matchAll(/case "([a-z_]+)":/g)].map((m) => m[1]))].sort();
      const { ENGINE_OPERATORS } = await import("../server/correlationRuleValidation");
      const ours = [...ENGINE_OPERATORS].sort();
      ok(engineOps.length >= 20 && JSON.stringify(engineOps) === JSON.stringify(ours),
        `ENGINE_OPERATORS equals compileRule's case labels  [engine=${engineOps.length} module=${ours.length}]`);
    }

    console.log("\n=== 1. a Custom Logic expression is refused, on create and on edit ===");
    let editable = "";
    {
      const r = await create({ customExpression: 'event.type == "login_failed" AND count(event.source_ip, 5m) >= 5' });
      ok(r.status === 400 && /not evaluated by the detection engine/.test(messages(r)),
        `POST with a non-empty customExpression is a 400 that says why  [${r.status} ${messages(r).slice(0, 90)}]`);
      const okr = await create({});
      ok(okr.status === 201, `the same rule with an empty expression is created  [${okr.status}]`);
      editable = okr.body?.id;
      const p = await api("PATCH", `/api/siem/correlation-rules/${editable}`, { ruleLogic: { customExpression: "count() > 5" } });
      ok(p.status === 400 && /not evaluated by the detection engine/.test(messages(p)), `PATCH with a non-empty customExpression is a 400  [${p.status}]`);
    }

    console.log("\n=== 2. a condition the engine would never evaluate is refused by name ===");
    {
      const empty = await create({}, [{ field: "message", operator: "contains", value: "" }]);
      ok(empty.status === 400 && /Condition 0 \(message contains\): the value is empty/.test(messages(empty)),
        `contains "" is a 400 naming the condition  [${empty.status} ${messages(empty).slice(0, 90)}]`);
      const sw = await create({}, [{ field: "user", operator: "starts_with", value: "" }]);
      ok(sw.status === 400 && /matches every event/.test(messages(sw)), `starts_with "" is a 400 saying it would match everything  [${sw.status}]`);
      const unknown = await create({}, [{ field: "message", operator: "startsWith", value: "Event" }]);
      ok(unknown.status === 400 && /operator "startsWith" is not one the detection engine evaluates/.test(messages(unknown)),
        `an operator the engine does not know is a 400 naming it  [${unknown.status} ${messages(unknown).slice(0, 160)}]`);
      const nested = await api("POST", "/api/siem/correlation-rules", {
        name: `nested ${S}`, severity: "low", conditions: [], ruleLogic: { conditions: [{ field: "message", operator: "contains", value: "" }], timeWindow: 5, threshold: 1 },
      });
      ok(nested.status === 400, `…and the nested conditions path is gated the same way  [${nested.status}]`);
      const eq = await create({}, [{ field: "user", operator: "equals", value: "" }]);
      ok(eq.status === 201, `equals "" (an explicit empty compare) is still accepted  [${eq.status}]`);
      const p = await api("PATCH", `/api/siem/correlation-rules/${editable}`, { conditions: [{ field: "message", operator: "regexp", value: "x" }] });
      ok(p.status === 400 && /"regexp" is not one/.test(messages(p)), `PATCH is gated too  [${p.status} ${messages(p).slice(0, 160)}]`);
      const still = await api("GET", `/api/siem/correlation-rules/${editable}`);
      ok(still.status === 200 && still.body?.conditions?.[0]?.operator === "contains", "…and the refused edit changed nothing");
    }

    console.log("\n=== 3. grouping is expressible: a nested groupBy / uniqueField round-trips, null clears ===");
    {
      const r = await create({ threshold: 5, groupBy: "sourceIp", uniqueField: "user" });
      ok(r.status === 201 && r.body?.groupBy === "sourceIp" && r.body?.uniqueField === "user" && r.body?.threshold === 5,
        `created with per-sourceIp grouping and a distinct user count  [${r.status} groupBy=${r.body?.groupBy} uniqueField=${r.body?.uniqueField}]`);
      const stored = (await pool.query(`SELECT rule_logic FROM correlation_rules WHERE id = $1`, [r.body.id])).rows[0]?.rule_logic ?? {};
      ok(stored.groupBy === "sourceIp" && stored.uniqueField === "user", "…stored where the engine reads it (ruleLogic)");
      const c = await api("PATCH", `/api/siem/correlation-rules/${r.body.id}`, { ruleLogic: { uniqueField: null } });
      const after = (await pool.query(`SELECT rule_logic FROM correlation_rules WHERE id = $1`, [r.body.id])).rows[0]?.rule_logic ?? {};
      ok(c.status === 200 && !("uniqueField" in after) && after.groupBy === "sourceIp", `uniqueField: null clears the distinct count and keeps the grouping  [${c.status}]`);
      const n = await create({ groupBy: null, uniqueField: null });
      const nstored = (await pool.query(`SELECT rule_logic FROM correlation_rules WHERE id = $1`, [n.body?.id])).rows[0]?.rule_logic ?? {};
      ok(n.status === 201 && !("groupBy" in nstored) && !("uniqueField" in nstored), `a create with null grouping stores no grouping keys  [${n.status}]`);
    }

    console.log("\n=== 4. the editor is bound to that contract ===");
    {
      const page = stripComments(read("client/src/pages/correlation-rules.tsx"));
      ok(!/data-testid="tab-custom-mode"/.test(page) && !/data-testid="textarea-custom-expression"/.test(page) && !/const LOGIC_EXAMPLES/.test(page),
        "the Custom Logic tab, its textarea and its syntax help are gone");
      ok(/data-testid="select-group-by"/.test(page) && /data-testid="select-unique-field"/.test(page),
        "…Group-by and Distinct-field pickers exist");
      ok(/ruleLogic: \{ \.\.\.formData\.ruleLogic, groupBy: v \|\| null \}/.test(page) && /ruleLogic: \{ \.\.\.formData\.ruleLogic, uniqueField: v \|\| null \}/.test(page),
        "…bound to ruleLogic.groupBy / ruleLogic.uniqueField, with an empty pick clearing (null)");
      ok(/options=\{CORRELATION_FIELDS\}/.test(page) && (page.match(/options=\{CORRELATION_FIELDS\}/g) ?? []).length >= 3,
        "…offering the same field list as the condition builder (client/src/lib/ruleBuilderOptions.ts)");
      ok(/customExpression: ""/.test(page) && !/customExpression: ruleLogicData\.customExpression/.test(page) && !/customExpression: aiGeneratedRule\.customExpression/.test(page),
        "…and every save sends customExpression as \"\" (a legacy expression is cleared, never re-sent to be refused)");
      ok(/data-testid="notice-legacy-custom-expression"/.test(page), "…saying so when the rule being edited carried one");
      const ps = stripComments(read("server/routes/productionSiem.ts"));
      ok(/\.superRefine\(refineRuleConditions\)/.test(ps) && !/const refineRegexConditions/.test(ps),
        "the schema runs the shared refinement (server/correlationRuleValidation.ts) on both condition arrays");
      ok(/customExpression: customExpressionSchema,/.test(ps), "…and the nested customExpression field is the refusing schema");
    }

    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `cleanup left no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  rule-save-refuses-inert-logic: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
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
