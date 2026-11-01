/**
 * Editing a rule keeps the ruleLogic keys the editor does not show.
 *
 * WHAT WAS WRONG. correlation_rules.rule_logic carries more than conditions,
 * window and threshold: the Sigma importer stores sigmaId, sigmaStatus,
 * sigmaAuthor, falsepositives, tags and provenance there
 * (server/sigmaImporter.ts), and POST /correlation-rules/:id/suppress stores
 * suppressedUntil / suppressReason there. PATCH /api/siem/correlation-rules/:id
 * validated the nested object with a plain z.object (productionSiem.ts:293-300),
 * which strips undeclared keys, and stored the validated object wholesale
 * (:2764-2776). The editor sends ruleLogic on every save
 * (correlation-rules.tsx:806-813). So one edit of an imported rule dropped it
 * off the Sigma page (that page filters on ruleLogic.sigmaId —
 * sigmaImporter.ts:1105-1108), the next import of the same pack re-created it
 * as a duplicate, and an edit of a suppressed rule silently lifted the
 * suppression. A partial nested PATCH was worse still: zod's defaults filled
 * the keys the client left out, so `{ ruleLogic: { threshold: 5 } }` stored
 * conditions: [] and a 300-minute window.
 *
 * WHAT THIS PINS. Over the real routes: an import-shaped ruleLogic survives a
 * full-body PATCH that does not carry its keys, and the Sigma page still lists
 * the rule; suppressedUntil survives a name edit and a ruleLogic edit; a
 * partial nested PATCH changes only what it names; null clears a key; a POST
 * with extra nested keys keeps them. Source pins hold the schema to
 * .passthrough() and the PATCH to the merge in server/correlationRuleLogic.ts.
 *
 * Run: DATABASE_URL=… npx tsx tests/rule-edit-keeps-rule-logic.test.ts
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
const imported = randomUUID();
const suppressed = randomUUID();

async function cleanup() {
  // The routes write their durable audit row detached from the response. Let
  // every one land before the purge, or a slow runner leaves one behind and the
  // residue check below reports it (it did, on CI, with all 24 behaviours green).
  try { await (await import("../server/security")).awaitPendingAuditWrites(); } catch { /* best effort */ }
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
  const logicOf = async (id: string) =>
    (await pool.query(`SELECT rule_logic, conditions, time_window_minutes, name FROM correlation_rules WHERE id = $1`, [id])).rows[0];

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `rl-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'content_developer')`,
      [devA, `ada-${S}@example.test`, tenantA]);
    const conditions = [{ field: "message", operator: "contains", value: "mimikatz" }];
    // Exactly the shape server/sigmaImporter.ts stores (convertSigmaToCorrelationRule).
    const importedLogic = {
      conditions, timeWindow: 5, threshold: 1,
      sigmaId: `sigma-${S}`, sigmaStatus: "stable", sigmaAuthor: "SigmaHQ",
      falsepositives: ["Legitimate administration scripts"], tags: ["attack.t1003"],
      provenance: { sourceId: "src-1", sourceName: "SigmaHQ main", sourceUrl: "https://example.test", licence: "DRL", importedAt: new Date().toISOString() },
    };
    await pool.query(
      `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, is_enabled, conditions, rule_logic, time_window_minutes, output_severity)
       VALUES ($1,$2,$3,'pattern_match',true,$4::jsonb,$5::jsonb,5,'high'),
              ($6,$2,$7,'threshold',true,$4::jsonb,$8::jsonb,10,'medium')`,
      [imported, tenantA, `Imported ${S}`, JSON.stringify(conditions), JSON.stringify(importedLogic),
       suppressed, `Suppressed ${S}`, JSON.stringify({ conditions, timeWindow: 10, threshold: 3, groupBy: "sourceIp" })]);

    SESSION = { nativeUserId: devA, loginAt: Date.now() };

    console.log("\n=== 1. an import-shaped ruleLogic survives a full-body PATCH that does not carry its keys ===");
    {
      const before = await api("GET", "/api/siem/sigma/rules");
      ok(before.status === 200 && (before.body?.rules ?? []).some((r: any) => r.id === imported), "the Sigma page lists the imported rule before the edit");
      // The editor's body: everything it shows, nothing it does not.
      const r = await api("PATCH", `/api/siem/correlation-rules/${imported}`, {
        name: `Imported ${S} (edited)`, description: "tuned", severity: "medium", category: "threat_detection",
        mitreAttackIds: ["T1003"], timeWindow: 15, isEnabled: true,
        ruleLogic: { conditions, timeWindow: 15, threshold: 2, customExpression: "" },
        conditions,
      });
      const row = await logicOf(imported);
      const rl = row?.rule_logic ?? {};
      ok(r.status === 200, `PATCH is accepted  [${r.status} ${JSON.stringify(r.body).slice(0, 80)}]`);
      ok(rl.sigmaId === importedLogic.sigmaId && rl.sigmaStatus === "stable" && rl.sigmaAuthor === "SigmaHQ",
        `…sigmaId / sigmaStatus / sigmaAuthor are still stored  [${rl.sigmaId}, ${rl.sigmaStatus}, ${rl.sigmaAuthor}]`);
      ok(Array.isArray(rl.falsepositives) && rl.falsepositives[0] === "Legitimate administration scripts" && Array.isArray(rl.tags) && rl.tags[0] === "attack.t1003",
        "…falsepositives and tags are still stored");
      ok(rl.provenance?.sourceName === "SigmaHQ main", "…provenance is still stored");
      ok(rl.threshold === 2 && rl.timeWindow === 15 && row.time_window_minutes === 15 && row.name === `Imported ${S} (edited)`,
        `…and the edit itself landed  [threshold=${rl.threshold} timeWindow=${rl.timeWindow} column=${row.time_window_minutes}]`);
      const after = await api("GET", "/api/siem/sigma/rules");
      ok(after.status === 200 && (after.body?.rules ?? []).some((r: any) => r.id === imported), "the Sigma page still lists it after the edit");
    }

    console.log("\n=== 2. a rule-level suppression survives an edit ===");
    {
      const s = await api("POST", `/api/siem/correlation-rules/${suppressed}/suppress`, { hours: 2, reason: "tuning window" });
      ok(s.status === 200 && s.body?.suppressedUntil, `the rule is suppressed for two hours  [${s.status}]`);
      const untilStored = (await logicOf(suppressed)).rule_logic?.suppressedUntil;
      const n = await api("PATCH", `/api/siem/correlation-rules/${suppressed}`, { name: `Suppressed ${S} (renamed)` });
      let rl = (await logicOf(suppressed)).rule_logic ?? {};
      ok(n.status === 200 && rl.suppressedUntil === untilStored && rl.suppressReason === "tuning window",
        `a name edit keeps suppressedUntil and suppressReason  [${rl.suppressedUntil}]`);
      const e = await api("PATCH", `/api/siem/correlation-rules/${suppressed}`, {
        ruleLogic: { conditions, timeWindow: 10, threshold: 4, groupBy: "sourceIp", customExpression: "" }, conditions,
      });
      rl = (await logicOf(suppressed)).rule_logic ?? {};
      ok(e.status === 200 && rl.suppressedUntil === untilStored && rl.threshold === 4,
        `a ruleLogic edit keeps the suppression and applies the threshold  [until=${rl.suppressedUntil} threshold=${rl.threshold}]`);
    }

    console.log("\n=== 3. a partial nested PATCH changes only what it names ===");
    {
      const r = await api("PATCH", `/api/siem/correlation-rules/${suppressed}`, { ruleLogic: { threshold: 7 } });
      const row = await logicOf(suppressed);
      const rl = row.rule_logic ?? {};
      ok(r.status === 200 && rl.threshold === 7, `threshold is 7  [${r.status} ${rl.threshold}]`);
      ok(Array.isArray(rl.conditions) && rl.conditions.length === 1 && Array.isArray(row.conditions) && row.conditions.length === 1,
        `…the conditions were NOT wiped by a zod default  [nested=${rl.conditions?.length} column=${row.conditions?.length}]`);
      ok(rl.timeWindow === 10 && row.time_window_minutes === 10, `…the window was NOT reset to 300 by a zod default  [${rl.timeWindow} / ${row.time_window_minutes}]`);
      ok(rl.groupBy === "sourceIp" && rl.suppressReason === "tuning window", "…and the grouping and the suppression are untouched");
    }

    console.log("\n=== 4. null clears a key; a value sets it; absence keeps it ===");
    {
      const r = await api("PATCH", `/api/siem/correlation-rules/${suppressed}`, { ruleLogic: { groupBy: null } });
      const rl = (await logicOf(suppressed)).rule_logic ?? {};
      ok(r.status === 200 && !("groupBy" in rl), `groupBy: null removes the grouping  [${r.status} groupBy=${String(rl.groupBy)}]`);
      ok(rl.threshold === 7 && rl.suppressReason === "tuning window", "…and everything else stays");
      const g = await api("GET", `/api/siem/correlation-rules/${suppressed}`);
      ok(g.status === 200 && g.body?.groupBy === null && g.body?.threshold === 7, "…and the read surface agrees");
    }

    console.log("\n=== 5. a POST with extra nested keys keeps them ===");
    {
      const r = await api("POST", `/api/siem/correlation-rules`, {
        name: `Created ${S}`, severity: "low",
        conditions, ruleLogic: { conditions, timeWindow: 5, threshold: 1, customExpression: "", tags: ["attack.t1110"], falsepositives: ["none"] },
      });
      ok(r.status === 201, `created  [${r.status}]`);
      const rl = r.status === 201 ? (await logicOf(r.body.id)).rule_logic ?? {} : {};
      ok(Array.isArray(rl.tags) && rl.tags[0] === "attack.t1110" && Array.isArray(rl.falsepositives), "…with the extra keys stored");
    }

    console.log("\n=== 6. the route is bound to that contract ===");
    {
      const ps = stripComments(read("server/routes/productionSiem.ts"));
      ok(/const ruleLogicSchema = z\.object\(\{[\s\S]{0,900}?\}\)\.passthrough\(\);/.test(ps),
        "the nested ruleLogic schema is .passthrough(): known keys validated, the rest kept");
      ok(/const correlationRulePatchSchema = partialForPatch\(correlationRuleSchema\)\.extend\(\{ ruleLogic: partialForPatch\(ruleLogicSchema\)\.optional\(\) \}\);/.test(ps),
        "…and PATCH validates the nested object with partialForPatch, so no default is invented for a key the client left out");
      ok(/correlationRulePatchSchema\.safeParse\(req\.body\)/.test(ps), "…which is the schema the PATCH route parses with");
      ok(/let base = mergeRuleLogicPatch\(previousRow\.ruleLogic, ruleLogic\);/.test(ps),
        "…and the stored ruleLogic is the base the PATCH merges into (server/correlationRuleLogic.ts)");
      const m = stripComments(read("server/correlationRuleLogic.ts"));
      ok(/if \(value === null\) delete out\[key\];\s*else out\[key\] = value;/.test(m), "the merge: null clears, a value sets, absence keeps");
    }

    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `cleanup left no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  rule-edit-keeps-rule-logic: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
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
