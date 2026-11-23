/**
 * A Sigma import says what it dropped, says why a rule failed, and imports
 * disabled unless told otherwise.
 *
 * WHAT WAS WRONG. server/sigmaImporter.ts:640-648 dropped a negated filter it
 * could not express (a filter spanning several conditions, or an operator
 * with no exact negation) with a server log only — the imported rule was
 * WIDER than written and nothing on the page said so. Interactive imports
 * defaulted to enabled (:901; the route passed no isEnabled,
 * productionSiem.ts:6077) while the scheduled Content Hub defaults opt-in,
 * so a pasted pack of hundreds of rules went live at once. The page showed
 * "N errors" with no messages (sigma-rules.tsx:137-144) and the preview
 * (:309-390) showed no warnings.
 *
 * WHAT THIS PINS. Over the real routes: importing a rule whose `not filter`
 * spans two keys returns a warning naming the selection and the loss, the
 * rule is imported DISABLED, and enableOnImport: true imports it enabled; a
 * rule that cannot be converted is reported with its message; the preview
 * carries the same warning per rule; importSigmaRules itself defaults to
 * disabled. The page sends the explicit choice (off by default) and renders
 * the messages and the warnings.
 *
 * Run: DATABASE_URL=… npx tsx tests/sigma-import-warns-and-imports-disabled.test.ts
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

/**
 * `selection and not filter`, where the filter spans NINE keys.
 *
 * A filter of a few keys is no longer dropped: NOT(a AND b) imports exactly, as
 * one rule per alternative (section 5). Nine keys would be nine rules, past the
 * importer's limit of eight per detection — and THAT is what is still dropped,
 * with the warning this file is about.
 */
const droppedNegation = (id: string) => `title: Dropped negation ${id}
id: ${id}
status: test
description: a filter the flat engine cannot negate
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: 'mimikatz'
  filter:
    User: 'svc_scanner'
    ParentImage|endswith: '\\\\scanner.exe'
    Image|endswith: '\\\\probe.exe'
    IntegrityLevel: 'System'
    LogonId: '0x3e7'
    Company: 'Scanner Corp'
    Product: 'Scanner'
    CurrentDirectory|startswith: 'C:\\\\Scanner'
    Description: 'authorised scanner'
  condition: selection and not filter
level: high
tags:
  - attack.t1003`;

const unconvertible = (id: string) => `title: Unconvertible ${id}
id: ${id}
logsource:
  category: process_creation
detection:
  sel_a:
    CommandLine|contains: 'a'
  sel_b:
    Image|endswith: 'b.exe'
  condition: ( sel_a or sel_b
level: low`;

/** `a or b` across two different fields: one rule cannot hold it, two can. */
const twoAlternatives = (id: string) => `title: Two alternatives ${id}
id: ${id}
logsource:
  category: process_creation
  product: windows
detection:
  sel_tool:
    CommandLine|contains: 'hexstrike_server.py'
  sel_child:
    ParentCommandLine|contains: 'hexstrike_server.py'
    User: 'www-data'
  filter:
    CommandLine|contains: 'pytest'
    User: 'ci'
  condition: (sel_tool or sel_child) and not filter
level: high`;

async function cleanup() {
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json({ limit: "2mb" }));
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
  const stored = async (sigmaId: string) =>
    (await pool.query(`SELECT id, is_enabled, conditions FROM correlation_rules WHERE tenant_id = $1 AND rule_logic->>'sigmaId' = $2`, [tenantA, sigmaId])).rows[0];

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `sig-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'content_developer')`,
      [devA, `ada-${S}@example.test`, tenantA]);
    SESSION = { nativeUserId: devA, loginAt: Date.now() };

    console.log("\n=== 1. the preview says what a dropped negation costs ===");
    {
      const r = await api("POST", "/api/siem/sigma/preview", { yaml: droppedNegation(`prev-${S}`) });
      const p = r.body?.rules?.[0];
      ok(r.status === 200 && p?.converted && Array.isArray(p.warnings) && p.warnings.length === 1,
        `the preview converts the rule and carries one warning  [${r.status} ${JSON.stringify(p?.warnings)}]`);
      ok(/negated selection "filter" spans 9 conditions/.test(String(p?.warnings?.[0])) && /dropped/.test(String(p?.warnings?.[0])) && /wider/i.test(String(p?.warnings?.[0])),
        "…naming the selection, the count, that it was dropped, and that the rule is wider than written");
      ok(p?.converted?.conditions?.length === 1, `…and the converted rule carries only the positive selection  [${p?.converted?.conditions?.length}]`);
      const bad = await api("POST", "/api/siem/sigma/preview", { yaml: unconvertible(`prevbad-${S}`) });
      ok(bad.status === 200 && typeof bad.body?.rules?.[0]?.error === "string" && /unclosed parenthesis/.test(bad.body.rules[0].error),
        "an unconvertible rule previews with its error message");
    }

    console.log("\n=== 2. the import returns the warning and imports DISABLED by default ===");
    {
      const id = `imp-${S}`;
      const r = await api("POST", "/api/siem/sigma/import", { yaml: droppedNegation(id) + "\n---\n" + unconvertible(`impbad-${S}`) });
      ok(r.status === 200 && r.body?.imported === 1 && r.body?.errors?.length === 1 && Array.isArray(r.body?.warnings) && r.body.warnings.length === 1,
        `imported 1, 1 error, 1 warning  [${r.status} ${JSON.stringify({ imported: r.body?.imported, errors: r.body?.errors?.length, warnings: r.body?.warnings?.length })}]`);
      ok(/^Rule "Dropped negation /.test(String(r.body?.warnings?.[0])) && /dropped/.test(String(r.body?.warnings?.[0])),
        `…the warning names the rule  [${String(r.body?.warnings?.[0]).slice(0, 90)}]`);
      ok(/^Rule "Unconvertible /.test(String(r.body?.errors?.[0])) && /unclosed parenthesis/.test(String(r.body?.errors?.[0])),
        `…and the error carries its message, not just a count  [${String(r.body?.errors?.[0]).slice(0, 90)}]`);
      ok(r.body?.enabled === false, `…and the response says the rules were imported disabled  [enabled=${r.body?.enabled}]`);
      const row = await stored(id);
      ok(row && row.is_enabled === false, `the stored rule is DISABLED  [is_enabled=${row?.is_enabled}]`);
      ok(Array.isArray(row?.conditions) && row.conditions.length === 1, "…with only the positive selection (the dropped negation is not pretended)");
    }

    console.log("\n=== 3. enableOnImport: true is the explicit opt-in ===");
    {
      const id = `on-${S}`;
      const r = await api("POST", "/api/siem/sigma/import", { yaml: droppedNegation(id), enableOnImport: true });
      ok(r.status === 200 && r.body?.imported === 1 && r.body?.enabled === true, `imported with enableOnImport  [${r.status} enabled=${r.body?.enabled}]`);
      ok((await stored(id))?.is_enabled === true, "…and the stored rule is enabled");
      const { importSigmaRules } = await import("../server/sigmaImporter");
      const direct = await importSigmaRules(droppedNegation(`direct-${S}`), tenantA);
      ok(direct.imported === 1 && (await stored(`direct-${S}`))?.is_enabled === false && direct.warnings.length === 1,
        "importSigmaRules itself defaults to disabled and returns the warning");
    }

    console.log("\n=== 5. an OR across fields, and an exclusion of two conditions, import exactly — as several rules ===");
    {
      const id = `alt-${S}`;
      const prev = await api("POST", "/api/siem/sigma/preview", { yaml: twoAlternatives(`altprev-${S}`) });
      const p = prev.body?.rules?.[0];
      ok(prev.status === 200 && Array.isArray(p?.alternatives) && p.alternatives.length === 4,
        `the preview lists every rule the document imports as  [${prev.status} ${p?.alternatives?.length} alternatives; error ${p?.error ?? "none"}]`);
      ok(Array.isArray(p?.warnings) && p.warnings.some((w: string) => /imports as 4 rules/.test(w)) && !p.warnings.some((w: string) => /WIDER/.test(w)),
        `…with a warning that says so, and none that says anything was dropped  [${JSON.stringify(p?.warnings).slice(0, 120)}]`);
      const r = await api("POST", "/api/siem/sigma/import", { yaml: twoAlternatives(id) });
      ok(r.status === 200 && r.body?.imported === 4 && r.body?.errors?.length === 0, `the import stores four rules  [${r.status} imported=${r.body?.imported} errors=${JSON.stringify(r.body?.errors)}]`);
      const rows = (await pool.query(`SELECT id, name, alert_title, conditions, rule_logic, is_enabled, rule_type, output_severity, output_category, time_window_minutes
                                        FROM correlation_rules WHERE tenant_id = $1 AND rule_logic->>'sigmaId' = $2 ORDER BY name`, [tenantA, id])).rows;
      ok(rows.length === 4 && rows.every((x: any, k: number) => x.name === `Two alternatives ${id} (variant ${k + 1} of 4)` && x.alert_title === `Two alternatives ${id}`),
        `…named as variants, each alerting under the detection's own title  [${rows.map((x: any) => x.name.slice(-16)).join(" | ")}]`);
      // (tool or child) and not (pytest and ci)
      //   = tool,  not pytest        | tool,  pytest, not ci
      //   | child, not pytest        | child, pytest, not ci
      const shapes = rows.map((x: any) => (x.conditions as any[]).map((c) => `${c.field} ${c.operator}`).sort().join(" & "));
      ok(new Set(shapes).size === 4 && rows.every((x: any) => (x.conditions as any[]).some((c) => /^not_/.test(c.operator))),
        `each rule is one alternative and every one carries the exclusion  [${shapes.join(" || ")}]`);
      const again = await api("POST", "/api/siem/sigma/import", { yaml: twoAlternatives(id) });
      ok(again.body?.imported === 0 && again.body?.skipped === 1, `importing the same document again adds nothing  [imported=${again.body?.imported} skipped=${again.body?.skipped}]`);

      // Out as Sigma and back: every alternative returns, not just the first.
      const { correlationRulesToSigma } = await import("../server/sigmaExporter");
      const { importSigmaRules } = await import("../server/sigmaImporter");
      const exported = correlationRulesToSigma(rows.map((x: any) => ({
        id: x.id, name: x.name, alertTitle: x.alert_title, conditions: x.conditions, ruleLogic: x.rule_logic, isEnabled: x.is_enabled,
        ruleType: x.rule_type, outputSeverity: x.output_severity, outputCategory: x.output_category, timeWindowMinutes: x.time_window_minutes,
      })) as any);
      ok(exported.count === 4 && (exported.yaml.match(/variant:/g) ?? []).length === 4, `the export says which alternative each rule is  [${exported.count} rules]`);
      await pool.query(`DELETE FROM correlation_rule_versions WHERE rule_id = ANY($1)`, [rows.map((x: any) => x.id)]).catch(() => {});
      await pool.query(`DELETE FROM correlation_rules WHERE id = ANY($1)`, [rows.map((x: any) => x.id)]);
      const back = await importSigmaRules(exported.yaml, tenantA);
      const backRows = (await pool.query(`SELECT name, conditions FROM correlation_rules WHERE tenant_id = $1 AND rule_logic->>'sigmaId' = $2 ORDER BY name`, [tenantA, id])).rows;
      ok(back.imported === 4 && backRows.length === 4, `re-importing the export brings back all four  [imported=${back.imported}, errors=${JSON.stringify(back.errors).slice(0, 120)}]`);
      ok(JSON.stringify(backRows.map((x: any) => x.conditions)) === JSON.stringify(rows.map((x: any) => x.conditions)), "…with exactly the conditions they left with");
    }

    console.log("\n=== 4. the page is bound to that contract ===");
    {
      const page = stripComments(read("client/src/pages/sigma-rules.tsx"));
      ok(/const \[enableOnImport, setEnableOnImport\] = useState\(false\);/.test(page), "the page's enable-on-import choice defaults to OFF");
      ok(/apiJson<SigmaImportResult>\("\/api\/siem\/sigma\/import", "POST", \{ yaml, enableOnImport \}\)/.test(page), "…and is sent with the import");
      ok(/data-testid="checkbox-enable-on-import"/.test(page), "…as a visible control");
      ok(/data-testid="sigma-import-result"/.test(page) && /lastImport\.errors\.map\(/.test(page) && /lastImport\.warnings\.map\(/.test(page),
        "the import result lists every error and warning message, not a count");
      ok(/preview\.warnings/.test(page) && /data-testid="sigma-preview-warnings"/.test(page), "the preview shows a rule's warnings");
      ok(/warnings: string\[\];/.test(page), "the result type declares warnings");
      const imp = stripComments(read("server/sigmaImporter.ts"));
      ok(/export function convertSigmaForPreview\(/.test(imp) && /warnings\.push\(/.test(imp) && /isEnabled: options\.isEnabled === true,/.test(imp),
        "the importer collects warnings and defaults to disabled");
      const ps = stripComments(read("server/routes/productionSiem.ts"));
      ok(/isEnabled: req\.body\?\.enableOnImport === true/.test(ps), "the import route passes the explicit choice");
      const hub = stripComments(read("server/detectionContentHub.ts"));
      ok(/isEnabled: source\.autoEnableRules === true,/.test(hub), "the scheduled Content Hub path still passes its own explicit choice");
    }

    await new Promise((r) => setTimeout(r, 400));
    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `cleanup left no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  sigma-import-warns-and-imports-disabled: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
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
