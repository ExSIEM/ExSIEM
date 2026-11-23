/**
 * Sigma export round-trips.
 *
 * The importer has existed for a long time; nothing went the other way, so a
 * rule authored or tuned in ExSIEM could not live in git, be reviewed as a
 * diff, or be handed to another SIEM. sigmaExporter.ts is the inverse of the
 * importer, and this gate holds both ends to one contract:
 *
 *   1. every engine operator exports to a Sigma document that parses, with the
 *      classic field spellings (User / src_ip / dst_ip), the right modifiers,
 *      `filter_N` + `and not` for negations, and a v2 correlation document
 *      when the rule counts events;
 *   2. export → import is EXACT while the detection block is untouched: the
 *      conditions, threshold, window, grouping, custom expression, type and
 *      category all come back (via x-exsiem, guarded by a hash);
 *   3. a hand-edited detection block wins over the native conditions, and the
 *      engine-only settings are still restored;
 *   4. what Sigma cannot say is reported, never silently dropped;
 *   5. two importer improvements that ride along: `selection and not filter`
 *      with a single-field filter imports as an EXACT negated condition
 *      (equality stays exact inside a negation) instead of being dropped, and
 *      a catalogued field name is kept rather than folded into `message`;
 *   6. a Sigma correlation document is recognised and skipped, not errored;
 *   7. the routes and the page are wired (read from source).
 *
 * RED-PROOF: in sigmaExporter.ts change `case "contains": addSel(\`${sField}|contains\`…`
 * to emit `|startswith` — sections 1 and 3 fail. Or in sigmaImporter.ts make
 * `bodyUntouched` always false — section 2 fails.
 *
 * DB-free: the importer's module graph reaches ./db, which only needs the
 * variable to be set. Run: npx tsx tests/sigma-export-roundtrip.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@127.0.0.1:1/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);

import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import yaml from "js-yaml";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const { correlationRuleToSigma, correlationRulesToSigma, detectionHash, parseListValue } = await import("../server/sigmaExporter");
const { parseMultipleSigmaYaml, parseSigmaYaml, convertSigmaToCorrelationRule, convertSigmaWithWarnings, isCorrelationDocument, negatedSelectionNames } = await import("../server/sigmaImporter");

let pass = 0, fail = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { pass++; console.log(`  ✓ ${msg}`); }
  else { fail++; console.log(`  ✗ FAIL: ${msg}`); }
}
const byKey = (conds: Array<{ field: string; operator: string; value: unknown }>) =>
  [...conds].map((c) => `${c.field}|${c.operator}|${typeof c.value === "string" ? c.value : JSON.stringify(c.value)}`).sort();

const TENANT = "sigma-export-gate";
const fullRule = {
  id: "11111111-2222-4333-8444-555555555555",
  name: "Every operator, once",
  description: "Exercises the exporter",
  isEnabled: true,
  ruleType: "threshold",
  conditions: [
    { field: "message", operator: "contains", value: "powershell" },
    { field: "message", operator: "contains", value: "-enc" },
    { field: "user", operator: "equals", value: "admin" },
    { field: "sourceIp", operator: "starts_with", value: "10." },
    { field: "destinationIp", operator: "ends_with", value: ".1" },
    { field: "action", operator: "regex", value: "^(allow|deny)$" },
    { field: "port", operator: "in", value: "[\"22\",\"3389\"]" },
    { field: "message", operator: "contains_any", value: "mimikatz,sekurlsa" },
    { field: "threatScore", operator: "gte", value: "70" },
    { field: "user", operator: "not_equals", value: "SYSTEM" },
    { field: "message", operator: "not_contains", value: "healthcheck" },
    { field: "source", operator: "exists", value: "" },
    { field: "sourceIp", operator: "in_referenceset", value: "vip_hosts" },
  ],
  ruleLogic: { threshold: 5, timeWindow: 10, groupBy: "user", uniqueField: "sourceIp", customExpression: "count() > 5", conditions: [] },
  timeWindowMinutes: 10,
  outputSeverity: "high",
  outputCategory: "Execution",
  alertTitle: "Custom alert title",
  mitreTactics: ["TA0002"],
  mitreTechniqueIds: ["T1059.001"],
  createdAt: new Date("2026-09-01T00:00:00Z"),
  updatedAt: new Date("2026-09-13T00:00:00Z"),
};

console.log("\n── 1. every operator exports to a Sigma document that parses ──");
const out = correlationRuleToSigma(fullRule as any);
const docs = yaml.loadAll(out.yaml) as any[];
ok(docs.length === 2, `two documents: the rule and its correlation (got ${docs.length})`);
const d = docs[0];
ok(d.title === fullRule.name && d.id === fullRule.id && d.level === "high", `title/id/level carried (${d.title}, ${d.level})`);
ok(d.logsource?.product === "windows" && d.logsource?.category === "process_creation", `logsource inverts the importer's category map (${JSON.stringify(d.logsource)})`);
ok(Array.isArray(d.tags) && d.tags.includes("attack.t1059.001") && d.tags.includes("attack.execution"), `technique and tactic tags (${JSON.stringify(d.tags)})`);
const sel = d.detection?.selection ?? {};
ok(Array.isArray(sel["message|contains|all"]) && sel["message|contains|all"].length === 2, `two contains on one field become |contains|all (${JSON.stringify(sel["message|contains|all"])})`);
ok(sel["User"] === "admin", `user equals → User: admin (got ${sel["User"]})`);
ok(sel["src_ip|startswith"] === "10." && sel["dst_ip|endswith"] === ".1", "starts_with / ends_with → |startswith / |endswith on the classic names");
ok(typeof sel["action|re"] === "string" && sel["action|re"].startsWith("(?i)"), `regex → |re with the engine's case-insensitivity made explicit (${sel["action|re"]})`);
ok(Array.isArray(sel["dst_port"]) && sel["dst_port"].join(",") === "22,3389", `in → value list under Sigma's dst_port (${JSON.stringify(sel["dst_port"])})`);
ok(Array.isArray(sel["message|contains"]) && sel["message|contains"].length === 2, `contains_any → |contains list (${JSON.stringify(sel["message|contains"])})`);
ok(sel["threatScore|gte"] === 70, `gte → |gte (got ${sel["threatScore|gte"]})`);
const filters = Object.keys(d.detection).filter((k) => k.startsWith("filter_"));
ok(filters.length === 3, `three filters: not_equals, not_contains, exists (got ${filters.length})`);
ok(/^selection( and not filter_\d)+$/.test(d.detection.condition), `condition is "selection and not filter_N…" (${d.detection.condition})`);
ok(d.detection.filter_1?.User === "SYSTEM" && d.detection.filter_2?.["message|contains"] === "healthcheck" && d.detection.filter_3?.source === null,
  "filters carry the negated forms, and exists is a null filter");
ok(docs[1]?.correlation?.type === "event_count" && docs[1].correlation.condition?.gte === 5 && docs[1].correlation.timespan === "10m" && docs[1].correlation["group-by"]?.[0] === "User",
  `correlation document: event_count ≥ 5 in 10m grouped by User (${JSON.stringify(docs[1]?.correlation)})`);
ok(isCorrelationDocument(docs[1]) && !isCorrelationDocument(docs[0]), "the correlation document is recognised as such, the rule is not");
const x = d["x-exsiem"];
ok(x?.engine === "exsiem" && x.threshold === 5 && x.timeWindow === 10 && x.groupBy === "user" && x.uniqueField === "sourceIp" && x.customExpression === "count() > 5" && x.ruleType === "threshold" && x.category === "Execution" && x.alertTitle === "Custom alert title",
  "x-exsiem carries every engine-only setting");
ok(x?.detectionHash === detectionHash(d.detection), "x-exsiem.detectionHash matches the detection block as written");
ok(Array.isArray(x?.unexported) && x.unexported.length === 1 && x.unexported[0].operator === "in_referenceset", `the reference-set condition is listed as unexported (${JSON.stringify(x?.unexported)})`);
ok(out.notes.some((n) => /in_referenceset/.test(n)) && out.notes.some((n) => /custom expression/i.test(n)), `notes name what Sigma cannot say (${out.notes.length} notes)`);

console.log("\n── 2. export → import is exact while the body is untouched ──");
const parsed = parseMultipleSigmaYaml(out.yaml);
const back = convertSigmaToCorrelationRule(parsed[0], TENANT);
ok(JSON.stringify(byKey(back.conditions as any)) === JSON.stringify(byKey(fullRule.conditions as any)), "every condition comes back exactly (field, operator, value)");
const rl: any = back.ruleLogic;
ok(rl.threshold === 5 && rl.timeWindow === 10 && rl.groupBy === "user" && rl.uniqueField === "sourceIp" && rl.customExpression === "count() > 5",
  `threshold/window/grouping/custom expression restored (${rl.threshold}/${rl.timeWindow}/${rl.groupBy}/${rl.uniqueField})`);
ok(back.ruleType === "threshold" && back.outputCategory === "Execution" && back.timeWindowMinutes === 10 && back.alertTitle === "Custom alert title" && back.outputSeverity === "high",
  `type/category/window/alert title/severity restored (${back.ruleType}, ${back.outputCategory}, ${back.timeWindowMinutes})`);
ok((back.mitreTechniqueIds ?? []).includes("T1059.001") && (back.mitreTactics ?? []).includes("TA0002"), "ATT&CK mapping restored from tags");

console.log("\n── 3. a hand-edited detection block wins over the native conditions ──");
const edited = JSON.parse(JSON.stringify(d));
edited.detection.selection["User"] = "root";
const editedBack = convertSigmaToCorrelationRule(edited, TENANT);
const editedKeys = byKey(editedBack.conditions as any);
ok(editedKeys.some((k) => k === "user|regex|(?i)^root$"), `the edited value is what imports, as Sigma's exact case-insensitive equality (has user root: ${editedKeys.some((k) => /root/.test(k))})`);
ok(!editedKeys.some((k) => /\|admin$/.test(k)), "…and the stale native value does not");
ok((editedBack.ruleLogic as any).threshold === 5 && (editedBack.ruleLogic as any).groupBy === "user", "engine-only settings still restored from x-exsiem after an edit");

console.log("\n── 4. a plain rule (no threshold) exports one document; a rule with no positives says so ──");
const simple = correlationRuleToSigma({ id: "r2", name: "Simple", conditions: [{ field: "message", operator: "contains", value: "x" }], ruleLogic: { threshold: 1 }, timeWindowMinutes: 5, outputSeverity: "low", outputCategory: "Network" } as any);
ok((yaml.loadAll(simple.yaml) as any[]).length === 1 && simple.correlation === null, "threshold 1 → no correlation document");
ok((yaml.load(simple.yaml) as any).logsource?.category === "network", "Network → logsource.category network");
const onlyNeg = correlationRuleToSigma({ id: "r3", name: "Only negative", conditions: [{ field: "user", operator: "not_equals", value: "svc" }], ruleLogic: {}, outputSeverity: "low" } as any);
ok(onlyNeg.notes.some((n) => /only negative/.test(n)) && /placeholder/.test(onlyNeg.notes.join(" ")), "a negations-only rule is flagged, not silently made to match nothing");

console.log("\n── 5. importer: a single-field filter imports as an exact negation; catalogued fields are kept ──");
const sigmaText = `
title: Filtered
logsource:
  product: windows
detection:
  selection:
    CommandLine|contains: 'whoami'
  filter_user:
    User: 'SYSTEM'
  filter_cmd:
    CommandLine|contains: 'healthcheck'
  filter_list:
    User:
      - 'svc_a'
      - 'svc_b'
  filter_multi:
    User: 'x'
    Image: 'y'
  condition: selection and not filter_user and not filter_cmd and not filter_list and not filter_multi
level: low
`;
ok(JSON.stringify(negatedSelectionNames("selection and not filter_user and not filter_cmd")) === JSON.stringify(["filter_user", "filter_cmd"]), "negatedSelectionNames reads the names after each `not`");
// filter_multi excludes TWO conditions together, which one flat-AND rule cannot
// say: the document imports as two rules whose exclusions cannot both hold —
// (user is not x) and (user is x, image is not y). Everything else is in both.
const filteredAll = convertSigmaWithWarnings(parseSigmaYaml(sigmaText), TENANT).rules;
ok(filteredAll.length === 2, `a filter of two conditions imports as two rules, not as one wider rule  [${filteredAll.length}]`);
ok(/\(variant 1 of 2\)$/.test(filteredAll[0].name) && /\(variant 2 of 2\)$/.test(filteredAll[1].name) && filteredAll.every((r) => r.alertTitle === "Filtered"),
  "…named as variants of the one detection, with its title on the alert");
const filtered = filteredAll[0];
const fk = byKey(filtered.conditions as any);
const fk2 = byKey(filteredAll[1].conditions as any);
ok(fk.includes("user|not_equals|x") && !fk.some((k) => k.startsWith("process_path|")), `variant 1: user is not x  [${fk.filter((k) => /\|x$/.test(k)).join(" ; ")}]`);
ok(fk2.some((k) => /^user\|(equals|regex)\|/.test(k) && /x/.test(k)) && fk2.some((k) => /^process_path\|not_/.test(k)), `variant 2: user is x and the image is not y  [${fk2.filter((k) => /x|y/.test(k)).join(" ; ")}]`);
ok(fk2.includes("cmdline|contains|whoami") && fk2.includes("user|not_equals|SYSTEM"), "…and it carries the selection and the other exclusions too");
ok(fk.includes("cmdline|contains|whoami"), "the positive selection is there, on the command-line field");
ok(fk.includes("user|not_equals|SYSTEM"), `User: SYSTEM under not → user not_equals SYSTEM (exact, not not_contains) — got ${fk.filter((k) => k.startsWith("user|")).join(" ; ")}`);
ok(fk.includes("cmdline|not_contains|healthcheck"), "CommandLine|contains under not → cmdline not_contains");
ok(fk.includes('user|not_in|["svc_a","svc_b"]'), `a negated value list → not_in (got ${fk.filter((k) => k.includes("not_in")).join(" ; ")})`);
const cat = convertSigmaToCorrelationRule(parseSigmaYaml(`
title: Catalogued
logsource: {product: exsiem}
detection:
  selection:
    action: deny
    NotACatalogueField: zzz
  condition: selection
`), TENANT);
const ck = byKey(cat.conditions as any);
ok(ck.includes("action|regex|(?i)^deny$"), `a catalogued field name is kept as itself, with Sigma's exact equality (got ${ck.join(" ; ")})`);
ok(ck.includes("message|contains|zzz"), "an unknown field still folds into message");

console.log("\n── 6. bulk export and helpers ──");
const bulk = correlationRulesToSigma([fullRule as any, { id: "r2", name: "Second", conditions: [{ field: "message", operator: "contains", value: "y" }], ruleLogic: {}, outputSeverity: "low" } as any]);
ok(bulk.count === 2 && (yaml.loadAll(bulk.yaml) as any[]).filter((doc) => doc && !isCorrelationDocument(doc)).length === 2, `bulk export carries both rules (${bulk.count})`);
ok(parseListValue('["a","b"]').join(",") === "a,b" && parseListValue("a, b ,c").join(",") === "a,b,c" && parseListValue(["x"]).join(",") === "x", "list values parse from JSON, comma text and arrays");

console.log("\n── 7. routes and page are wired ──");
const routes = readFileSync(join(root, "server", "routes", "productionSiem.ts"), "utf8");
ok(/router\.get\("\/correlation-rules\/:id\/sigma", isAuthenticated, enforceTenantIsolation/.test(routes), "GET /correlation-rules/:id/sigma is registered with auth + tenant isolation");
ok(/router\.post\("\/correlation-rules\/sigma-export", isAuthenticated, enforceTenantIsolation/.test(routes), "POST /correlation-rules/sigma-export is registered with auth + tenant isolation");
ok(routes.indexOf('router.post("/correlation-rules/sigma-export"') < routes.indexOf('router.get("/correlation-rules/:id"'), "sigma-export is registered before the /:id routes");
const page = readFileSync(join(root, "client", "src", "pages", "correlation-rules.tsx"), "utf8");
ok(page.includes("btn-sigma-") && page.includes("/sigma?download=1") && page.includes("btn-export-sigma-all") && page.includes("sigma-export"), "the page has per-rule and bulk export buttons on the routes");
const importer = readFileSync(join(root, "server", "sigmaImporter.ts"), "utf8");
ok(/isCorrelationDocument\(sigma\)/.test(importer) && /result\.skipped\+\+/.test(importer), "the importer skips correlation documents instead of erroring");

console.log(`\n═══════════════════════════════════════════════════\n  Sigma export round-trip gate: ${pass} passed, ${fail} failed\n═══════════════════════════════════════════════════`);
if (fail > 0) { console.log("❌ Export and import disagree, or a negation is imported wrong."); process.exit(1); }
console.log("✅ A rule leaves as portable Sigma and comes back exactly; filters import as exact negations.");
