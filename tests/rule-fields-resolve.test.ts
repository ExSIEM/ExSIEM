/**
 * Every shipped correlation rule names only fields the engine can resolve —
 * workstream 5 of the v85 field-coverage assessment.
 *
 * A rule whose condition/groupBy/uniqueField names a field nothing resolves
 * is silent coverage: it seeds, it shows as active, and it can never fire
 * (positive conditions fail closed on an unresolvable field). Nothing
 * enforced this; the assessment asked for exactly this gate: "every enabled
 * out-of-box rule has its named logical fields resolved".
 *
 * The oracle mirrors how each engine actually resolves:
 *  - CONDITION fields go through the condition matcher's standard-field path —
 *    validateExQL (same normalizeField/allowed-set) plus the built-in catalog.
 *  - groupBy/uniqueField go through the realtime engine's OWN resolver:
 *    resolveGroupKey against a probe event whose normalizedPayload carries
 *    every catalog path — this exercises the alias map and PAYLOAD_FIELD_PATHS
 *    tiers exactly as ingest does. A field that still fails must appear in the
 *    parser sources (the labels-harvest tier keys off vendor spellings the
 *    parsers emit — see resolveFromLabels in realtimePipeline.ts); a field no
 *    parser ever emits and no path serves is unresolvable.
 * The checker is self-tested against a deliberately bogus field, so this gate
 * cannot green-wash by accepting everything.
 *
 * Usage: npx tsx tests/rule-fields-resolve.test.ts
 */
import { randomBytes } from "crypto";
import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

interface RuleFieldRef { rule: string; kind: string; field: string }

function collectFieldRefs(rules: any[]): RuleFieldRef[] {
  const refs: RuleFieldRef[] = [];
  for (const r of rules) {
    const name = r.name ?? "(unnamed)";
    for (const c of (r.conditions ?? r.ruleLogic?.conditions ?? [])) {
      if (c?.field) refs.push({ rule: name, kind: "condition", field: c.field });
    }
    for (const kind of ["groupBy", "uniqueField"]) {
      const v = r[kind] ?? r.ruleLogic?.[kind];
      if (typeof v === "string" && v) refs.push({ rule: name, kind, field: v });
    }
  }
  return refs;
}

/** Build a probe event whose normalizedPayload carries every catalog path. */
function buildProbeEntry(catalogFields: Array<{ fieldName: string }>): any {
  const np: any = {};
  for (const f of catalogFields) {
    if (f.fieldName.startsWith("@")) continue;
    const segs = f.fieldName.split(".");
    let node = np;
    for (let i = 0; i < segs.length - 1; i++) {
      if (typeof node[segs[i]] !== "object" || node[segs[i]] === null) node[segs[i]] = {};
      node = node[segs[i]];
    }
    if (typeof node[segs[segs.length - 1]] !== "object") node[segs[segs.length - 1]] = "probe";
  }
  return {
    source: "probe", sourceIp: "probe", destinationIp: "probe", user: "probe",
    category: "probe", level: "probe",
    normalizedPayload: np,
    rawPayload: {}, // deliberately empty: the raw tier resolves anything, which would green-wash
  };
}

async function main(): Promise<void> {
  const [oob, cloud, ai, pe, exql, catalog, rtp] = await Promise.all([
    import("../server/outOfBoxRules"),
    import("../server/cloudDetectionRules"),
    import("../server/aiSecurityRules"),
    import("../server/customParserEngine"),
    import("../server/exqlEngine"),
    import("../server/dataFieldCatalog"),
    import("../server/realtimePipeline"),
  ]) as any[];

  const rules = [
    ...oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, pe.isSafeRegexShape),
    ...cloud.ALL_CLOUD_RULES,
    ...ai.ALL_AI_SECURITY_RULES,
  ];
  const catalogNames = new Set(catalog.BUILT_IN_DATA_FIELDS.map((f: any) => f.fieldName));
  const probe = buildProbeEntry(catalog.BUILT_IN_DATA_FIELDS);

  // Labels-tier ground truth: the harvest captures vendor `k=v` spellings from
  // raw lines, so a group field it serves appears either in the parser sources
  // (a parser emits the key) or in realtimePipeline.ts itself, where the
  // resolver documents its deliberate labels-tier fields (patient_id, file_id,
  // repository, … — see the PAYLOAD_FIELD_PATHS and resolveFromLabels notes).
  let parserSrc = read("server/logParsers.ts");
  for (const f of readdirSync(join(ROOT, "server", "parsers"))) {
    if (f.endsWith(".ts")) parserSrc += read(join("server", "parsers", f));
  }
  parserSrc += read("server/realtimePipeline.ts");

  const conditionResolves = (field: string): boolean => {
    if (catalogNames.has(field)) return true;
    const v = exql.validateExQL(`logs | where ${field} = "x"`);
    return v.unknownFields.length === 0;
  };
  const groupResolves = (field: string): boolean => {
    // The engine's own resolver: alias map, column tier, PAYLOAD_FIELD_PATHS
    // against a payload carrying every catalog path.
    if (rtp.resolveGroupKey(probe, field) !== "") return true;
    // Labels tier: a vendor spelling some parser actually emits.
    const escaped = field.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp("(?<![A-Za-z0-9])" + escaped + "(?![A-Za-z0-9])", "i").test(parserSrc);
  };

  console.log("\n=== the checker itself can fail (no green-washing) ===");
  {
    ok(!conditionResolves("definitely_not_a_field_xyz"), "a bogus condition field is reported unresolvable");
    ok(conditionResolves("sourceIp") && conditionResolves("message"), "known-good condition fields resolve");
    ok(!groupResolves("qqzz_never_emitted_anywhere"), "a bogus group field is reported unresolvable");
    ok(groupResolves("src_mac") && groupResolves("file_path"), "PAYLOAD_FIELD_PATHS-served group fields resolve via the engine's own resolver");
  }

  console.log("\n=== every shipped correlation-engine rule field resolves ===");
  {
    const refs = collectFieldRefs(rules);
    ok(rules.length > 1000, `the libraries loaded  [${rules.length} rules]`);
    ok(refs.length > 1000, `field references were collected  [${refs.length} refs, ${new Set(refs.map(r => r.field)).size} distinct fields]`);
    const bad = refs.filter((r) =>
      r.kind === "condition" ? !conditionResolves(r.field) : !groupResolves(r.field));
    const badSummary = [...new Set(bad.map((b) => `${b.field} (${b.kind} in "${b.rule}")`))].slice(0, 10);
    ok(bad.length === 0,
      `every condition/groupBy/uniqueField resolves${bad.length ? `:\n      ${badSummary.join("\n      ")}` : ""}`);
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} rule-fields-resolve: ${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
