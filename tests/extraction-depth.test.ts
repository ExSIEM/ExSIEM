/**
 * Round 278 — extraction-depth metric + residual field harvest.
 *
 * "Our parsers extract the majority of the data" is now measurable and
 * self-correcting: (1) structured k=v pairs a vendor parser matched but did
 * not lift into first-class fields are harvested into ECS labels (nothing
 * structured is ever lost), and (2) parser health tracks extraction DEPTH per
 * source — structured tokens present vs fields extracted — exposing shallow
 * parses the way fallback rate exposes no-parse.
 *
 * Run: npx tsx tests/extraction-depth.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://postgres@127.0.0.1:5433/exsiem_test_unused";
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { parseLogLine } from "../server/logParsers";
import { normalizeParsedLine } from "../server/logNormalizer";

let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅ " + m); } else { failed++; console.log("  ❌ " + m); } };

const FORTINET = 'date=2026-07-21 time=14:01:02 devname="FGT-EDGE" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.1.1.50 dstip=8.8.8.8 dstport=443 action="deny" policyid=42 sessionid=88421 srcintf="port1" dstintf="wan1" service="HTTPS"';

async function main() {
  console.log("\n── 1. Residual harvest: unextracted k=v pairs land in ECS labels ──");
  {
    const p: any = parseLogLine(FORTINET);
    const np: any = normalizeParsedLine(p, undefined, FORTINET);
    ok(!!np?.labels, "labels section present for a kv line with residual pairs");
    ok(np.labels.policyid === "42" && np.labels.sessionid === "88421", "policyid/sessionid harvested (parser skipped them)");
    ok(np.labels.srcintf === "port1" && np.labels.service === "HTTPS", "quoted values unwrapped (srcintf, service)");
    ok(np.labels.srcip === undefined && np.labels.action === undefined, "first-class fields NOT duplicated into labels");
    ok(Object.keys(np.labels).length <= 24, "harvest bounded at 24 pairs");
  }

  console.log("\n── 2. No harvest without raw text / for unstructured lines ──");
  {
    const p: any = parseLogLine(FORTINET);
    const np: any = normalizeParsedLine(p);
    // The RESIDUAL harvest is what needs raw text: it re-reads the original line
    // for `key=value` pairs the parser skipped. This used to assert `labels ===
    // undefined`, which stopped being the right question once normalizeParsedLine
    // grew a SECOND, independent label tier — parsed.fields under their own names,
    // so a custom field can resolve in a rule condition instead of vanishing. That
    // tier has no raw line to need. Assert the harvest specifically: none of the
    // pairs only the raw line carries may appear.
    const rawOnly = ["sessionid", "srcintf", "dstintf", "service", "logid", "subtype"];
    const present = rawOnly.filter((k) => np?.labels?.[k] !== undefined);
    ok(present.length === 0,
      `no rawText passed → the residual harvest does not run  [${present.join(", ") || "no raw-only pairs harvested"}]`);
    const plain: any = parseLogLine("simple unstructured warning message text here");
    const np2: any = normalizeParsedLine(plain, undefined, "simple unstructured warning message text here");
    ok(!np2?.labels, "unstructured line → no labels section");
  }

  console.log("\n── 3. Depth aggregation in parser health ──");
  {
    const { recordParse, getParserHealthStats, _resetParserHealthForTest } = await import("../server/parserHealth");
    _resetParserHealthForTest();
    // Shallow source: 20 tokens/line, only 4 extracted.
    for (let i = 0; i < 30; i++) recordParse("t1", "shallow-fw", "vendor-x", { tokens: 20, extracted: 4 });
    // Deep source: 10 tokens, 9 extracted.
    for (let i = 0; i < 30; i++) recordParse("t1", "deep-fw", "fortinet-fortigate", { tokens: 10, extracted: 9 });
    // Unstructured source: no depth recorded.
    for (let i = 0; i < 30; i++) recordParse("t1", "plain-app", "webaccess");
    const stats = getParserHealthStats();
    const shallow = stats.top.find(s => s.source === "shallow-fw")!;
    const deep = stats.top.find(s => s.source === "deep-fw")!;
    const plain = stats.top.find(s => s.source === "plain-app")!;
    ok(shallow.extractionDepthPct === 20, `shallow source shows 20% depth (got ${shallow.extractionDepthPct})`);
    ok(deep.extractionDepthPct === 90, `deep source shows 90% depth (got ${deep.extractionDepthPct})`);
    ok(plain.extractionDepthPct === undefined, "unstructured source has no depth (not zero — honest absence)");
  }

  console.log("\n── 4. Gate path end-to-end: labels ride GateResult.normalizedPayload ──");
  {
    const { gateLog } = await import("../server/logGate");
    const gate = await gateLog(FORTINET, "fw-depth-e2e", "warn", "firewall", undefined);
    ok(gate.action === "store", "line stores");
    const np: any = gate.normalizedPayload;
    ok(np?.labels?.policyid === "42", "residual labels present in the gate's stored tree");
  }

  console.log("\n═══════════════════════════════════════════");
  console.log(`  extraction-depth: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════");
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
