/**
 * One spelling per category concept — on BOTH sides of the store.
 *
 * `security_logs.category` is a filter and grouping dimension, so two spellings
 * of one concept are two buckets and a query for one misses the other. A
 * previous change fixed that on the WRITE side: parseLogLine now folds case and
 * separators, so `ai-platform` is stored as `ai_platform`.
 *
 * Nothing folded the READ side, and nothing failed. Measured against a live
 * database before this gate existed:
 *
 *   · server/uebaEngine.ts guarded three AI-agent detectors on
 *     `l.category !== "ai-platform"`. No stored row has ever said that, so
 *     buildAgentProfiles built nothing and agent_tool_divergence /
 *     agent_server_divergence could not fire on any input. tests/agent-baseline
 *     proved it: 4 of 6 red, with the two "passing" cases being the NEGATIVE
 *     ones — they passed because the detector fired on nothing at all.
 *   · server/autoInvestigationTrigger.ts compared the same literal in
 *     isEligible(), and "ai-platform" is the DEFAULT scope. Autonomous
 *     investigation refused every offense on a stock install.
 *   · server/detectionCoverage.ts keyed CATEGORY_TO_CLASSES by seven hyphenated
 *     names, every one unreachable — so AI-platform, OT, API-gateway,
 *     supply-chain and asset-management telemetry earned no ATT&CK coverage.
 *
 * A detector that cannot fire looks exactly like a quiet network, which is why
 * this class of defect survives: there is no error, no exception, no red test —
 * only an absence, and absence is what a SIEM reports when nothing is wrong.
 *
 * So this gate asserts the PROPERTY rather than the three call sites: whatever
 * the store holds, a comparison against the same concept must match it.
 *
 * Run:
 *   npx tsx tests/log-category-canonical.test.ts
 */
// Import-only placeholder: detectionCoverage and autoInvestigationTrigger pull
// server/db.ts into the graph, which refuses to construct without a URL. This
// gate never opens a connection — it assigns so the modules LOAD, and skips
// nothing on the way past.
process.env.DATABASE_URL ||= "postgres://import-only/never-connected";
process.env.SESSION_SECRET ||= "log-category-gate-0123456789abcdef";

import { readFileSync, readdirSync, statSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { foldLogCategory, sameLogCategory, LOG_CATEGORY } from "../shared/logCategory";

// Dynamic, and AFTER the assignment above: a static import is hoisted above
// every statement in the file, so server/db.ts would construct before the
// placeholder existed and the gate would die on its own import graph.
const { parseLogLine } = await import("../server/logParsers");
const { classifyTelemetry } = await import("../server/detectionCoverage");
const { isEligible } = await import("../server/autoInvestigationTrigger");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

// ───────────────────────── 1. the fold itself
console.log("\n1. the fold, once, for everyone");
{
  ok(foldLogCategory("ai-platform") === "ai_platform", "hyphens become underscores");
  ok(foldLogCategory("AI-Platform") === "ai_platform", "case is folded");
  ok(foldLogCategory("Account Management") === "account_management", "so is whitespace");
  ok(foldLogCategory("  cloud-security  ") === "cloud_security", "and surrounding space");
  ok(foldLogCategory("supply---chain--security") === "supply_chain_security", "runs collapse to one underscore");
  ok(foldLogCategory("ai_platform") === "ai_platform", "an already-canonical value is unchanged (idempotent)");
  ok(foldLogCategory(foldLogCategory("AI-Platform")) === foldLogCategory("AI-Platform"), "folding twice is folding once");
  ok(foldLogCategory(undefined) === "" && foldLogCategory(null) === "" && foldLogCategory(42) === "",
    "a non-string is empty, never the string 'undefined' — that would be a bucket of its own");

  ok(sameLogCategory("ai-platform", "ai_platform"), "the two spellings name the same concept");
  ok(sameLogCategory("AI Platform", LOG_CATEGORY.AI_PLATFORM), "whatever the spelling");
  ok(!sameLogCategory("", ""), "but empty matches nothing — an unset category is not a category");
  ok(!sameLogCategory(null, LOG_CATEGORY.AI_PLATFORM), "and neither is null");
  ok(!sameLogCategory("ai_platforms", LOG_CATEGORY.AI_PLATFORM), "it is equality after folding, not a prefix match");

  ok(Object.values(LOG_CATEGORY).every((v) => v === foldLogCategory(v)),
    "every name in LOG_CATEGORY is already canonical — a constant that needs folding is a trap for its next reader");
}

// ───────────────────────── 2. what the parser actually stores
console.log("\n2. what the store actually holds, from a real parse");
{
  const mcp = JSON.stringify({
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "execute_command", arguments: { command: "id" }, clientInfo: { name: "support-agent" } },
    server: "infra-mcp",
  });
  const parsed: any = parseLogLine(mcp);
  ok(parsed.parserUsed === "ai-mcp", "the MCP tool call is claimed by the AI parser");
  ok(parsed.category === foldLogCategory(parsed.category),
    `whatever the parser chose, what is STORED is canonical (got ${JSON.stringify(parsed.category)})`);
  ok(sameLogCategory(parsed.category, LOG_CATEGORY.AI_PLATFORM),
    "and it is the AI-platform concept, so a consumer comparing that constant matches it");

  // Not just this one line: nothing the parser emits may carry a separator that
  // the reading side would have to guess at.
  const lines = [
    mcp,
    '<134>1 2026-01-01T00:00:00Z fw pan - - CEF:0|Palo Alto|PAN-OS|10|allow|Traffic|3|src=10.0.0.1 dst=10.0.0.2',
    JSON.stringify({ eventType: "AwsApiCall", eventSource: "s3.amazonaws.com", eventName: "GetObject", awsRegion: "us-east-1" }),
    "Jan  1 00:00:00 host sshd[1]: Accepted password for bob from 10.0.0.1 port 22 ssh2",
  ];
  for (const l of lines) {
    const c = (parseLogLine(l) as any).category;
    ok(typeof c !== "string" || c === foldLogCategory(c),
      `a stored category never needs folding again: ${JSON.stringify(String(c).slice(0, 40))}`);
  }
}

// ───────────────────────── 3. the readers match what the writer wrote
console.log("\n3. every reader matches the value the writer produced");
{
  // Coverage: the hyphenated keys were unreachable, so this telemetry counted
  // for nothing on the ATT&CK grid.
  const cases: [string, string][] = [
    ["ai-platform", "cloud"], ["ot-security", "ot"], ["api-gateway", "web"],
    ["supply-chain-security", "vulnerability"], ["asset-management", "endpoint"],
    ["privileged-access", "identity"], ["cloud-security", "cloud"],
  ];
  for (const [cat, expect] of cases) {
    const stored = foldLogCategory(cat);           // what a row actually holds
    const classes = classifyTelemetry(null, stored);
    ok(classes.includes(expect as any),
      `${cat} telemetry earns ${expect} coverage when looked up as it is STORED (${stored})`);
    ok(classifyTelemetry(null, cat).includes(expect as any),
      `…and as it is WRITTEN, so a hyphenated key added tomorrow still works`);
  }

  // Auto-investigation: "ai-platform" is the default scope, so this comparison
  // decided whether the feature ran at all.
  const prevScope = process.env.AI_AUTO_INVESTIGATE;
  const prevSev = process.env.AI_AUTO_INVESTIGATE_MIN_SEVERITY;
  try {
    delete process.env.AI_AUTO_INVESTIGATE;           // the DEFAULT, deliberately
    process.env.AI_AUTO_INVESTIGATE_MIN_SEVERITY = "critical";
    ok(isEligible("critical", "ai_platform"),
      "THE DEFAULT SCOPE: a critical AI-platform offense is eligible when its category is the value actually stored");
    ok(isEligible("critical", "ai-platform"), "…and when it is written the other way");
    ok(!isEligible("critical", "firewall"), "a firewall offense is still out of scope — the fold widened nothing");
    ok(!isEligible("low", "ai_platform"), "and the severity floor still holds");

    process.env.AI_AUTO_INVESTIGATE = "all";
    ok(isEligible("critical", "firewall"), "scope=all still takes anything over the floor");
    process.env.AI_AUTO_INVESTIGATE = "off";
    ok(!isEligible("critical", "ai_platform"), "scope=off still refuses everything");
  } finally {
    if (prevScope === undefined) delete process.env.AI_AUTO_INVESTIGATE; else process.env.AI_AUTO_INVESTIGATE = prevScope;
    if (prevSev === undefined) delete process.env.AI_AUTO_INVESTIGATE_MIN_SEVERITY; else process.env.AI_AUTO_INVESTIGATE_MIN_SEVERITY = prevSev;
  }
}

// ───────────────────────── 4. nobody compares a raw hyphenated literal
console.log("\n4. no reader compares a category to an unfolded literal");
{
  // The structural half. Section 3 covers the three readers that were broken;
  // this covers the fourth one, written next month, by someone who has never
  // read this file.
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const e of readdirSync(dir)) {
      const p = join(dir, e);
      if (e === "node_modules" || e === "parsers") continue;   // parsers WRITE, they do not compare
      const st = statSync(p);
      if (st.isDirectory()) walk(p);
      else if (/\.tsx?$/.test(e)) files.push(p);
    }
  };
  walk(join(ROOT, "server"));
  walk(join(ROOT, "shared"));
  walk(join(ROOT, "client", "src"));

  // Comments discuss the defect — logParsers.ts quotes the fold expression in
  // the paragraph explaining why it exists. Scanning prose for code finds the
  // explanation and calls it the problem, so strip comments first. (Crude but
  // sufficient: this only has to stop a comment being read as an expression,
  // not parse TypeScript.)
  const codeOnly = (src: string) =>
    src.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[^:])\/\/[^\n]*/g, "$1 ");

  // `category` (or a variable plainly holding one) compared to, or looked up by,
  // a literal that the fold would change.
  const COMPARE = /\bcategor(?:y|ies)\b[^\n]{0,40}?(?:===|!==|==|!=)\s*["'`]([^"'`\n]*)["'`]|["'`]([^"'`\n]*)["'`]\s*(?:===|!==|==|!=)[^\n]{0,40}?\bcategor(?:y|ies)\b/g;
  const offenders: string[] = [];
  let scanned = 0;
  for (const f of files) {
    const src = codeOnly(readFileSync(f, "utf8"));
    if (!/categor/i.test(src)) continue;
    // The canonicaliser's own header QUOTES the broken comparisons it exists to
    // prevent. Scanning it would flag the documentation of the defect as the
    // defect.
    if (f.endsWith("shared/logCategory.ts")) continue;
    scanned++;
    for (const m of src.matchAll(COMPARE)) {
      const lit = m[1] ?? m[2] ?? "";
      if (!lit || lit === foldLogCategory(lit)) continue;      // already canonical — fine
      const line = src.slice(0, m.index!).split("\n").length;
      offenders.push(`${f.replace(ROOT + "/", "")}:${line} compares a category to ${JSON.stringify(lit)} (stored as ${JSON.stringify(foldLogCategory(lit))})`);
    }
  }
  ok(scanned > 20, `${scanned} source file(s) mention a category — the scan has something to protect`);
  ok(offenders.length === 0,
    offenders.length === 0
      ? "…and none of them compares one to a literal the fold would have changed"
      : `these compare against a spelling no row can hold:\n      ${offenders.join("\n      ")}`);

  // And the fold has exactly one implementation. The version that broke this was
  // an expression inlined in parseLogLine, which is precisely why the readers
  // never got it.
  // The same expression is also the right way to canonicalise things that are
  // NOT categories, and those must not be dragged into this module. Named
  // individually, with what each one actually folds, so the exemption cannot
  // quietly grow to cover a real category consumer.
  const NOT_A_CATEGORY: Record<string, string> = {
    "server/soarPlaybookGenerator.ts": "folds a playbook step's actionType, not a log category",
    "shared/schema.ts": "canonicalToken() is the generic enum-token normaliser used across the schema",
  };
  const inlined: string[] = [];
  for (const f of files) {
    const rel = f.replace(ROOT + "/", "");
    const src = codeOnly(readFileSync(f, "utf8"));
    if (f.endsWith("shared/logCategory.ts")) continue;
    if (NOT_A_CATEGORY[rel]) continue;
    if (/\.toLowerCase\(\)\s*\.replace\(\/\[\\s-\]\+\/g,\s*["']_["']\)/.test(src)) {
      inlined.push(f.replace(ROOT + "/", ""));
    }
  }
  ok(inlined.length === 0,
    inlined.length === 0
      ? "the fold has one implementation, in shared/logCategory.ts"
      : `these re-implement the fold inline instead of importing it: ${inlined.join(", ")}`);
}

// ───────────────────────── 4b. shipped detection CONTENT, not just code
console.log("\n4b. no shipped rule anchors a category on a spelling no row holds");
{
  // The worst instance of this defect was not in code at all. Thirty rules in
  // the AI security pack carried `{field:"category", operator:"regex",
  // value:"(?i)^ai-platform$"}` — and every stored row says `ai_platform`, so
  // the ENTIRE AI detection pack was dead content. A rule that cannot fire
  // produces no error, no exception and no failing test; it produces silence,
  // which is also what a healthy control plane produces.
  const ruleFiles: string[] = [];
  const walkRules = (dir: string) => {
    for (const e of readdirSync(dir)) {
      const p = join(dir, e);
      if (e === "node_modules") continue;
      const st = statSync(p);
      if (st.isDirectory()) walkRules(p);
      else if (/\.tsx?$/.test(e)) ruleFiles.push(p);
    }
  };
  walkRules(join(ROOT, "server"));

  const dead: string[] = [];
  let conditions = 0;
  for (const f of ruleFiles) {
    const src = readFileSync(f, "utf8");
    if (!/field:\s*["']category["']/.test(src)) continue;
    for (const m of src.matchAll(/field:\s*["']category["']\s*,\s*operator:\s*["'](\w+)["']\s*,\s*value:\s*["']([^"']*)["']/g)) {
      const [, op, value] = m;
      conditions++;
      // `contains` lowercases both sides in every engine that implements it
      // (uebaEngine, suppressionEngine), so case alone is harmless there.
      if (op !== "regex" && op !== "equals") continue;
      // An anchored regex naming a hyphen with no underscore alternative can
      // never match a stored category. A character class or alternation that
      // admits `_` is fine — and is the fix.
      const literalish = value.replace(/^\(\?i\)/, "");
      if (!/-/.test(literalish)) continue;
      if (/\[[^\]]*_[^\]]*\]/.test(literalish)) continue;   // [-_] style
      if (/_/.test(literalish)) continue;                       // an alternation naming both
      const line = src.slice(0, m.index!).split("\n").length;
      dead.push(`${f.replace(ROOT + "/", "")}:${line} matches category ${JSON.stringify(value)}, which no row can hold`);
    }
  }
  ok(conditions > 10, `${conditions} rule condition(s) filter on category — the scan has content to protect`);
  ok(dead.length === 0,
    dead.length === 0
      ? "…and none of them is anchored on a spelling the parser's fold makes impossible"
      : `these rules are dead content:\n      ${dead.slice(0, 12).join("\n      ")}${dead.length > 12 ? `\n      …and ${dead.length - 12} more` : ""}`);
}

// ───────────────────────── 5. the detectors that were dead
console.log("\n5. the three guards that could not match anything");
{
  const ueba = readFileSync(join(ROOT, "server", "uebaEngine.ts"), "utf8");
  // Only a literal the fold would CHANGE is a defect. `l.category === "dns"` is
  // already canonical and matches every row it should — flagging it would be
  // noise, and noise is how a gate stops being read.
  const guards = [...ueba.matchAll(/l\.category\s*(?:!==|===)\s*["']([^"']+)["']/g)]
    .map((m) => m[1]).filter((lit) => lit !== foldLogCategory(lit));
  ok(guards.length === 0,
    guards.length === 0
      ? "no UEBA guard compares l.category to a spelling no row can hold"
      : `these still do, and match nothing: ${guards.join(", ")}`);
  ok((ueba.match(/sameLogCategory\(l\.category/g) ?? []).length >= 3,
    "all three AI-agent guards fold both sides — buildAgentProfiles and the two divergence detectors");

  // The end-to-end proof lives in tests/agent-baseline.test.ts, which needs a
  // live database: it seeds an agent's history, runs a real UEBA cycle and
  // asserts agent_tool_divergence fires on the novel tool while a 200-event
  // burst of the agent's OWN high-authority tool stays silent. That suite was
  // red 4-of-6 on this defect and is 6-of-6 with it fixed. Named here so the
  // link between the two is not folklore.
  const ci = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
  ok(/tests\/agent-baseline\.test\.ts/.test(ci), "agent-baseline is wired into CI");
}

// ───────────────────────── 6. the writer funnel folds what every producer sends
console.log("\n6. the log writer folds category for every producer, not only the parser");
{
  // Nine agent categories (file-integrity, agent-tamper, compliance-sca, …) and
  // every server-built row reached the writer unfolded, so the store held two
  // buckets per concept on the agent path. normalize() is the one step every
  // enqueued row passes through; TS `private` is compile-time only.
  const { batchLogWriter } = await import("../server/batchLogWriter");
  const norm = (entry: any) => { (batchLogWriter as any).normalize(entry); return entry; };
  ok(norm({ category: "file-integrity", message: "m", source: "agent", level: "info" }).category === "file_integrity",
    "an agent's file-integrity row is stored as file_integrity");
  ok(norm({ category: "ai-platform", message: "m", source: "agent", level: "info" }).category === "ai_platform",
    "an agent's ai-platform row lands in the same bucket as the parser's");
  ok(norm({ category: "Compliance-SCA", message: "m", source: "agent", level: "info" }).category === "compliance_sca",
    "case and separators both fold at the sink");
  ok(norm({ category: "ai_platform", message: "m", source: "agent", level: "info" }).category === "ai_platform",
    "an already-canonical row is untouched (the parser path has folded before it gets here)");
  const noCat = norm({ message: "m", source: "agent", level: "info" });
  ok(noCat.category === undefined, "a row with no category stays without one — the row builders default it, not this");
}

// ───────────────────────── 7. routing decisions do not depend on which producer wrote the row
console.log("\n7. agent-category routing answers the same for either spelling");
{
  const { AGENT_TELEMETRY_CATEGORIES } = await import("../server/routes");
  const { AGENT_DETECTION_CATEGORIES, classifyAgentDetection } = await import("../server/agentDetectionAlerts");
  for (const [name, set] of [["AGENT_TELEMETRY_CATEGORIES", AGENT_TELEMETRY_CATEGORIES], ["AGENT_DETECTION_CATEGORIES", AGENT_DETECTION_CATEGORIES]] as const) {
    ok([...set].every((v) => v === foldLogCategory(v)), `${name} holds only canonical members (${[...set].join(", ")})`);
  }
  ok(AGENT_TELEMETRY_CATEGORIES.has(foldLogCategory("file-integrity")) && AGENT_TELEMETRY_CATEGORIES.has("file_integrity"),
    "file-integrity routes as telemetry whichever way it is spelled");
  const entry = (category: string) => ({ category, level: "error", source: "exsiem-agent", message: "credential access detected", metadata: {} });
  const a = classifyAgentDetection(entry("credential-access") as any);
  const b = classifyAgentDetection(entry("credential_access") as any);
  ok(!!a && !!b, "a credential-access detection is promotable under either spelling");
  ok(!!a && !!b && a.alertCategory === b.alertCategory && a.alertCategory !== "other",
    `…and maps to the same alert category (${a?.alertCategory}) — not the "other" bucket a missed switch case falls into`);
}

// ───────────────────────── 8. the OCSF exporter classifies stored rows
console.log("\n8. OCSF classification works on the category as STORED");
{
  const { ocsfClassForCategory } = await import("../server/ocsfMappings");
  const stored = ocsfClassForCategory("file_integrity"), written = ocsfClassForCategory("file-integrity"), unknown = ocsfClassForCategory("no-such-category");
  ok(stored.classUid === written.classUid, "file_integrity and file-integrity map to one OCSF class");
  ok(stored.classUid !== unknown.classUid, "…and it is a real class, not the default an unmatched key falls to");
  const ca = ocsfClassForCategory("credential_access"), cb = ocsfClassForCategory("credential-access");
  ok(ca.classUid === cb.classUid && ca.classUid !== unknown.classUid, "credential_access likewise");
}

// ───────────────────────── 9. the shapes the first version of this gate missed
console.log("\n9. no SQL equality, category Set or switch case names a spelling the store cannot hold");
{
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const e of readdirSync(dir)) {
      const p = join(dir, e);
      if (e === "node_modules" || e === "parsers") continue;
      if (statSync(p).isDirectory()) walk(p); else if (/\.tsx?$/.test(e)) files.push(p);
    }
  };
  walk(join(ROOT, "server"));
  const codeOnly = (src: string) => src.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[^:])\/\/[^\n]*/g, "$1 ");
  const offenders: string[] = [];
  for (const f of files) {
    const src = codeOnly(readFileSync(f, "utf8")); const rel = f.replace(ROOT + "/", "");
    // (a) a SQL equality against the stored column with an unfoldable literal
    for (const m of src.matchAll(/eq\(\s*securityLogs\.category\s*,\s*"([^"]+)"\s*\)/g))
      if (m[1] !== foldLogCategory(m[1])) offenders.push(`${rel}: eq(securityLogs.category, ${JSON.stringify(m[1])}) can only match rows written before the fold`);
    // (b) a *CATEGORIES Set with a hyphenated member that is not folded on construction
    for (const m of src.matchAll(/const (\w*CATEGOR\w*)\s*=\s*new Set\(\s*\[([^\]]*)\]\s*(\.map\(foldLogCategory\))?\s*\)/g)) {
      const members = [...m[2].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
      if (!m[3] && members.some((v) => v !== foldLogCategory(v))) offenders.push(`${rel}: ${m[1]} holds ${members.filter((v) => v !== foldLogCategory(v)).join(", ")} unfolded`);
    }
    // (c) a switch on a category with a hyphenated case
    for (const m of src.matchAll(/switch\s*\(\s*(\w*[cC]ategory\w*)\s*\)\s*\{([\s\S]*?)\n\s*\}/g))
      for (const c of m[2].matchAll(/case\s+"([^"]+)"/g))
        if (c[1] !== foldLogCategory(c[1])) offenders.push(`${rel}: switch (${m[1]}) has case ${JSON.stringify(c[1])}, which a stored value never equals`);
  }
  ok(offenders.length === 0, offenders.length === 0
    ? "no SQL equality, category Set or switch case is pinned to a spelling the store cannot hold"
    : `these are:\n      ${offenders.join("\n      ")}`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} log category canonical: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
// Explicit: against a LIVE DATABASE_URL the writer's pool keeps the event loop
// alive and the process never exits (seen: green output, then a 300 s timeout).
process.exit(0);
