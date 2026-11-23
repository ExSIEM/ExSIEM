/**
 * Lane A regression net — CORRELATION / SIGMA ENGINE MATCHING CORRECTNESS.
 *
 * This lane audited the paths that decide whether a correlation/Sigma rule matches a
 * real event and found NO defect; the codebase is heavily hardened here. This test
 * pins the load-bearing invariants that audit relied on, so a future regression in any
 * of them is caught loudly:
 *
 *   1. compileRule (the authoritative hot-path matcher) evaluates every operator
 *      correctly — contains/starts_with/ends_with/in/not_in/contains_any/numeric/
 *      exists/regex/not_regex — including non-cached fields and NULL/absent fields
 *      (a wrong negation here is a false-positive storm; a wrong positive is a miss).
 *
 *   2. The Sigma importer compiles the mainstream modifier idioms into conditions that
 *      the flat-AND engine actually MATCHES on real events:
 *        - `|contains` value-list (OR) matches on ONE keyword (not all ANDed)
 *        - `keywords` list is an OR
 *        - `sel_a or sel_b` / `1 of selection*` are real ORs
 *        - `|all` keeps AND semantics
 *        - a glob-bearing value (`Invoke-*Expression`) becomes a live regex, not a
 *          dead literal substring
 *        - unsupported value-transform modifiers (cidr/base64) FAIL LOUD at
 *          import (throw) rather than importing a silently-dead rule
 *        - a long literal value-list re-collapses to an engine `contains_any` and matches
 *
 *   3. The required-literal regex prefilter (lib/regexPrefilter) is SOUND: it never
 *      says "cannot match" for an input the regex actually matches (a wrong "skip"
 *      would be a MISSED DETECTION). Verified on a fixed adversarial set + a bounded
 *      differential fuzz against the real RegExp as oracle.
 *
 * Env before the server module loads.
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so the assignment ran too late and this test
// died on its own import graph with "DATABASE_URL must be set" — it was never
// runnable as written and never wired into CI. Dynamic imports run in order.
const { compileRule, buildLowerCache } = await import("../server/realtimePipeline");
const { parseSigmaYaml, convertSigmaToCorrelationRule } = await import("../server/sigmaImporter");
const { regexMayMatch } = await import("../server/lib/regexPrefilter");




let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  \u2713 ${msg}`); }
  else { failed++; console.log(`  \u2717 FAIL: ${msg}`); }
}

// ── 1. compileRule operator battery ─────────────────────────────────────────────
function ruleOf(field: string, operator: string, value: string) {
  const needsRegex = operator === "regex" || operator === "not_regex";
  return {
    id: "r", name: "r", tenantId: "t", severity: "low",
    conditions: [{
      field, operator, value,
      regex: needsRegex
        ? (() => { try { return new RegExp(String(value).replace(/^\(\?[imsx]+\)/i, ""), "i"); } catch { return undefined; } })()
        : undefined,
    }],
    timeWindowMs: 1, threshold: 1,
  } as any;
}
function matches(rule: any, log: any): boolean {
  return compileRule(rule)(log, buildLowerCache(log));
}

console.log("\n=== compileRule operator battery ===");
ok(matches(ruleOf("user", "in", "Admin, Root"), { tenantId: "t", user: "ADMIN" }) === true,
  "in: case-insensitive + trimmed list membership matches");
ok(matches(ruleOf("user", "not_in", "admin,root"), { tenantId: "t", user: "guest" }) === true,
  "not_in: non-member matches");
ok(matches(ruleOf("port", "in", "22,443"), { tenantId: "t", port: 443 }) === true,
  "in: NON-cached numeric field resolves via raw fallback (not blind '')");
ok(matches(ruleOf("port", "not_in", "22,443"), { tenantId: "t" }) === true,
  "not_in: absent non-cached field is '' \u2192 not a member \u2192 matches (no null-inclusive no-op)");
ok(matches(ruleOf("bytesOut", "gt", "100"), { tenantId: "t" }) === false,
  "gt: absent field is NaN \u2192 no match (not Number('')===0)");
ok(matches(ruleOf("port", "lt", "1024"), { tenantId: "t", port: 80 }) === true, "lt: numeric compare");
ok(matches(ruleOf("threatScore", "gte", "7"), { tenantId: "t", threatScore: 7 }) === true, "gte: boundary equal");
ok(matches(ruleOf("payloadX", "contains_any", JSON.stringify(["foo", "bar"])), { tenantId: "t", payloadX: "xxbarxx" }) === true,
  "contains_any: OR of substrings on a non-cached field");
ok(matches(ruleOf("message", "not_contains_any", JSON.stringify(["foo"])), { tenantId: "t", message: "clean" }) === true,
  "not_contains_any: none present \u2192 matches");
ok(matches(ruleOf("message", "starts_with", "ERR"), { tenantId: "t", message: "error happened" }) === true,
  "starts_with: case-insensitive");
ok(matches(ruleOf("message", "ends_with", "DONE"), { tenantId: "t", message: "task done" }) === true,
  "ends_with: case-insensitive");
ok(matches(ruleOf("category", "equals", "auth"), { tenantId: "t", category: "auth" }) === true, "equals: exact match");
ok(matches(ruleOf("user", "not_exists", ""), { tenantId: "t" }) === true, "not_exists: absent field matches");
ok(matches(ruleOf("user", "exists", ""), { tenantId: "t", user: "" }) === false, "exists: empty string is not present");
ok(matches(ruleOf("message", "regex", "ab.*cd"), { tenantId: "t", message: "xxabYYcd" }) === true, "regex: matches");
ok(matches(ruleOf("message", "not_regex", "denied"), { tenantId: "t", message: "allowed" }) === true, "not_regex: excludes only real matches");
// A rule with an unknown operator must fail CLOSED (never match on either path).
ok(matches(ruleOf("message", "not-contains", "x"), { tenantId: "t", message: "x here" }) === false,
  "unknown operator fails closed (never matches)");

// ── 2. Sigma import \u2192 compile \u2192 match ────────────────────────────────────────────
console.log("\n=== Sigma import matching ===");
function sigmaMatches(yaml: string, log: any): boolean | "THREW" {
  let conds: any;
  try { conds = convertSigmaToCorrelationRule(parseSigmaYaml(yaml), "t", {}).conditions; }
  catch { return "THREW"; }
  const compiled: any = {
    id: "r", name: "r", tenantId: "t", severity: "low",
    conditions: (conds as any[]).map((c) => ({
      field: c.field, operator: c.operator, value: c.value,
      regex: (c.operator === "regex" || c.operator === "not_regex")
        ? (() => { try { return new RegExp(String(c.value).replace(/^\(\?[imsx]+\)/i, ""), "i"); } catch { return undefined; } })()
        : undefined,
    })),
    timeWindowMs: 1, threshold: 1,
  };
  // The importer maps CommandLine to the command-line FIELD (2026-10-14), not
  // to message: an event under test carries the line as its command line, the
  // way the Sysmon and 4688 parsers deliver it.
  const entry = log.normalizedPayload ? log : { ...log, normalizedPayload: { process: { command_line: log.message } } };
  return compileRule(compiled)(entry, buildLowerCache(entry));
}

// `|contains` value-list is an OR: one keyword must be enough (regression: it used to
// AND all list members, so a single-keyword event never fired).
ok(sigmaMatches(
  "title: t\nlogsource: {product: windows}\ndetection:\n  selection:\n    CommandLine|contains:\n      - whoami\n      - 'net user'\n  condition: selection",
  { tenantId: "t", message: "just ran whoami" }) === true,
  "|contains list is OR (one keyword suffices)");
// `|all` keeps AND
ok(sigmaMatches(
  "title: t\nlogsource: {product: windows}\ndetection:\n  selection:\n    CommandLine|contains|all:\n      - whoami\n      - '/all'\n  condition: selection",
  { tenantId: "t", message: "whoami /all" }) === true &&
   sigmaMatches(
  "title: t\nlogsource: {product: windows}\ndetection:\n  selection:\n    CommandLine|contains|all:\n      - whoami\n      - '/all'\n  condition: selection",
  { tenantId: "t", message: "just whoami" }) === false,
  "|all keeps AND (both required, one is not enough)");
// keywords list is an OR
ok(sigmaMatches(
  "title: t\nlogsource: {product: windows}\ndetection:\n  keywords:\n    - mimikatz\n    - sekurlsa\n  condition: keywords",
  { tenantId: "t", message: "loaded sekurlsa module" }) === true,
  "keywords list is OR");
// glob-bearing default value becomes a live regex (not a dead literal). On the
// command-line FIELD a Sigma glob describes the whole value (anchored), so the
// substring intent is spelled the way Sigma spells it: leading and trailing `*`.
ok(sigmaMatches(
  "title: t\nlogsource: {product: windows}\ndetection:\n  selection:\n    CommandLine: '*Invoke-*Expression*'\n  condition: selection",
  { tenantId: "t", message: "powershell Invoke-SuperExpression -x" }) === true,
  "glob value compiles to a matching regex (*Invoke-*Expression*)");
ok(sigmaMatches(
  "title: t\nlogsource: {product: windows}\ndetection:\n  selection:\n    CommandLine: 'Invoke-*Expression'\n  condition: selection",
  { tenantId: "t", message: "powershell Invoke-SuperExpression -x" }) === false,
  "…and an unwildcarded glob is anchored to the whole command line, as Sigma says");
// sel_a or sel_b (same field) is a real OR
ok(sigmaMatches(
  "title: t\nlogsource: {product: windows}\ndetection:\n  sel1:\n    CommandLine|contains: 'foo'\n  sel2:\n    CommandLine|contains: 'bar'\n  condition: sel1 or sel2",
  { tenantId: "t", message: "xx bar yy" }) === true,
  "sel_a or sel_b is a real OR");
// 1 of selection*
ok(sigmaMatches(
  "title: t\nlogsource: {product: windows}\ndetection:\n  selection_a:\n    CommandLine|contains: 'aaa'\n  selection_b:\n    CommandLine|contains: 'bbb'\n  condition: 1 of selection*",
  { tenantId: "t", message: "only bbb here" }) === true,
  "1 of selection* is a real OR");
// User|startswith on a dedicated column anchors correctly
ok(sigmaMatches(
  "title: t\nlogsource: {product: windows, category: security}\ndetection:\n  selection:\n    User|startswith: 'adm'\n  condition: selection",
  { tenantId: "t", user: "administrator" }) === true,
  "User|startswith anchors on the dedicated user column");
// Long literal list re-collapses to contains_any and matches a single member
const many = Array.from({ length: 40 }, (_, i) => `lolbin_${i}_verylongtokenname_${i}`);
ok(sigmaMatches(
  "title: t\nlogsource: {product: windows}\ndetection:\n  selection:\n    CommandLine|contains:\n" +
    many.map((m) => `      - ${m}`).join("\n") + "\n  condition: selection",
  { tenantId: "t", message: "ran lolbin_37_verylongtokenname_37 now" }) === true,
  "long value-list re-collapses to contains_any and still matches");
// Unsupported value-transform modifiers FAIL LOUD (throw) instead of importing a dead rule
ok(sigmaMatches(
  "title: t\nlogsource: {category: firewall}\ndetection:\n  selection:\n    src_ip|cidr: '10.0.0.0/8'\n  condition: selection",
  { tenantId: "t", sourceIp: "10.1.2.3" }) === "THREW",
  "|cidr rejected at import (fail loud, not a silently-dead rule)");
ok(sigmaMatches(
  "title: t\nlogsource: {product: windows}\ndetection:\n  selection:\n    CommandLine|base64offset|contains: 'whoami'\n  condition: selection",
  { tenantId: "t", message: "x" }) === "THREW",
  "|base64offset rejected at import");
// |windash used to be refused with the transforms above. It is not a transform
// of the event, only of the value: the switch may be typed with "-" or "/", so
// the importer writes it as a regex that accepts either — and leaves a "-" or
// "/" that does not open a switch (a path, a hyphenated word) alone.
const WINDASH = "title: t\nlogsource: {product: windows}\ndetection:\n  selection:\n    CommandLine|windash|contains: ' -enc '\n  condition: selection";
ok(sigmaMatches(WINDASH, { tenantId: "t", message: "powershell /enc SQBFAFgA" }) === true, "|windash: a value written -enc matches the switch typed as /enc");
ok(sigmaMatches(WINDASH, { tenantId: "t", message: "powershell -enc SQBFAFgA" }) === true, "…and as -enc");
ok(sigmaMatches(WINDASH, { tenantId: "t", message: "powershell \u2013enc SQBFAFgA" }) === true, "…and with the en dash a word processor substitutes");
ok(sigmaMatches(WINDASH, { tenantId: "t", message: "powershell enc SQBFAFgA" }) === false, "…and not the bare word with no switch character");
ok(sigmaMatches(
  "title: t\nlogsource: {product: windows}\ndetection:\n  selection:\n    CommandLine|windash|contains: 'well-known'\n  condition: selection",
  { tenantId: "t", message: "open well/known file" }) === false,
  "…a hyphen inside a word is not a switch and is left alone");

// ── 3. regex prefilter soundness ────────────────────────────────────────────────
console.log("\n=== regex prefilter soundness (never skip a real match) ===");
// Fixed adversarial cases: each of these MUST return true from regexMayMatch because
// the RegExp actually matches the input; a false here is a missed detection.
const adversarial: Array<[string, string]> = [
  ["foo.*bar", "xfooYYYbar"],
  ["(?:cat|dog)food", "the dogfood bowl"],
  ["a+b+c", "zzaaabbbccc"],
  ["\\.exe$", "evil.exe"],
  ["net1?\\.exe", "net.exe here"],
  ["(?:abc)?def", "def only"],   // optional group must NOT be required
  ["x[^q]*y", "x____y"],
  ["error|warn", "a warn line"],
  ["a.b.c", "zaXbYc"],
];
for (const [src, input] of adversarial) {
  const rx = new RegExp(src, "i");
  ok(rx.test(input) === true && regexMayMatch(rx, input) === true,
    `prefilter admits real match /${src}/i on ${JSON.stringify(input)}`);
}

// Bounded differential fuzz: whenever the real RegExp matches, the prefilter MUST NOT
// veto it. Bounded (no nested unbounded quantifiers, short inputs) so the RegExp oracle
// itself can't catastrophically backtrack.
{
  const atoms = ["a", "b", "c", "\\d", "\\.", "ab", "x", "-", "."];
  const quants = ["", "?", "{2}", "{1,3}", "{0,2}"];
  const R = (n: number) => Math.floor(Math.random() * n);
  const genSeq = (): string => {
    const parts: string[] = [];
    const k = 1 + R(4);
    for (let i = 0; i < k; i++) {
      const r = Math.random();
      if (r < 0.18) parts.push("(?:" + atoms[R(atoms.length)] + "|" + atoms[R(atoms.length)] + ")" + quants[R(quants.length)]);
      else if (r < 0.33) parts.push("[a-c]" + quants[R(quants.length)]);
      else if (r < 0.4) parts.push(atoms[R(atoms.length)] + "*");
      else parts.push(atoms[R(atoms.length)] + quants[R(quants.length)]);
    }
    return parts.join("");
  };
  const genInput = (): string => {
    const chars = "abcdxy0123.-";
    let s = "";
    const k = R(12);
    for (let i = 0; i < k; i++) s += chars[R(chars.length)];
    return s;
  };
  let violations = 0, realTrue = 0, n = 0;
  for (let it = 0; it < 60000; it++) {
    const src = Math.random() < 0.35 ? genSeq() + "|" + genSeq() : genSeq();
    let rx: RegExp;
    try { rx = new RegExp(src, "i"); } catch { continue; }
    const input = genInput();
    let real: boolean;
    try { real = rx.test(input); } catch { continue; }
    n++;
    if (real) {
      realTrue++;
      if (!regexMayMatch(rx, input)) {
        violations++;
        if (violations <= 5) console.log(`    UNSOUND: /${src}/i input=${JSON.stringify(input)}`);
      }
    }
  }
  ok(violations === 0, `prefilter soundness fuzz: ${n} patterns, ${realTrue} real matches, ${violations} vetoed a real match`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
