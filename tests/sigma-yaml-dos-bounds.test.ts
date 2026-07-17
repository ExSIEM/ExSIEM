/**
 * SOC acceptance audit (2.323.0) F-13 (Medium) — bound the untrusted Sigma YAML parse.
 *
 * js-yaml 4.x carries an unpatched quadratic-complexity advisory in alias / merge-key
 * handling: a small blob of repeated aliases makes the PARSE itself block the single
 * Node event loop — a content-developer-reachable DoS. The two untrusted parse sites
 * are `parseSigmaYaml` / `parseMultipleSigmaYaml`, which handed `yamlText` straight to
 * `yaml.load` / `yaml.loadAll`. js-yaml exposes no resource limits, so the input is now
 * bounded BEFORE parsing: a 5 MB byte cap and a 1,000 anchor/alias-token cap (legit
 * Sigma rules essentially never use YAML anchors, so hundreds of `&a`/`*a` tokens — the
 * precondition for the blow-up — is already anomalous). This is the byte/alias limit the
 * audit asked for, independent of any dependency upgrade.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

// Dynamic import AFTER the env assignment (ESM would otherwise evaluate db before it).
const { parseSigmaYaml, parseMultipleSigmaYaml } = await import("../server/sigmaImporter.ts");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
function threw(fn: () => unknown): string | null {
  try { fn(); return null; } catch (e: any) { return String(e?.message ?? e); }
}

const GOOD_RULE = `title: Suspicious PowerShell
id: 1234
logsource:
  product: windows
detection:
  selection:
    CommandLine|contains: "-enc"
  condition: selection
level: high
`;

console.log("\n=== a normal Sigma rule still parses (no regression) ===");
{
  const r = parseSigmaYaml(GOOD_RULE);
  ok(r.title === "Suspicious PowerShell", "a small legit rule parses to its title");
  const multi = parseMultipleSigmaYaml(GOOD_RULE + "\n---\n" + GOOD_RULE.replace("Suspicious PowerShell", "Second Rule"));
  ok(multi.length === 2 && multi[1].title === "Second Rule", "a two-document pack parses both rules");
}

console.log("\n=== an anchor/alias bomb is refused BEFORE the js-yaml parse ===");
{
  // ~2,000 alias references — well over the 1,000 cap — but tiny in bytes.
  const aliases = Array.from({ length: 2000 }, () => "*a").join(",");
  const bomb = `title: x\nanchor: &a hello\ndetection:\n  selection: [${aliases}]\n  condition: selection\n`;
  const msg1 = threw(() => parseSigmaYaml(bomb));
  ok(msg1 !== null && /too many anchors\/aliases/.test(msg1), "parseSigmaYaml refuses an alias bomb with the alias-guard error");
  const msg2 = threw(() => parseMultipleSigmaYaml(bomb));
  ok(msg2 !== null && /too many anchors\/aliases/.test(msg2), "parseMultipleSigmaYaml refuses an alias bomb too");
  // A rule with a handful of anchors is still fine (guard is not over-eager).
  const fewAnchors = `title: ok\nx: &a 1\ny: *a\ndetection:\n  selection:\n    f: "v"\n  condition: selection\n`;
  ok(threw(() => parseSigmaYaml(fewAnchors)) === null, "a rule with a couple of anchors still parses (cap is generous)");
}

console.log("\n=== an oversized blob is refused by the byte cap ===");
{
  const huge = "title: x\ndetection:\n  selection:\n    f: \"" + "A".repeat(5_000_050) + "\"\n  condition: selection\n";
  const msg = threw(() => parseSigmaYaml(huge));
  ok(msg !== null && /too large/.test(msg), "parseSigmaYaml refuses a >5 MB blob with the byte-cap error");
}

console.log("\n=== source invariant: both parse entry points are bounded ===");
{
  const src = read("server/sigmaImporter.ts");
  ok(/function assertBoundedSigmaYaml/.test(src), "the bounded-YAML guard exists");
  ok((src.match(/assertBoundedSigmaYaml\(yamlText\)/g) || []).length >= 2, "both parseSigmaYaml and parseMultipleSigmaYaml call the guard");
  ok(/MAX_SIGMA_YAML_BYTES/.test(src) && /MAX_SIGMA_YAML_ALIASES/.test(src), "byte and alias caps are defined");
}

console.log(`\n=== sigma-yaml-dos-bounds: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Untrusted Sigma YAML is byte- and alias-bounded before parse — js-yaml quadratic DoS surface closed.");
process.exit(0);
