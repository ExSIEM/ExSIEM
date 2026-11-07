/** ExSIEM — release regression test. */
/**
 * Every high-severity static-analysis finding is in the triage record — and a
 * new one fails the build until someone has looked at it.
 *
 * Assessment 110 ran Semgrep over the tree (308 findings, 158 scan errors) and
 * nobody had triaged them. docs/SEMGREP_TRIAGE.md is that triage. This gate
 * keeps it true for the classes that matter most:
 *
 *   tls-verification-disabled, aws-access-key-literal, bidirectional-character,
 *   prototype-walk-loop, request-keyed-property-write,
 *   request-data-in-raw-response, plaintext-websocket-url, shell-exec-non-literal
 *
 * The rules are tests/fixtures/semgrep/exsiem-high-severity.yaml — written for
 * this repository, stored here, so the gate needs no network and no registry.
 * Each finding is fingerprinted as rule + file + the matched source text
 * (whitespace-collapsed), so moving code does not disturb it but changing the
 * matched line does. tests/fixtures/semgrep-triage-baseline.json lists every
 * accepted finding with its disposition and the reason.
 *
 *   • A finding that is not in the baseline FAILS. Fix it, or triage it: add
 *     it to docs/SEMGREP_TRIAGE.md and to the baseline with the evidence.
 *   • A baseline entry that no longer matches anything is stale and FAILS until
 *     `--write` records the shorter list. `--write` refuses to add entries.
 *   • Every baseline entry must carry a disposition, a reason, and be named
 *     (by file) in docs/SEMGREP_TRIAGE.md.
 *
 * The two generic-text classes (bidirectional characters, AWS key literals)
 * are also checked without Semgrep, so they hold in CI where Semgrep is not
 * installed. When `semgrep` is absent the rest is skipped and the gate prints
 * NOT VERIFIED — it does not pretend to have scanned.
 *
 * Usage: npx tsx tests/semgrep-triage-ratchet.test.ts             # gate
 *        npx tsx tests/semgrep-triage-ratchet.test.ts --write     # shrink the baseline
 *        npx tsx tests/semgrep-triage-ratchet.test.ts --stub-new  # append each new finding
 *            as an "untriaged" entry — the gate stays red until its disposition and
 *            reason are filled in by hand and the file is named in the triage record.
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const RULES = join(ROOT, "tests", "fixtures", "semgrep", "exsiem-high-severity.yaml");
const BASELINE = join(ROOT, "tests", "fixtures", "semgrep-triage-baseline.json");
const RECORD = join(ROOT, "docs", "SEMGREP_TRIAGE.md");
const SCOPE = ["server", "client", "agent", "shared", "go-processor"];
const DISPOSITIONS = new Set(["safe-by-construction", "false-positive"]);
const TEXT_RULES = new Set(["exsiem-bidirectional-character", "exsiem-aws-access-key-literal"]);

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

type Entry = { rule: string; path: string; code: string; count: number; disposition: string; why: string };
type Baseline = { note: string; findings: Entry[] };
const baseline: Baseline = JSON.parse(readFileSync(BASELINE, "utf8"));
const record = readFileSync(RECORD, "utf8");

const norm = (s: string) => s.replace(/\s+/g, " ").trim().slice(0, 240);
const key = (rule: string, path: string, code: string) => `${rule}|${path}|${code}`;
const fileCache = new Map<string, string[]>();
function linesOf(path: string): string[] {
  let l = fileCache.get(path);
  if (!l) { l = readFileSync(join(ROOT, path), "utf8").split("\n"); fileCache.set(path, l); }
  return l;
}

/** Tracked files in scope, the same set Semgrep scans (its default ignores applied by hand). */
function trackedInScope(): string[] {
  const r = spawnSync("git", ["ls-files", "-z", "--", ...SCOPE], { cwd: ROOT, encoding: "utf8" });
  if (r.status !== 0) throw new Error(`git ls-files failed: ${r.stderr}`);
  return r.stdout.split("\0").filter(Boolean)
    .filter((p) => !/(^|\/)(tests?|node_modules|vendor|dist|build)\//.test(p))
    .filter((p) => !/_test\.go$|\.min\.js$/.test(p))
    .filter((p) => /\.(ts|tsx|js|mjs|cjs|go|json|sh|ya?ml|html|css|md)$/.test(p))
    .filter((p) => existsSync(join(ROOT, p)));
}

// The generic-text rules, in TypeScript — the same regexes as the YAML.
const BIDI = /[‪-‮⁦-⁩]/g;
const AWS_KEY = /\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b/g;
function textFindings(): Map<string, number> {
  const out = new Map<string, number>();
  for (const p of trackedInScope()) {
    const lines = linesOf(p);
    lines.forEach((line) => {
      for (const [rule, re] of [["exsiem-bidirectional-character", BIDI], ["exsiem-aws-access-key-literal", AWS_KEY]] as const) {
        const n = line.match(re)?.length ?? 0;
        if (n) { const k = key(rule, p, norm(line)); out.set(k, (out.get(k) ?? 0) + n); }
      }
    });
  }
  return out;
}

function semgrepFindings(): Map<string, number> | null {
  const v = spawnSync("semgrep", ["--version"], { encoding: "utf8" });
  if (v.error || v.status !== 0) return null;
  console.log(`  semgrep ${v.stdout.trim()} — scanning ${SCOPE.join(", ")}`);
  const r = spawnSync("semgrep", [
    "scan", "--config", RULES, "--json", "--metrics", "off", "--disable-version-check",
    "--timeout", "120", "--timeout-threshold", "0", "--quiet", ...SCOPE,
  ], { cwd: ROOT, encoding: "utf8", maxBuffer: 256 * 1024 * 1024, env: { ...process.env, SEMGREP_SEND_METRICS: "off" } });
  if (!r.stdout) throw new Error(`semgrep produced no output (exit ${r.status}): ${r.stderr.slice(-2000)}`);
  const out = JSON.parse(r.stdout);
  const timeouts = (out.errors ?? []).filter((e: any) => /Timeout|OutOfMemory/i.test(String(e.type)));
  ok(timeouts.length === 0, `no rule timed out or ran out of memory on any file (${timeouts.length})`);
  for (const t of timeouts.slice(0, 10)) console.log(`      ${t.type} ${t.rule_id ?? ""} ${t.path ?? ""}`);
  const m = new Map<string, number>();
  for (const f of out.results ?? []) {
    const rule = String(f.check_id).split(".").pop()!;
    if (TEXT_RULES.has(rule)) continue; // counted by textFindings, per match
    const code = norm(linesOf(f.path).slice(f.start.line - 1, f.end.line).join(" "));
    const k = key(rule, f.path, code);
    m.set(k, (m.get(k) ?? 0) + 1);
  }
  return m;
}

console.log("Semgrep triage ratchet (docs/SEMGREP_TRIAGE.md)");

// ── the baseline itself ──
for (const e of baseline.findings) {
  ok(DISPOSITIONS.has(e.disposition) && e.why && e.why.length >= 20,
    `${e.rule} ${e.path}: has a disposition (${e.disposition}) and a reason`);
}
const notInRecord = [...new Set(baseline.findings.map((e) => e.path))].filter((p) => !record.includes(p));
ok(notInRecord.length === 0, `every baselined file is named in docs/SEMGREP_TRIAGE.md${notInRecord.length ? `: missing ${notInRecord.join(", ")}` : ""}`);

const text = textFindings();
const sg = semgrepFindings();
const current = new Map<string, number>(text);
if (sg) for (const [k, n] of sg) current.set(k, n);

const base = new Map<string, Entry>();
for (const e of baseline.findings) base.set(key(e.rule, e.path, e.code), e);
const consider = (rule: string) => sg !== null || TEXT_RULES.has(rule);

const fresh: string[] = [];
for (const [k, n] of current) {
  const e = base.get(k);
  if (!e || n > e.count) fresh.push(`${k}  (×${n - (e?.count ?? 0)})`);
}
ok(fresh.length === 0, `no finding outside the triage record (${fresh.length} new)`);
for (const f of fresh) console.log(`      NEW ${f}`);

const stale: Entry[] = [];
for (const e of baseline.findings) {
  if (!consider(e.rule)) continue;
  const n = current.get(key(e.rule, e.path, e.code)) ?? 0;
  if (n < e.count) stale.push(e);
}
if (process.argv.includes("--stub-new")) {
  if (!sg) { console.error("--stub-new needs semgrep installed."); process.exit(1); }
  for (const [k, n] of current) {
    const [rule, path, ...rest] = k.split("|");
    const code = rest.join("|");
    const e = base.get(k);
    if (e) { if (n > e.count) { e.count = n; e.disposition = "untriaged"; e.why = ""; } continue; }
    baseline.findings.push({ rule, path, code, count: n, disposition: "untriaged", why: "" });
  }
  baseline.findings.sort((a, b) => a.rule.localeCompare(b.rule) || a.path.localeCompare(b.path) || a.code.localeCompare(b.code));
  writeFileSync(BASELINE, JSON.stringify(baseline, null, 2) + "\n");
  console.log(`baseline written with ${fresh.length} untriaged stub(s): fill in disposition + why before the gate passes`);
  process.exit(0);
}
if (process.argv.includes("--write")) {
  if (fresh.length) {
    console.error("--write refuses to add findings: triage each one in docs/SEMGREP_TRIAGE.md and add it to the baseline by hand, with its reason.");
    process.exit(1);
  }
  if (!sg) { console.error("--write needs semgrep installed (it would otherwise drop every Semgrep-only entry)."); process.exit(1); }
  baseline.findings = baseline.findings
    .map((e) => ({ ...e, count: Math.min(e.count, current.get(key(e.rule, e.path, e.code)) ?? 0) }))
    .filter((e) => e.count > 0);
  writeFileSync(BASELINE, JSON.stringify(baseline, null, 2) + "\n");
  console.log(`baseline written: ${baseline.findings.length} entries`);
  process.exit(0);
}
ok(stale.length === 0, `no stale baseline entry (${stale.length}) — run with --write to shrink it`);
for (const e of stale) console.log(`      STALE ${e.rule} ${e.path}: ${e.code}`);

if (!sg) {
  console.log("\nNOT VERIFIED: semgrep is not installed — only the bidirectional-character and AWS-key checks ran.");
  console.log("Install it (pip install semgrep) to run the full rule set.");
  // The CI job that installs Semgrep sets this: there, a missing binary is a
  // broken job, not a reason to pass on the partial run.
  ok(process.env.EXSIEM_SEMGREP_REQUIRED !== "1", "semgrep is present where EXSIEM_SEMGREP_REQUIRED=1 asks for it");
}
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
