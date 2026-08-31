/**
 * Real-data parser corpus audit
 *
 * Runs the authentic vendor log lines in tests/fixtures/parser-corpus/*.json
 * (grouped by category: firewall, edr, cloud, ids_waf_proxy, web_db_os,
 * email_vpn_net, identity_sso, email_saas_collab, plus *_extra expansions)
 * through the real parseLogLine and asserts:
 *
 *   - every line routes to a real vendor parser, never a generic fallback
 *     (raw / json / unknown / kv) — a generic hit means the format detector
 *     regressed
 *   - wantSourceIp matches exactly when the fixture declares one
 *   - every wantFields entry is satisfied ("*" = parser must extract a
 *     non-empty value; any other value = exact match)
 *
 * Fixture shape: [{ label, line, wantSourceIp?, wantFields? }, ...]
 *
 * Run:  npx tsx tests/parser-corpus.test.ts
 */

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

interface CorpusCase {
  label: string;
  line: string;
  wantSourceIp?: string;
  wantFields?: Record<string, string>;
}

// Matched by PREFIX, not by exact name. The set used to be an exact-match
// lookup, and the generic key-value parser reports itself as `kv-generic` — so
// `GENERIC.has("kv-generic")` was false and six labelled VENDOR cases (two
// Zscaler ZIA, two FortiWeb, two Proofpoint PPS) fell through to it and passed
// this gate silently. The whole point of the check is that a record labelled
// with a vendor must reach that vendor's parser; an exact-match list quietly
// stopped enforcing it the moment a generic parser grew a suffix.
const GENERIC_PREFIX =
  /^(raw|json|unknown|empty|syslog|kv|keyvalue|generic|fallback)([-_].*)?$/i;
const isGeneric = (p: string) => GENERIC_PREFIX.test(p.trim());

// The exact-match version of this check passed for years while six vendor cases
// fell through, so the matcher itself is now pinned: a suffixed generic name
// must be recognised, and a real vendor parser must not be.
function assertGenericMatcher(): void {
  const mustMatch = ["kv", "kv-generic", "raw", "json", "syslog", "generic", "fallback-json"];
  const mustNot = ["fortiweb-syslog", "zscaler-zia", "parseProofpointPpsSyslog", "cloudtrail", "kvstore-audit"];
  const bad = [...mustMatch.filter(p => !isGeneric(p)).map(p => `${p} should be generic`),
               ...mustNot.filter(p => isGeneric(p)).map(p => `${p} should NOT be generic`)];
  if (bad.length) { console.log("\n❌ generic-parser matcher is wrong: " + bad.join(", ")); process.exit(1); }
}

async function main(): Promise<void> {
  assertGenericMatcher();
  const { parseLogLine } = await import("../server/logParsers");
  const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures", "parser-corpus");
  const files = fs.readdirSync(dir).filter(f => f.endsWith(".json")).sort();

  let passed = 0;
  let failed = 0;
  const failures: string[] = [];

  for (const file of files) {
    const cases: CorpusCase[] = JSON.parse(fs.readFileSync(path.join(dir, file), "utf8"));
    console.log(`\n── ${file} (${cases.length} real sample lines) ──`);
    for (const c of cases) {
      const problems: string[] = [];
      let r: any;
      try {
        r = parseLogLine(c.line) || {};
      } catch (err: any) {
        failed++;
        failures.push(`[${file}:${c.label}] parser threw: ${err?.message}`);
        continue;
      }
      const parserUsed = String(r.parserUsed || "");
      if (isGeneric(parserUsed)) {
        problems.push(`fell through to generic '${parserUsed}' parser`);
      }
      if (c.wantSourceIp && String(r.sourceIp || "") !== c.wantSourceIp) {
        problems.push(`sourceIp=${r.sourceIp} expected ${c.wantSourceIp}`);
      }
      if (c.wantFields) {
        for (const [key, want] of Object.entries(c.wantFields)) {
          const got = r[key] ?? (r.fields && r.fields[key]);
          if (want === "*") {
            if (got == null || got === "") problems.push(`${key} missing`);
          } else if (String(got || "") !== String(want)) {
            problems.push(`${key}=${got} expected ${want}`);
          }
        }
      }
      if (problems.length) {
        failed++;
        failures.push(`[${file}:${c.label}] (parser=${parserUsed}) ${problems.join(", ")}`);
      } else {
        passed++;
      }
    }
  }

  // ── Summary ──────────────────────────────────────────────────────────────
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failures.length > 0) {
    console.log("\nFailures (each is a real routing or field-extraction regression):");
    failures.forEach(f => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ every real sample line routes to a vendor parser with expected fields");
}

main().catch(err => { console.error("crash:", err); process.exit(2); });
