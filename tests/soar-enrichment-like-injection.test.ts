/**
 * SOAR enrichment IOC lookup must escape LIKE metacharacters (pattern injection).
 *
 * The SOAR `enrichment` action looks up an indicator in ioc_entries via
 * `value ILIKE ${ioc}`. `ioc` resolves from attacker-controllable parsed log fields
 * (triggerData.hostname / sourceIp / user / config.field — built in realtimePipeline
 * from the raw log line), and was used as a RAW LIKE pattern with no escaping. An
 * attacker whose parsed host/source is `%` makes `value ILIKE '%'` match EVERY IOC in
 * the tenant (+ global) feed, so the enrichment returns found:true for a benign
 * indicator — flipping the playbook's found/threat-level condition into (or away from)
 * its escalate/containment branch, and letting a downstream block_ip
 * (source:enrichment_result) act on an attacker-selected wrong target.
 *
 * Every other ILIKE call site in the codebase escapes via escapeLike(); this one didn't.
 * The fix escapes the indicator, making ILIKE a case-insensitive exact lookup.
 *
 * Behavioral proof of escapeLike + source-invariant on the sink.
 *
 * Usage: npx tsx tests/soar-enrichment-like-injection.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { escapeLike } = await import("../server/storage");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("escapeLike neutralizes the LIKE wildcards an attacker would inject:");
ok(escapeLike("%") === "\\%", "'%' (match-all) is escaped");
ok(escapeLike("10.%") === "10.\\%", "prefix wildcard '10.%' is escaped");
ok(escapeLike("admin_") === "admin\\_", "single-char wildcard '_' is escaped");
ok(escapeLike("1.2.3.4") === "1.2.3.4", "a normal indicator is unchanged (exact lookup preserved)");
ok(escapeLike("a\\b") === "a\\\\b", "the escape char itself is escaped");

console.log("\nThe SOAR enrichment sink escapes the indicator (source-invariant):");
const eng = readFileSync(join(ROOT, "server", "soarEngine.ts"), "utf8");
ok(/import \{ storage, escapeLike \} from "\.\/storage"/.test(eng), "soarEngine imports escapeLike");
ok(/AND value ILIKE \$\{escapeLike\(String\(ioc\)\)\}/.test(eng),
  "the enrichment ILIKE lookup escapes the (attacker-controllable) indicator");
ok(!/AND value ILIKE \$\{ioc\}/.test(eng), "the old raw `ILIKE ${ioc}` pattern is gone");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
