// Two rule libraries seed into the SAME correlation_rules table:
// server/outOfBoxRules.ts (~1,733 names, deduped by NAME per tenant) and
// server/cloudDetectionRules.ts (50 rules, deduped by sigmaId). Neither seeder
// can see the other's names, so a name used by both produces TWO rows per tenant
// — and one event then raises two alerts carrying the identical title, which an
// analyst cannot tell apart in a queue. resolveRuleLibrary guarantees uniqueness
// WITHIN the out-of-box library only; nothing guarded across the two.
//
// Five names were in that state (AWS IAM User Created, AWS S3 Bucket Made Public,
// AWS CloudTrail Logging Disabled, AWS Secrets Manager Secret Accessed, GCP
// Service Account Impersonation). This test keeps them apart.
//
// Run: tsx --env-file=.env tests/rule-library-collision.test.ts

import { readFileSync, readdirSync } from "fs";

// The out-of-box rule definitions were mechanically split from
// server/outOfBoxRules.ts into server/rules/packNN-*.ts (concatenated in order
// by the barrel). Name scans must cover the barrel plus every pack.
const OOB_SOURCES = [
  "server/outOfBoxRules.ts",
  ...readdirSync("server/rules").filter((f) => /^pack\d+.*\.ts$/.test(f)).sort().map((f) => `server/rules/${f}`),
];

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, name: string) {
  if (cond) { passed++; console.log(`  ✓ ${name}`); }
  else { failed++; fails.push(name); console.log(`  ✗ ${name}`); }
}

function namesIn(file: string | string[]): string[] {
  const src = (Array.isArray(file) ? file : [file]).map((f) => readFileSync(f, "utf8")).join("\n");
  const out: string[] = [];
  const re = /\n\s*name: "((?:[^"\\]|\\.)*)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src))) {
    try { out.push(JSON.parse('"' + m[1] + '"')); } catch { /* skip */ }
  }
  return out;
}

console.log("\n── no rule name may exist in two seeded libraries ──");
{
  const oob = namesIn(OOB_SOURCES);
  const cloud = namesIn("server/cloudDetectionRules.ts");
  const oobSet = new Set(oob);
  const collisions = [...new Set(cloud)].filter((n) => oobSet.has(n));
  if (collisions.length) {
    console.log("    colliding names:");
    for (const c of collisions) console.log(`      · ${c}`);
  }
  ok(collisions.length === 0,
    `no name is defined in BOTH outOfBoxRules and cloudDetectionRules (found ${collisions.length})`);
  ok(oob.length > 1000 && cloud.length >= 40,
    `both libraries were actually read (outOfBox ${oob.length}, cloud ${cloud.length}) — a parse failure must not pass this test as "no collisions"`);
}

console.log("\n── the rename reaches EXISTING installs, not just fresh ones ──");
{
  // The cloud refresh is keyed on sigmaId and previously updated only when the
  // CONDITIONS differed, so a pure rename would never have propagated.
  const src = readFileSync("server/cloudDetectionRules.ts", "utf8");
  ok(/name = \$\{rule\.name\}/.test(src),
    "the cloud rule refresh carries the rule name");
  ok(/OR name IS DISTINCT FROM \$\{rule\.name\}/.test(src),
    "…and a name-only change is enough to trigger the refresh");
}

console.log("\n── a rule that claims 'made public' must require the public grant ──");
{
  // PutBucketAcl is the API call for BOTH opening and closing a bucket, so
  // matching the call alone fired a CRITICAL "S3 Bucket Made Public" on the
  // remediation that made a bucket private.
  const src = readFileSync("server/cloudDetectionRules.ts", "utf8");
  const i = src.indexOf('name: "AWS S3 Bucket ACL Changed (Cloud Audit)"');
  ok(i > 0, "the S3 ACL rule exists under its disambiguated name");
  const body = src.slice(i, src.indexOf("},", src.indexOf("alertTitle", i)));
  ok(/AllUsers\|AuthenticatedUsers/.test(body),
    "…and it requires a PUBLIC grantee, so tightening a bucket cannot raise it");
}

console.log("\n── renaming a built-in rule must not orphan the old definition ──");
{
  // The out-of-box seeder identifies a rule by NAME: that is how it decides what
  // a tenant is missing and how the upgrade refresh finds the row to repair. So a
  // rename in source used to leave EVERY existing install running both the old
  // broken definition (unreachable by the refresh, forever) and the new one.
  // Observed live: renaming "SSH Brute Force Attack" — a threshold-1 rule that
  // paged on one mistyped password — left it firing beside its replacement.
  const src = readFileSync("server/outOfBoxRules.ts", "utf8");
  ok(/export const RETIRED_RULE_NAMES: Record<string, string \| null>/.test(src),
    "a retirement map declares renames/withdrawals (a rename cannot be inferred)");
  ok(/Must run first: the snapshot below decides what each tenant is "missing"/.test(src),
    "…and it is applied BEFORE the existing-names snapshot, so no second copy is inserted");
  ok(/SET name = \$\{newName\}, updated_at = o\.created_at/.test(src),
    "…renaming IN PLACE, so the row id survives and existing alerts still resolve");
  ok(/EXTRACT\(EPOCH FROM \(COALESCE\(updated_at, created_at\) - created_at\)\) <= 2/.test(src),
    "…never touching a customer-tuned row");
  ok(/AND EXISTS \(\s*\n\s*SELECT 1 FROM correlation_rules n/.test(src),
    "…and when the tenant already holds the new name, the old row is withdrawn rather than left behind");
  // Every declared retirement must actually be gone from the shipped library,
  // otherwise the map would rename a rule the seeder immediately re-inserts.
  const names = new Set(namesIn(OOB_SOURCES));
  const m = src.match(/RETIRED_RULE_NAMES: Record<string, string \| null> = \{([\s\S]*?)\n\};/);
  const retired = [...(m?.[1] ?? "").matchAll(/^\s*"((?:[^"\\]|\\.)*)":/gm)].map((x) => x[1]);
  ok(retired.length > 0, `the retirement map is non-empty and parseable (${retired.length} entr(y|ies))`);
  const stillShipped = retired.filter((n) => names.has(n));
  ok(stillShipped.length === 0,
    `no retired name is still defined in the library (found ${stillShipped.join(", ") || "none"})`);
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Rule library collision: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("✅ Rule names are unique across every seeded library");
process.exit(0);
