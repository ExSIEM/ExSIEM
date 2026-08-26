/**
 * ExSIEM's two biggest single-node performance levers ship as env-var opt-ins,
 * and both were effectively secret: a cross-engine bench session (2026-08-26)
 * measured default ingest at 9.5k EPS and SYSLOG_STAGING_TABLE mode at 72k EPS
 * on the same box — a 7.6× lever whose only mention anywhere was one
 * commented-out line in `.env.example`. `EXQL_CH_PRIMARY` (the petabyte-scale
 * read posture) was in no operator document at all, only a README changelog
 * entry. `docs/CONFIGURATION.md`'s own contract — stated in CLAUDE.md — is
 * "every setting gets an entry here".
 *
 * Same shape of fix the repo already applied to first-run settings
 * (tests/first-run-docs-coverage.test.ts): read the ground truth from source
 * and let the gate do the remembering. The source of truth here is the code
 * itself — every `process.env.X` read by the staging-ingest worker
 * (server/stagingFlusher.ts) and the ExQL engine (server/exqlEngine.ts) must
 * have an entry in docs/CONFIGURATION.md. A new tuning knob added to either
 * file fails this gate until it is documented.
 *
 * The two mode SWITCHES additionally must reach the documents an operator
 * sizing a deployment actually reads:
 *   • SYSLOG_STAGING_TABLE — `.env.example`, DEPLOYMENT.md and README.md
 *     (it changes the durability contract; turning it on must not require
 *     source-diving).
 *   • EXQL_CH_PRIMARY — `.env.example` (it changes which tier answers every
 *     time-bounded query).
 *
 * Run: npx tsx tests/perf-mode-docs-coverage.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/** Source files whose process.env reads are performance-mode settings. */
const SOURCE_FILES = ["server/stagingFlusher.ts", "server/exqlEngine.ts"];

function envReads(file: string): string[] {
  const src = readFileSync(join(ROOT, file), "utf8");
  const names = new Set<string>();
  for (const m of src.matchAll(/process\.env\.([A-Z][A-Z0-9_]+)/g)) names.add(m[1]);
  // NODE_ENV-style runtime plumbing is not a tuning knob an operator sets here.
  names.delete("NODE_ENV");
  return [...names].sort();
}

const configuration = readFileSync(join(ROOT, "docs/CONFIGURATION.md"), "utf8");
const envExample = readFileSync(join(ROOT, ".env.example"), "utf8");
const deployment = readFileSync(join(ROOT, "DEPLOYMENT.md"), "utf8");
const readme = readFileSync(join(ROOT, "README.md"), "utf8");

console.log("perf-mode docs coverage — every tuning knob in source has a reference entry\n");

let discovered = 0;
for (const file of SOURCE_FILES) {
  const vars = envReads(file);
  ok(vars.length > 0, `${file} still reads env settings (${vars.length} found) — extraction regex is alive`);
  for (const name of vars) {
    discovered++;
    // A CONFIGURATION.md entry is a backticked mention (its tables render vars as `NAME`).
    ok(configuration.includes("`" + name + "`"), `docs/CONFIGURATION.md documents ${name} (read by ${file})`);
  }
}
// If the regex ever finds nothing across both files, every per-var check above
// silently vanishes with it — fail loudly instead.
ok(discovered >= 8, `extraction found a plausible number of settings (${discovered} >= 8)`);

// Mode switches must reach the operator-facing documents, not only the reference.
for (const doc of ["README.md", "DEPLOYMENT.md"] as const) {
  const body = doc === "README.md" ? readme : deployment;
  ok(body.includes("SYSLOG_STAGING_TABLE"), `${doc} names SYSLOG_STAGING_TABLE (the high-EPS mode switch)`);
}
ok(envExample.includes("SYSLOG_STAGING_TABLE"), `.env.example names SYSLOG_STAGING_TABLE`);
ok(envExample.includes("EXQL_CH_PRIMARY"), `.env.example names EXQL_CH_PRIMARY (CH-primary read posture)`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.error("\nUndocumented performance settings:\n" + failures.map(f => `  - ${f}`).join("\n"));
  process.exit(1);
}
