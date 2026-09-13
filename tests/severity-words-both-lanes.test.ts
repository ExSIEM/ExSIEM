/**
 * A kernel panic is not an informational event.
 *
 * The generic BSD-syslog fallback grades an un-vendored daemon's line from its
 * text, using a vocabulary shared verbatim with the Go processor's `inferLevel`
 * so the two ingest lanes cannot disagree. That vocabulary knew `error`,
 * `critical`, `fatal`, `emerg`, `crit` and `alert` — and nothing else. So:
 *
 *     Kernel panic - not syncing: Attempted to kill init!        -> info
 *     nginx[4521]: segfault at 0 ip 00007f8b sp 00007ffd         -> info
 *     Out of memory: Killed process 4521 (java)                  -> info
 *     java invoked oom-killer: gfp_mask=0x100cca                 -> info
 *
 * The cases that DID grade correctly only did so by accident: a segfault line
 * usually carries `error 4` from the fault code, and a disk fault says `I/O
 * error`. Strip the coincidence and the machine dying reads the same as a
 * service starting. By that branch's own note it carries a large share of the
 * year-less traffic in the product, so this is not a corner.
 *
 * Four words were added, to BOTH lanes in one change. The restraint matters as
 * much as the addition: bare `failure` and `failed` were deliberately left out,
 * because `0 failures reported in the last hour` and `failure rate is within
 * tolerance` are the common shapes — which is exactly why the existing
 * auth-failure pattern already demands a noun after the word. systemd's
 * `status=1/FAILURE` therefore still reads `info`, and that is a known limit
 * rather than an oversight.
 *
 * Usage: npx tsx tests/severity-words-both-lanes.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { parseLogLine } = await import("../server/logParsers");
const { inferLevelFromText } = await import("../server/parsers/common");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const parse = (line: string) => { try { return parseLogLine(line) as any; } catch { return null; } };

console.log("\nseverity words, in both lanes\n");

// ── 1. The machine dying is graded as such ───────────────────────────────────
const SEVERE: Array<[string, string]> = [
  ["a kernel panic", `Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000009`],
  ["a bare segfault, with no fault code to give it away",
   `nginx[4521]: segfault at 0 ip 00007f8b4c2d1a30 sp 00007ffd3c1b2a40`],
  ["the OOM killer taking a process", `Out of memory: Killed process 4521 (java) total-vm:8388608kB`],
  ["the OOM killer being invoked", `java invoked oom-killer: gfp_mask=0x100cca, order=0, oom_score_adj=0`],
];
for (const [what, body] of SEVERE) {
  ok(inferLevelFromText(body) === "error",
    `1: ${what} grades error (got ${JSON.stringify(inferLevelFromText(body))})`);
  // …and end to end, through the branch that actually uses it.
  const r = parse(`Aug 15 14:22:31 db-prod-01 kernel: [12345.678901] ${body}`);
  ok(r?.parserUsed === "syslog3164-bsd",
    `1: ${what} still reaches the generic fallback (got ${JSON.stringify(r?.parserUsed)}); ` +
    `otherwise the level assertion below proves nothing about this vocabulary`);
  if (r?.parserUsed !== "syslog3164-bsd") continue;
  ok(r?.level === "error", `1: …and the record is error (got ${JSON.stringify(r?.level)})`);
}

// ── 2. The restraint is load-bearing ─────────────────────────────────────────
//
// Widening this list is cheap and the temptation is `failure`. These are the
// shapes that would have turned into false errors across every un-vendored
// daemon in an estate.
const BENIGN: Array<[string, string]> = [
  ["a zero-failure count", `reconciliation complete: 0 failures reported in the last hour`],
  ["a failure RATE being fine", `nightly summary: failure rate is within tolerance`],
  ["a service starting", `Started nginx web server.`],
  ["a unit stopping cleanly", `nginx.service: Deactivated successfully.`],
];
for (const [what, body] of BENIGN) {
  ok(inferLevelFromText(body) === "info",
    `2: ${what} stays info — bare "failure" is not a severity word ` +
    `(got ${JSON.stringify(inferLevelFromText(body))})`);
}

// ── 3. The two lanes carry the SAME words ────────────────────────────────────
//
// security-regression already pins the three regex strings against each other.
// This asserts the thing that matters downstream of that: the words added here
// are present on both sides, so a future edit to one file alone is caught by
// meaning and not only by string equality.
{
  const nodeSrc = readFileSync(join(ROOT, "server/parsers/common.ts"), "utf8");
  const goSrc = readFileSync(join(ROOT, "go-processor/internal/parser/parser.go"), "utf8");
  const nodeRe = /const _INFER_ERROR = \/([^/]*)\/i;/.exec(nodeSrc)?.[1] ?? "";
  const goRe = /reError = regexp\.MustCompile\(`([^`]*)`\)/.exec(goSrc)?.[1] ?? "";
  ok(nodeRe !== "" && goRe !== "", `3: both severity patterns were located`);
  ok(nodeRe === goRe,
    `3: the Node and Go error vocabularies are byte-identical ` +
    `(node=${JSON.stringify(nodeRe)} go=${JSON.stringify(goRe)})`);
  for (const word of ["panic", "segfault", "oom-killer", "out of memory"]) {
    ok(nodeRe.includes(word) && goRe.includes(word),
      `3: ${JSON.stringify(word)} is in BOTH lanes (node ${nodeRe.includes(word)}, go ${goRe.includes(word)})`);
  }
  // The words deliberately left out stay out.
  for (const word of ["failure|", "|failed", "read-only"]) {
    ok(!nodeRe.includes(word),
      `3: ${JSON.stringify(word)} is NOT in the error vocabulary — it was excluded on purpose`);
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the machine dying does not read like a service starting");
