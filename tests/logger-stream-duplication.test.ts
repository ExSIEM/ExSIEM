/**
 * Every error line was printed twice.
 *
 * The main logger carries two Console transports:
 *
 *   new winston.transports.Console({ level: 'error', stderrLevels: ['error'] })   // always
 *   new winston.transports.Console({ level: 'debug' })                            // NODE_ENV !== production
 *
 * `level: 'debug'` in winston means "debug AND everything more severe", so the
 * second transport also matched `error` — which the first had already sent to
 * stderr. One `log.error(...)` produced two lines: one on stderr, one on stdout.
 * Anything that merges the streams — `2>&1`, `docker logs`, journald, every CI
 * runner — showed each error duplicated.
 *
 * The guard is `NODE_ENV !== 'production'` and NODE_ENV is UNSET by default, so
 * a plain `docker run` or `node dist/index.js` took that branch. This was never
 * confined to a developer's terminal.
 *
 * Why it matters on this codebase specifically: the error lines here are the ones
 * an operator counts by eye during an incident — "COVERAGE GAP", "DID NOT FIRE",
 * ClickHouse write failures, all of them rate-limited precisely so that a count
 * means something. A doubled line reads as two occurrences of a thing that
 * happened once.
 *
 * The measurement runs a real child process and counts real lines on each real
 * stream. A structural assertion that "a filter exists" would pass on a filter
 * that filters nothing.
 *
 * Run:  npx tsx tests/logger-stream-duplication.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { spawnSync } from "child_process";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");

/** Emit one line at `level` in a child process; return per-stream match counts. */
function emit(level: string, marker: string, nodeEnv?: string): { out: number; err: number } {
  const script =
    `import { createChildLogger } from ${JSON.stringify(join(root, "server", "logger.ts"))};\n` +
    `createChildLogger("dup-probe").${level}(${JSON.stringify(marker)});\n` +
    `setTimeout(() => process.exit(0), 400);\n`;
  const env: Record<string, string> = {
    ...process.env as Record<string, string>,
    DATABASE_URL: process.env.DATABASE_URL!,
    SESSION_SECRET: process.env.SESSION_SECRET!,
  };
  if (nodeEnv === undefined) delete env.NODE_ENV; else env.NODE_ENV = nodeEnv;
  const r = spawnSync("npx", ["tsx", "--eval", script], {
    cwd: root, env, encoding: "utf8", timeout: 60_000,
  });
  const count = (s: string | null) => (s ?? "").split("\n").filter((l) => l.includes(marker)).length;
  return { out: count(r.stdout), err: count(r.stderr) };
}

async function main() {
  console.log("\n=== MEASURED: one log call produces one line (NODE_ENV unset — the default) ===");

  const e = emit("error", "DUP-PROBE-ERROR-A");
  ok(e.out + e.err === 1,
    `ONE error call produced ONE line across both streams (stdout ${e.out} + stderr ${e.err}). The unfixed logger produced 2, so any consumer merging the streams double-counted every error`);
  ok(e.err === 1 && e.out === 0,
    "…and it is on STDERR, not stdout — errors must still reach journalctl / docker's error stream, so the fix must not have silenced the transport that puts them there");

  const w = emit("warn", "DUP-PROBE-WARN-A");
  ok(w.out + w.err === 1,
    `warn is unaffected: ${w.out + w.err} line (it never matched the error-only transport, so a fix that changed its behaviour would have been fixing the wrong thing)`);
  ok(w.out === 1,
    "…and stays on stdout, where the dev console transport puts everything below error");

  const i = emit("info", "DUP-PROBE-INFO-A");
  ok(i.out + i.err === 1, `info is unaffected: ${i.out + i.err} line`);
  ok(i.out === 1, "…and stays on stdout");

  console.log("\n=== production was already single-lined, and still is ===");
  // In production the dev transport is never added, so errors went to stderr once.
  // The fix must not perturb that path — it only removes a duplicate that the
  // non-production branch introduced.
  const p = emit("error", "DUP-PROBE-ERROR-P", "production");
  ok(p.out + p.err === 1, `production: ONE line (stdout ${p.out} + stderr ${p.err})`);
  ok(p.err === 1, "…on stderr, unchanged");

  console.log("\n=== the file transports still receive errors ===");
  // The console filter must be scoped to ONE transport. If it were applied to the
  // logger's shared format instead, errors would vanish from ExSIEM.error — a far
  // worse defect than the duplicate it was meant to remove.
  const src = readFileSync(join(root, "server", "logger.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/format: winston\.format\.combine\(notError\(\), consoleFormat\)/.test(code),
    "the drop-errors filter is inside the dev Console transport's OWN format, not the logger's shared format — otherwise it would strip errors from ExSIEM.error and ExSIEM.log too");
  ok(/const errorFileTransport[\s\S]{0,400}?level: 'error'/.test(code),
    "…and the error file transport still has its own level and format, untouched by it");
  ok(/stderrLevels: \['error'\]/.test(code),
    "…and the always-on stderr transport survives, so production behaviour is unchanged");

  console.log(`\nlogger-stream-duplication: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("One event, one line.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
