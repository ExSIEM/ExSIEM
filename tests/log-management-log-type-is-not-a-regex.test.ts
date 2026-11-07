/** ExSIEM — release regression test. */
/**
 * A log type from a request is a name from a fixed list, never a regex.
 *
 * POST /api/logs/verify-integrity and /api/logs/cleanup pass `req.body.logType`
 * to LogManager. verifyLogIntegrity built `${logType}-*.log*`, and getLogFiles
 * turned that into a RegExp escaping only `.` — so a request body's regex
 * syntax was compiled and run against every file name in the server's log
 * directory (an exponential pattern hangs the event loop for every tenant), and
 * it selected which of the process-wide log files were read. Found in the
 * Semgrep triage (detect-non-literal-regexp, docs/SEMGREP_TRIAGE.md).
 *
 * Run: npx tsx tests/log-management-log-type-is-not-a-regex.test.ts
 */
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LogManager } from "../server/lib/log-management";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const dir = mkdtempSync(join(tmpdir(), "exsiem-lm-"));
try {
  writeFileSync(join(dir, "ExSIEM-audit-2026-11-05.log"), '{"a":1}\n');
  writeFileSync(join(dir, "ExSIEM-security-2026-11-05.log"), '{"b":2}\n');
  const lm = new LogManager();
  (lm as any).logsDir = dir;

  // 1. A known type still works.
  const good = await lm.verifyLogIntegrity("audit");
  ok(good.valid === 1 && good.corrupted.length === 0, `verifyLogIntegrity("audit") checks the audit file (valid=${good.valid})`);
  const all = await lm.verifyLogIntegrity();
  ok(all.valid === 2, `verifyLogIntegrity() with no type checks audit + security (valid=${all.valid})`);

  // 2. A log type that is regex syntax is refused, by both entry points.
  for (const hostile of ["(x+x+)+y", "ExSIEM-(audit|security)", ".*", "ExSIEM"]) {
    let threw = "";
    try { await lm.verifyLogIntegrity(hostile); } catch (e: any) { threw = e?.message ?? String(e); }
    ok(/Unknown log type/.test(threw), `verifyLogIntegrity(${JSON.stringify(hostile)}) is refused`);
    let threw2 = "";
    try { await lm.cleanupOldLogs(hostile); } catch (e: any) { threw2 = e?.message ?? String(e); }
    ok(/Unknown log type/.test(threw2), `cleanupOldLogs(${JSON.stringify(hostile)}) is refused`);
  }

  // 3. The glob → regex conversion treats everything but `*` literally.
  const getLogFiles = (lm as any).getLogFiles.bind(lm) as (p: string) => Promise<string[]>;
  ok((await getLogFiles("ExSIEM-(audit|security)-*.log")).length === 0,
    "a glob with ( | ) matches those characters literally, not as alternation");
  ok((await getLogFiles("ExSIEM-[a-z]*")).length === 0, "a glob with [ ] matches literally, not as a class");
  ok((await getLogFiles("ExSIEM-audit-*.log*")).length === 1, "the shipped glob shape still matches its file");
  ok((await getLogFiles("ExSIEM-*.log*")).length === 2, "`*` is still a wildcard");
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
