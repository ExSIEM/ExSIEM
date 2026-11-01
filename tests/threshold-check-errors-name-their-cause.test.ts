/** ExSIEM — release regression test. */
/**
 * During the 2026-11-01 HEC burst the pipeline logged twelve
 * " Threshold check failed: Failed query: SELECT … FROM security_logs …" lines
 * and one DETECTION LOST, and not one of them said WHY the query failed: the
 * drizzle error's message is the SQL and its parameters, and the database's
 * own error (a connect timeout, a cancelled statement, a terminated
 * connection) sits in `cause`, which the log line did not print. An operator
 * reading the log could not tell pool starvation from a bad query.
 *
 * The threshold-check error line now appends ` — cause: <cause message>` when
 * the error carries one. Pinned at the source: the pipeline is not a unit.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, "..", "server", "realtimePipeline.ts"), "utf8");
const line = src.split("\n").find((l) => l.includes("Threshold check failed:")) ?? "";
let failed = 0;
const ok = (c: unknown, m: string) => { console.log(`  ${c ? "✅" : "❌"} ${m}`); if (!c) failed++; };
ok(line.length > 0, "the pipeline logs ' Threshold check failed:'");
ok(/\(err as any\)\?\.cause\?\.message \? ` — cause: \$\{\(err as any\)\.cause\.message\}` : ""/.test(line),
  "…and appends the underlying cause's message when the error carries one");
ok(/\{ stack: \(err as any\)\?\.stack \}/.test(line), "…keeping the stack in the structured fields");
console.log(`\n${failed ? "❌" : "✅"} threshold-check-errors-name-their-cause: ${3 - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
