/**
 * A process that imports server/db.ts and finishes its work exits.
 *
 * The 2.1313.0 audit's L-04 ended with an explicit process.exit in the syslog
 * line-split test and a note on the cause: with pool `min` at 2 and nothing
 * setting allowExitOnIdle, the pool's idle connection is a ref'd socket, the
 * event loop never drains, and every script or test that imports db.ts sits
 * there after its last statement. Each caller then papered over it with an
 * exit of its own — a fix in the wrong place, repeated.
 *
 * pg-pool's allowExitOnIdle unrefs an idle client, so the pool holds the loop
 * open only while a query is in flight. The server is unaffected: its
 * listeners and timers keep it alive as they always did. What changes is that
 * a one-shot importer — a tool, a test, a migration script — terminates when it
 * is done rather than when someone remembers to kill it.
 *
 * Two halves. The static half holds the option on every pool db.ts builds, so
 * a new pool cannot bring the hang back. The live half is the claim itself: a
 * child process imports db.ts, runs one query, and is expected to exit on its
 * own — no process.exit anywhere in it — within the window. Without the option
 * it never does, and this gate says so instead of hanging with it.
 *
 * Run: DATABASE_URL=… npx tsx tests/db-pool-exits-on-idle.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { spawn } from "child_process";
import { requireLiveDb } from "./_require-live-db";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== every pool db.ts builds lets the process exit on idle ===");
{
  const src = readFileSync(join(ROOT, "server", "db.ts"), "utf8");
  const blocks: Array<{ name: string; text: string }> = [];
  const re = /new (\w*Pool)\(\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src))) {
    // The options literal ends at the first `})` at the same nesting depth.
    let depth = 0, i = m.index + m[0].length - 1;
    for (; i < src.length; i++) {
      if (src[i] === "{") depth++;
      else if (src[i] === "}" && --depth === 0) break;
    }
    blocks.push({ name: `${m[1]} @${src.slice(0, m.index).split("\n").length}`, text: src.slice(m.index, i + 1) });
  }
  ok(blocks.length >= 4, `${blocks.length} pool constructions found in server/db.ts (main and copy, pg and Neon — a scan that found none would prove nothing)`);
  for (const b of blocks) {
    ok(/allowExitOnIdle:\s*true/.test(b.text), `${b.name} sets allowExitOnIdle: true`);
  }
}

console.log("\n=== a child that imports db.ts, runs a query and returns, exits on its own ===");
if (requireLiveDb("the live exit-on-idle check")) {
  const WINDOW_MS = Number(process.env.POOL_EXIT_WINDOW_MS || 25_000);
  const script = [
    `const { db } = await import(${JSON.stringify(join(ROOT, "server", "db.ts"))});`,
    `const { sql } = await import("drizzle-orm");`,
    `const r = await db.execute(sql\`select 1 as one\`);`,
    `console.log("QUERY_OK " + JSON.stringify(r.rows ?? r));`,
    // Deliberately no process.exit: the pool has to let the loop drain.
  ].join("\n");
  const t0 = Date.now();
  const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
    cwd: ROOT,
    env: {
      ...process.env,
      NODE_ENV: "development",
      FIELD_ENCRYPTION_KEY: process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64),
      SESSION_SECRET: process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long",
      SYSLOG_ENABLED: "false",
      EXSIEM_OFFLINE: "true",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let out = "", err = "";
  child.stdout.on("data", (b) => { out += String(b); });
  child.stderr.on("data", (b) => { err += String(b); });
  const result = await new Promise<{ code: number | null; timedOut: boolean }>((resolve) => {
    const timer = setTimeout(() => { child.kill("SIGKILL"); resolve({ code: null, timedOut: true }); }, WINDOW_MS);
    child.on("exit", (code) => { clearTimeout(timer); resolve({ code, timedOut: false }); });
  });
  const secs = ((Date.now() - t0) / 1000).toFixed(1);
  ok(/QUERY_OK/.test(out), `the child reached the database and ran its query${/QUERY_OK/.test(out) ? "" : ` (stdout: ${out.slice(-300)} stderr: ${err.slice(-500)})`}`);
  ok(!result.timedOut, result.timedOut
    ? `the child was still running after ${WINDOW_MS / 1000}s with nothing left to do — the pool is holding the event loop open (killed)`
    : `the child exited on its own after ${secs}s, with no process.exit in it`);
  ok(result.code === 0 || result.timedOut, `…with exit code 0 (got ${result.code})${result.code ? ` stderr: ${err.slice(-500)}` : ""}`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} db-pool-exits-on-idle: ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + failures.join("\n - "));
process.exit(failed === 0 ? 0 : 1);
