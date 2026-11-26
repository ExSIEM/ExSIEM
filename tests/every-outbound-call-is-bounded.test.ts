/** ExSIEM — release regression test. */
/**
 * Every outbound HTTP call the server makes has a time limit.
 *
 * WHY. Most background work is guarded against overlapping itself: a cycle
 * that is still running makes the next tick return. That guard turns one call
 * that never returns into a cycle that never runs again — silently, for the
 * life of the process. A database call cannot hang like that (the pools set
 * statement and connection timeouts); an HTTP call can, when the far end
 * accepts the connection and then says nothing. Three such calls were found:
 * the compliance API poller, and the two downloads behind the Windows agent
 * .exe build.
 *
 * WHAT IS PINNED. Every `fetch(` in server/ either passes a `signal` or a
 * timeout in the call, or builds its options within the lines just above from
 * something that carries one. Read from the source, so a new call is covered
 * the day it is written.
 *
 * Exempt, by name: megaSeeder.ts and chaosLogTest.ts (developer tools that
 * call this server), and lib/clusterTls.ts, which passes its caller's options
 * through — the callers are what is checked.
 *
 * Run: npx tsx tests/every-outbound-call-is-bounded.test.ts
 */
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const root = join(import.meta.dirname, "..", "server");
const EXEMPT = new Set(["megaSeeder.ts", "chaosLogTest.ts", "lib/clusterTls.ts"]);

const files = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
  e.isDirectory() ? files(join(dir, e.name)) : e.name.endsWith(".ts") ? [join(dir, e.name)] : []);

const unbounded: string[] = [];
let calls = 0;
for (const f of files(root)) {
  const rel = relative(root, f);
  if (EXEMPT.has(rel)) continue;
  const src = readFileSync(f, "utf8");
  const lines = src.split("\n");
  for (const m of src.matchAll(/(?<![\w.$])fetch\(/g)) {
    const at = m.index!;
    const lineNo = src.slice(0, at).split("\n").length;
    const line = lines[lineNo - 1];
    // Prose, and declarations of something called fetch, are not calls.
    if (/^\s*(\/\/|\*|\/\*)/.test(line) || /\/\/.*fetch\(/.test(line.slice(0, line.indexOf("fetch(") + 6)) && /\/\//.test(line.slice(0, line.indexOf("fetch(")))) continue;
    if (/(function|async)\s+fetch\(|^\s*(async\s+)?fetch\([a-zA-Z_]+\s*[:?]/.test(line)) continue;
    let depth = 1, j = at + m[0].length;
    while (j < src.length && depth > 0) { const c = src[j++]; if (c === "(") depth++; else if (c === ")") depth--; }
    const call = src.slice(at, j);
    if (call === "fetch()") continue;                       // a mention inside a string or a comment block
    calls++;
    if (/signal|timeout/i.test(call)) continue;
    // `(url, init) => fetch(url, init)`: a seam that hands its caller's options
    // straight on. The callers pass the signal, and they are read here too.
    const passed2 = /^fetch\(\s*\w+\s*,\s*(\w+)\s*\)$/.exec(call);
    if (passed2 && new RegExp(`\\(\\s*\\w+\\s*,\\s*${passed2[1]}\\s*\\)\\s*=>\\s*fetch\\(`).test(line)) continue;
    const above = lines.slice(Math.max(0, lineNo - 15), lineNo).join("\n");
    if (/signal|AbortController|AbortSignal|timeout/i.test(above)) continue;
    unbounded.push(`${rel}:${lineNo}  ${call.slice(0, 80).replace(/\s+/g, " ")}`);
  }
}

console.log(`\n${calls} outbound calls read from server/`);
ok(calls > 50, `the scan found the calls it is meant to read (${calls})`);
ok(unbounded.length === 0, `every one of them is bounded${unbounded.length ? ` — these are not:\n      ${unbounded.join("\n      ")}` : ""}`);

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
