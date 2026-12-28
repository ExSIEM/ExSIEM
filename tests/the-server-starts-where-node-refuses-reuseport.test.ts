/** ExSIEM — release regression test. */
/**
 * Node accepts `reusePort` on a listening socket only on Linux, FreeBSD,
 * Solaris and AIX, and raises on every other platform. The server passed
 * `reusePort: true` to its API listen, so on Windows (and macOS) it logged
 * "listen ENOTSUP: operation not supported on socket 0.0.0.0:5217" and never
 * served a request — found by the Windows agent end-to-end lane, whose server
 * runs on windows-latest.
 *
 * 1. reusePortSupported() answers per platform, and on THIS platform its
 *    answer is what Node actually does (a real listen with the option).
 * 2. No server source passes a literal `reusePort: true` (or a condition that
 *    does not go through REUSE_PORT): every site uses server/lib/reusePort.ts.
 *
 * Run: npx tsx tests/the-server-starts-where-node-refuses-reuseport.test.ts
 */
import { createServer } from "node:net";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { REUSE_PORT, reusePortSupported } from "../server/lib/reusePort";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

console.log("\n1. the platform table, and Node's own answer on this platform");
ok(reusePortSupported("linux") && reusePortSupported("freebsd"), "Linux and FreeBSD balance a port across workers with reusePort");
ok(!reusePortSupported("win32") && !reusePortSupported("darwin"), "Windows and macOS do not — Node raises ENOTSUP there");
ok(REUSE_PORT === reusePortSupported(process.platform), `REUSE_PORT is this platform's answer (${process.platform}: ${REUSE_PORT})`);

const listenWith = (reusePort: boolean) => new Promise<string>((resolve) => {
  const s = createServer();
  s.once("error", (e: any) => resolve(e?.code ?? String(e)));
  s.listen({ port: 0, host: "127.0.0.1", reusePort } as any, () => { s.close(); resolve("listening"); });
});
const withOption = await listenWith(true);
ok(REUSE_PORT ? withOption === "listening" : withOption !== "listening",
  `a real listen with reusePort here: ${withOption} — ${REUSE_PORT ? "supported, as the table says" : "refused, as the table says"}`);
ok((await listenWith(REUSE_PORT)) === "listening", "a listen with reusePort: REUSE_PORT succeeds here");

console.log("\n2. every listen site goes through REUSE_PORT");
const files: string[] = [];
const walk = (d: string) => {
  for (const n of readdirSync(d)) {
    const p = join(d, n);
    if (statSync(p).isDirectory()) { if (n !== "node_modules") walk(p); }
    else if (/\.(ts|js|cjs|mjs)$/.test(n)) files.push(p);
  }
};
walk(join(ROOT, "server"));
const offenders: string[] = [];
for (const f of files) {
  const lines = readFileSync(f, "utf8").split("\n");
  lines.forEach((line, i) => {
    if (/^\s*(\*|\/\*|\/\/)/.test(line)) return; // a comment, not a listen
    const code = line.replace(/\/\/.*$/, "");
    const m = /reusePort\s*:\s*([^,}]+)/.exec(code);
    if (m && !/\bREUSE_PORT\b/.test(m[1])) offenders.push(`${relative(ROOT, f)}:${i + 1}: ${line.trim()}`);
  });
}
ok(files.length > 100, `scanned ${files.length} server source files`);
ok(offenders.length === 0, `no listen passes reusePort except through REUSE_PORT${offenders.length ? `:\n      ${offenders.join("\n      ")}` : ""}`);

console.log(`\n${failed ? "✗" : "✓"} the-server-starts-where-node-refuses-reuseport: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
