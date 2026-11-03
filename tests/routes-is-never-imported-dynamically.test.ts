/** ExSIEM — release regression test. */
/**
 * The server bundle must not deadlock at module initialization.
 *
 * On 2026-11-03 the ingest-conformance lane booted the built server and it
 * exited 13 — "Detected unsettled top-level await at dist/index.js: await
 * init_routes()" — before the logger's first line. A new module had written
 * `await import("./routes")`. esbuild wraps a dynamically imported module, and
 * everything it imports, in lazy async initializers (`init_x = __esm({ async
 * "x"() { await init_y(); … } })`); at HEAD routes.ts and its tree are hoisted
 * plain top-level code. Under the wrapping, the pre-existing static cycle
 * mitreCoverageRoutes ↔ detectionCoverage ↔ mitreTechniqueIds became an
 * await-cycle: each initializer awaited the other's pending promise, nothing
 * else kept the event loop alive, and the process exited.
 *
 * The rule that follows: a module that is imported dynamically ANYWHERE must not
 * sit in a static cycle with routes.ts either — esbuild wraps the whole cycle.
 * server/agentQueryPacks.ts (dynamically imported by the engine stop list and
 * the SOAR agent_query step) therefore takes processIngestedLogs by injection
 * from routes.ts instead of importing it. Pins 2 and 3 catch every shape of this.
 *
 * Three pins:
 *   1. no server module imports routes.ts dynamically (receivers import
 *      processIngestedLogs statically; a static cycle among hoisted modules is
 *      harmless);
 *   2. the bundle esbuild produces from server/index.ts keeps routes.ts
 *      unwrapped (hoisted), as at HEAD;
 *   3. the bundle's initializer graph — the leading `await init_x()` lines of
 *      every wrapped module — has no cycle, so no boot can deadlock this way.
 *
 * Shown to fail: put `const { processIngestedLogs } = await import("./routes")`
 * in server/agentQueryPacks.ts — all three pins go red; a static
 * `import { processIngestedLogs } from "./routes"` there — pins 2 and 3 go red.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const files: string[] = [];
(function walk(d: string) { for (const e of readdirSync(d)) { const p = join(d, e); if (statSync(p).isDirectory()) walk(p); else if (p.endsWith(".ts")) files.push(p); } })(join(root, "server"));

console.log("\n── 1. no server module imports routes.ts dynamically ──");
{
  const offenders: string[] = [];
  for (const f of files) {
    const lines = readFileSync(f, "utf8").split("\n");
    lines.forEach((line, i) => {
      const code = line.trim();
      if (code.startsWith("//") || code.startsWith("*") || code.startsWith("/*")) return; // prose about the rule is not a violation
      if (/import\(\s*["']\.{1,2}\/routes["']\s*\)/.test(code)) offenders.push(`${f.slice(root.length + 1)}:${i + 1}`);
    });
  }
  ok(offenders.length === 0, `no dynamic import() of routes.ts in server/ (${files.length} files)${offenders.length ? ` — ${offenders.join(", ")}` : ""}`);
}

console.log("\n── 2–3. the built bundle keeps routes.ts hoisted and has no initializer await-cycle ──");
{
  const { build } = await import("esbuild");
  const r = await build({ entryPoints: [join(root, "server/index.ts")], platform: "node", packages: "external", bundle: true, format: "esm", write: false, logLevel: "silent", absWorkingDir: root });
  const text = r.outputFiles[0].text;
  ok(!/__esm\(\{\s*(async )?"server\/routes\.ts"\(\)/.test(text), "routes.ts is not wrapped in a lazy initializer (it is hoisted, as at HEAD)");
  // The initializer graph: for every wrapped module, the leading `await init_x();` lines of its body.
  // A body opens with `"use strict";`, then its dependency inits in import order.
  const wrappers = [...text.matchAll(/var (init_[A-Za-z0-9_$]+) = __esm\(\{\s*(async )?"([^"]+)"\(\) \{\n(?:\s+"use strict";\n)?((?:\s+(?:await )?init_[A-Za-z0-9_$]+\(\);\n)*)/g)];
  const awaits = new Map<string, string[]>(); const fileOf = new Map<string, string>();
  for (const w of wrappers) { fileOf.set(w[1], w[3]); awaits.set(w[1], [...w[4].matchAll(/await (init_[A-Za-z0-9_$]+)\(\);/g)].map((m) => m[1])); }
  const color = new Map<string, number>(); const stack: string[] = []; const cycles: string[][] = [];
  const dfs = (u: string) => { color.set(u, 1); stack.push(u); for (const v of awaits.get(u) ?? []) { if (!awaits.has(v)) continue; if (color.get(v) === 1) cycles.push([...stack.slice(stack.indexOf(v)), v]); else if (!color.has(v)) dfs(v); } stack.pop(); color.set(u, 2); };
  for (const k of awaits.keys()) if (!color.has(k)) dfs(k);
  const edges = [...awaits.values()].reduce((n, a) => n + a.length, 0);
  ok(wrappers.length > 100 && edges > 100, `${wrappers.length} wrapped module initializers with ${edges} awaited-init edges found in the bundle (the parse works)`);
  ok(cycles.length === 0, `no initializer await-cycle in the bundle (${cycles.length} found)${cycles.length ? ` — ${cycles[0].map((n) => fileOf.get(n)).join(" → ")}` : ""}`);
}

console.log(`\n${failed ? "❌" : "✅"} routes-is-never-imported-dynamically: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
